"""`scan --tools`: start each local (stdio) MCP server, ask for its tool list, stop it. Only with --tools: it runs the
servers' own code, the same code the agent already runs when it starts."""

import hashlib
import json
import os
import re
import selectors
import subprocess
import time

PINS_PATH = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config"), "traxagent", "tool-pins.json")


def _env(spec):
    env = dict(os.environ)
    for k, v in (spec.get("env") or {}).items():
        env[str(k)] = re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), ""), str(v))
    return env


def list_tools(spec, timeout=15):
    """The server's tools as [{name, description, inputSchema}], or None if it didn't answer in time.
    shortcut: stdio servers on macOS/Linux only; remote (url) servers and Windows are skipped, add when asked."""
    if not spec.get("command") or os.name == "nt":
        return None
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "traxagent-scan", "version": "0.1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    try:
        p = subprocess.Popen([str(spec["command"]), *[str(a) for a in spec.get("args") or []]], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_env(spec))
    except OSError:
        return None
    try:
        p.stdin.write(("\n".join(json.dumps(m) for m in msgs) + "\n").encode())
        p.stdin.flush()
        sel, buf, end = selectors.DefaultSelector(), b"", time.time() + timeout
        sel.register(p.stdout, selectors.EVENT_READ)
        while time.time() < end and sel.select(max(0.0, end - time.time())):
            chunk = os.read(p.stdout.fileno(), 65536)
            if not chunk:
                break
            buf += chunk
            for line in buf.split(b"\n"):
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if isinstance(msg, dict) and msg.get("id") == 2:
                    return (msg.get("result") or {}).get("tools") or []
        return None
    except (OSError, BrokenPipeError):
        return None
    finally:
        p.kill()
        p.wait()


def fetch(configs, log=lambda s: None):
    """Fill config.tools = {server: [tools]} for every stdio server, starting each one once."""
    seen = {}
    for c in configs:
        c.tools = {}
        for name, spec in c.servers.items():
            key = json.dumps([spec.get("command"), spec.get("args")], sort_keys=True)
            if key not in seen:
                seen[key] = list_tools(spec)
                got = seen[key]
                log(f"  {name}: " + (f"{len(got)} tool(s) checked" if got is not None else
                    "skipped, remote server" if spec.get("url") else "didn't answer (it may fail to start; check its settings)"))
            if seen[key] is not None:
                c.tools[name] = seen[key]


def tool_hash(t):
    return hashlib.sha256(json.dumps([t.get("name"), t.get("description"), t.get("inputSchema")], sort_keys=True).encode()).hexdigest()


def pin_key(config, name):
    """Per config file, so two projects with a server of the same name don't look like one that changed."""
    return f"{os.path.realpath(config.path)}::{name}"


def load_pins():
    try:
        with open(PINS_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_pins(configs):
    """Remember each tool's hash so the next scan can flag a tool that changed (a 'rug pull')."""
    pins = load_pins()
    for c in configs:
        for name, tools in (getattr(c, "tools", None) or {}).items():
            pins[pin_key(c, name)] = {t.get("name"): tool_hash(t) for t in tools}
    os.makedirs(os.path.dirname(PINS_PATH), exist_ok=True)
    with open(PINS_PATH, "w", encoding="utf-8") as f:
        json.dump(pins, f, indent=1, sort_keys=True)

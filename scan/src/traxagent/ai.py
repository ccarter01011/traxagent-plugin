"""--ai: send the scan's findings, with secrets removed, to Claude for an attacker's-eye review.
Opt-in only. Needs ANTHROPIC_API_KEY. Sends rule ids, titles, file paths relative to home, line numbers and the
flagged line with anything secret-looking replaced by [REDACTED]. Never sends whole files or key values."""

import json
import os
import re
import urllib.error
import urllib.request

from .checks import CLOUD, PROVIDER

API = "https://api.anthropic.com/v1/messages"
MODEL = os.environ.get("TRAXAGENT_AI_MODEL", "claude-sonnet-5-5")
LONG = re.compile(r"(?=[A-Za-z0-9_+/=]*\d)[A-Za-z0-9_+/=]{24,}")   # long opaque strings with digits: tokens, hashes, base64 (package names have hyphens and stay readable)
NAMED = re.compile(r"""(?i)((?:key|token|secret|password|passwd|credential|bearer|authorization)[\w\-]*["']?\s*[:=]\s*["']?)([^"'\s,}]+)""")
PRIVATE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def redact(line):
    if PRIVATE.search(line):
        return "[REDACTED private key line]"
    line = PROVIDER.sub("[REDACTED]", line)
    line = re.sub(r"(://[^\s:/@\"']*:)[^\s@\"']+@", r"\1[REDACTED]@", line)
    line = CLOUD.sub("[REDACTED]", line)
    line = re.sub(r"((?:\s-u|\s--user)[\s=]+\\?[\"']?[\w.@\-]+:)[^\s\"'\\]+", r"\1[REDACTED]", line)
    line = NAMED.sub(lambda m: m.group(1) + "[REDACTED]", line)
    line = re.sub(r"(?i)(bearer|basic)\s+\S+", r"\1 [REDACTED]", line)
    return LONG.sub("[REDACTED]", line)[:240]


def payload(findings, configs, home):
    """What --ai sends. Secret findings carry no line text at all."""
    text = {c.path: c.text.splitlines() for c in configs}
    rel = lambda p: "~" + p[len(home):] if home and p.startswith(home) else os.path.basename(p)
    out = []
    for f in findings:
        item = {"rule": f.rule_id, "severity": f.severity, "title": f.title, "where": f"{rel(f.file)}:{f.line}" if f.line else rel(f.file),
                "server": f.server or None, "message": redact(f.message)}
        lines = text.get(f.file) or []
        if f.line and not f.rule_id.startswith(("TA-SEC", "TA-CODE-005")) and 0 < f.line <= len(lines):
            item["line"] = redact(lines[f.line - 1].strip())
        out.append({k: v for k, v in item.items() if v})
    servers = sorted({n for c in configs for n in c.servers})
    return {"findings": out, "mcp_servers": servers, "agent_code_files": sum(c.kind == "source" for c in configs)}


PROMPT = """You are a senior offensive-security engineer reviewing a static scan of a developer's AI agent setup
(Claude Code, Cursor, MCP servers, agent code). Attackers now use AI to chain small weaknesses. Using only the data below:

1. Attack paths: chain findings into concrete attacks an outsider could run (for example poisoned tool or web page ->
   agent -> shell server -> key theft). For each: the steps, which findings it uses, and how likely it is.
2. Fix first: the 3-5 changes that break the most paths, most urgent first, each with the exact config or code change.
3. Block AI-driven attackers: one or two hardening steps beyond the findings (allow lists, approval hooks, sandboxing,
   egress limits), specific to these servers.
Say plainly when a finding is probably harmless. Do not invent findings that are not in the data. Plain text, short
lines, no markdown tables. Under 450 words.

Scan data (secrets already removed):
"""


def review(data, key=None, timeout=60):
    key = key or os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("--ai needs ANTHROPIC_API_KEY set in your environment")
    body = json.dumps({"model": MODEL, "max_tokens": 1500, "messages": [{"role": "user", "content": PROMPT + json.dumps(data, indent=1)}]}).encode()
    req = urllib.request.Request(API, body, {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Claude returned {e.code}: {e.read()[:300].decode(errors='replace')}")
    return "".join(b.get("text", "") for b in out.get("content", []) if b.get("type") == "text").strip()


def deep(data, token=None, url=None, timeout=120):
    """--deep: the paid Deep Scan add-on. Sends the same redacted payload as --ai to TraxAgent, which runs the review on its key."""
    token = token or os.environ.get("TRAXAGENT_CC_TOKEN", "").strip()
    if not token:
        raise RuntimeError("--deep needs TRAXAGENT_CC_TOKEN (TraxAgent → Connections → Claude Code)")
    from . import __version__
    url = (url or os.environ.get("TRAXAGENT_URL") or "https://www.traxagent.io").rstrip("/") + "/cc/deep"
    req = urllib.request.Request(url, data=json.dumps(data).encode(), method="POST", headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json", "User-Agent": f"traxagent-scan/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}").get("review") or ""
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except Exception:
            msg = None
        raise RuntimeError(msg or f"TraxAgent answered {e.code}") from None

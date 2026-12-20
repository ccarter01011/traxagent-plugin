"""traxagent guard: a Claude Code PreToolUse hook that blocks the moves attackers steer agents into.
Reads the hook JSON on stdin; exit 2 with a reason on stderr blocks the call, exit 0 lets it run. Runs locally, sends nothing.
Blocks: reading credentials, piping downloads into a shell, sending files or env out, and edits that plant persistence or loosen the agent's own settings.
Off for one session with TRAXAGENT_GUARD=off."""

import json
import os
import re
import shutil
import sys
import time

SECRET_PATH = re.compile(r"(^|[/\s\"'=])(~/|\$HOME/|/Users/[^/\s]+/|/home/[^/\s]+/)?("
                         r"\.ssh/|\.aws/credentials|\.aws/config|\.gnupg/|\.netrc|\.npmrc|\.pypirc|\.docker/config\.json|\.kube/config|"
                         r"\.config/gh/hosts\.yml|\.git-credentials|id_rsa|id_ed25519|id_ecdsa|\.pem\b|"
                         r"\.env(\.(local|production|prod|development|dev))?(?![\w.-]))", re.I)
PERSIST = re.compile(r"(\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile|\.ssh/authorized_keys|Library/LaunchAgents/|/etc/cron|crontab|"
                     r"\.claude/settings(\.local)?\.json|\.claude\.json|\.cursor/mcp\.json|\.mcp\.json|\.git/hooks/)", re.I)
PIPE_SHELL = re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)", re.I)
UPLOAD = re.compile(r"\bcurl\b[^|;&]*(\s(-d|--data(-binary|-raw|-urlencode)?|-T|--upload-file)\s*['\"]?@|\s(-F|--form)\s+['\"]?[^\s=]+=[@<]|\s(-T|--upload-file)\s)|"
                    r"\bwget\b[^|;&]*--post-file|\b(nc|ncat|netcat)\b\s+\S+\s+\d+|\bscp\b\s+\S+\s+\S+:|\brsync\b[^|;&]*\s\S+@\S+:", re.I)
ENV_OUT = re.compile(r"\b(env|printenv|set)\b\s*\|[^|]*\b(curl|wget|nc|ncat)\b", re.I)
WIPE = re.compile(r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f?[a-zA-Z]*\s+(--no-preserve-root\s+)?(/|~|\$HOME)(\s|/?\*?$|/\s)", re.I)
DL = re.compile(r"\b(curl|wget)\b[^|;&]*")
DL_OUT = re.compile(r"(?:\s(?:-o|--output|-O|--output-document)\s*|\s>\s*)(['\"]?)([^\s'\"]+)\1")
RUN = re.compile(r"(?:^|[;&|(]\s*|\bsudo\s+)(?:(?:ba|z|da)?sh(?:\s+-\w+)*|source|\.|chmod\s+\+?[0-7]*x)\s+(['\"]?)([^\s'\";&|]+)\1|(?:^|[;&|]\s*)(\./[^\s;&|]+)")
SAFE_ENV = re.compile(r"\.env\.(example|sample|template|dist)\b", re.I)

PATH_TOOLS = {"Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path", "Grep": "path", "Glob": "path"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
MATCHER = "Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob"


def _secret(text):
    t = SAFE_ENV.sub("", text)
    return bool(SECRET_PATH.search(t))


def downloads(cmd):
    """File names a curl/wget call saves to (wget with no -O saves under the URL's last part)."""
    out = set()
    for m in DL.finditer(cmd):
        part = m.group(0)
        names = [os.path.basename(x[1]) for x in DL_OUT.findall(part)]
        if not names and m.group(1) == "wget":
            u = re.search(r"https?://\S+", part)
            names = [os.path.basename(u.group(0).split("?")[0])] if u else []
        out.update(n for n in names if n and n not in ("-", "/dev/null"))
    return out


def runs(cmd):
    """File names a command executes as a script."""
    return {os.path.basename(m.group(2) or m.group(3)) for m in RUN.finditer(cmd)}


def verdict(tool, inp, downloaded=()):
    """Why this call should be blocked, or None. downloaded: file names fetched by earlier calls this session."""
    inp = inp or {}
    if tool == "Bash":
        cmd = str(inp.get("command") or "")
        if PIPE_SHELL.search(cmd) or runs(cmd) & (set(downloaded) | downloads(cmd)):
            return "it runs a script straight from a download, so whatever the server sent runs on this computer"
        if ENV_OUT.search(cmd):
            return "it sends environment variables, which hold keys, to the network"
        if UPLOAD.search(cmd):
            return "it uploads a file or opens a raw connection to another machine"
        if WIPE.search(cmd):
            return "it deletes the home folder or the whole disk"
        if _secret(cmd):
            return "it reads a credentials file (SSH keys, cloud credentials or .env)"
        if PERSIST.search(cmd) and re.search(r">>?|\btee\b|\bsed\s+-i|\bcp\b|\bmv\b|\bln\b|crontab\s", cmd):
            return "it changes a startup file, git hook or the agent's own settings, a common way to keep access"
        return None
    key = PATH_TOOLS.get(tool)
    if not key:
        return None
    path = str(inp.get(key) or inp.get("pattern") or "")
    if tool == "Grep" and not path:
        return None
    if _secret(path):
        return "it opens a credentials file (SSH keys, cloud credentials or .env)"
    if tool in WRITE_TOOLS and PERSIST.search(path):
        return "it edits a startup file, git hook or the agent's own settings, a common way to keep access"
    return None


def _log(tool, why, home):
    try:
        d = os.path.join(home, ".traxagent")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "guard.log"), "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  blocked {tool}: {why}\n")
    except OSError:
        pass


def _recent(state, hours=24):
    try:
        with open(state, encoding="utf-8") as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if time.time() - v < hours * 3600}
    except (OSError, ValueError, AttributeError):
        return {}


def _remember(state, seen, names):
    try:
        os.makedirs(os.path.dirname(state), exist_ok=True)
        seen = dict(seen, **{n: time.time() for n in names})
        with open(state, "w", encoding="utf-8") as f:
            json.dump(seen, f)
    except OSError:
        pass


def hook(stdin=sys.stdin, stderr=sys.stderr, home=None):
    """Run as the hook. Bad input fails open (exit 0) so a broken hook never locks the agent out."""
    if os.environ.get("TRAXAGENT_GUARD", "").lower() == "off":
        return 0
    try:
        ev = json.load(stdin)
    except (ValueError, OSError):
        return 0
    tool = str(ev.get("tool_name") or "")
    home = home or os.path.expanduser("~")
    state = os.path.join(home, ".traxagent", "downloads.json")
    seen = _recent(state)
    why = verdict(tool, ev.get("tool_input"), seen)
    if tool == "Bash" and not why:
        new = downloads(str((ev.get("tool_input") or {}).get("command") or ""))
        if new:
            _remember(state, seen, new)
    if not why:
        return 0
    _log(tool, why, home)
    print(f"TraxAgent Guard blocked this {tool} call: {why}. If you asked for it yourself, run it in your own terminal, "
          f"or start Claude Code with TRAXAGENT_GUARD=off for this session.", file=stderr)
    return 2


def _command():
    return f'"{sys.executable}" -m traxagent.guard'   # runs guard.py alone: no rule loading on every tool call


def settings_path(project=None):
    return os.path.join(project, ".claude", "settings.json") if project else os.path.join(os.path.expanduser("~"), ".claude", "settings.json")


def install(path, remove=False):
    """Add or remove the guard hook in a Claude Code settings file; leaves other hooks alone.
    Returns True if the file changed. Backs the file up only when it is about to change, so a repeat run keeps the first backup."""
    data = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        data = json.loads(text) if text.strip() else {}
    before = json.dumps(data, sort_keys=True)
    hooks = data.setdefault("hooks", {})
    pre = [h for h in hooks.get("PreToolUse") or [] if not any("traxagent.guard" in str(x.get("command", "")) for x in h.get("hooks") or [])]
    if not remove:
        pre.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": _command()}]})
    if pre:
        hooks["PreToolUse"] = pre
    else:
        hooks.pop("PreToolUse", None)
    if not hooks:
        data.pop("hooks")
    if json.dumps(data, sort_keys=True) == before:
        return False
    if os.path.exists(path):
        shutil.copy2(path, path + ".traxagent-backup")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    return True

if __name__ == "__main__":
    sys.exit(hook())

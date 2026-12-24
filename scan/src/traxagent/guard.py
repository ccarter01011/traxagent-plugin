"""traxagent guard: a Claude Code PreToolUse hook that blocks the moves attackers steer agents into.
Reads the hook JSON on stdin; exit 2 with a reason on stderr blocks the call, exit 0 lets it run. Runs locally and sends nothing,
unless installed with --check-packages: then the name and version of each package being installed go to api.osv.dev (the OSV database).
Blocks: reading credentials, piping downloads into a shell, sending files or env out, and edits that plant persistence or loosen the agent's own settings,
and an agent switching this guard off.
Off for one session when the person starts Claude Code with TRAXAGENT_GUARD=off."""

import json
import os
import re
import shlex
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
# an agent turning Guard off for itself or for another agent it starts; the person does this in their own terminal
OFF = re.compile(r"(?:^|[;&|(`\n'\"]|\b(?:export|env|sudo|exec|command|nohup|time)\s|\w=\S*\s)\s*(?:TRAXAGENT_GUARD|CLAUDE_CODE_SAFE_MODE)=|"
                 r"\btraxagent['\"]?\s+guard\s+uninstall\b|"
                 r"(?:^|[;&|(`\n'\"\s/])claude\s(?:[^|;&\n]*\s)?--(?:bare|safe-mode|restricted|setting-sources)\b|"
                 r"(?:^|[;&|(`\n'\"\s/])claude\s[^|;&\n]*disableAllHooks", re.I)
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


OSV_URL = "https://api.osv.dev/v1/query"
# command words -> (ecosystem, True when only the first argument is a package and the rest belong to the program it runs)
INSTALLERS = {("npm", "install"): ("npm", False), ("npm", "i"): ("npm", False), ("npm", "add"): ("npm", False), ("npm", "exec"): ("npm", True),
              ("pnpm", "add"): ("npm", False), ("pnpm", "install"): ("npm", False), ("pnpm", "i"): ("npm", False), ("pnpm", "dlx"): ("npm", True),
              ("yarn", "add"): ("npm", False), ("yarn", "dlx"): ("npm", True), ("bun", "add"): ("npm", False), ("bun", "install"): ("npm", False),
              ("npx",): ("npm", True), ("bunx",): ("npm", True),
              ("pip", "install"): ("PyPI", False), ("pip3", "install"): ("PyPI", False), ("uv", "add"): ("PyPI", False),
              ("uv", "pip", "install"): ("PyPI", False), ("uvx",): ("PyPI", True),
              ("uv", "tool", "install"): ("PyPI", False), ("uv", "tool", "run"): ("PyPI", True), ("yarn", "global", "add"): ("npm", False), ("pipx", "install"): ("PyPI", False), ("pipx", "run"): ("PyPI", True)}
REDIRECTS = {">", ">>", "<"}
# flags whose next word is a value, not a package. Per ecosystem: pip's -r or -i take one, npm's don't.
VALUE_FLAGS = {"npm": REDIRECTS | {"--prefix", "--registry", "--filter", "--workspace", "-C", "--cwd"},
               "PyPI": REDIRECTS | {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
                                    "-f", "--find-links", "-t", "--target", "--prefix", "--python", "--directory", "--project"}}
TOOLS = {k[0] for k in INSTALLERS}
NPM_NAME = re.compile(r"^((?:@[a-z0-9~-][\w.~-]*/)?[a-z0-9~-][\w.~-]*)(?:@(.+))?$", re.I)
PY_NAME = re.compile(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?(.*)$")
EXACT = re.compile(r"^v?\d+(\.\d+)*([-+.]?[0-9A-Za-z.]+)?$")


def _spec(eco, word):
    """(name, exact version or None) for one install argument; None if it is a path, URL or file."""
    if eco == "npm":
        m = NPM_NAME.match(word)
        if not m:
            return None
        name, ver = m.group(1), m.group(2) or ""
    else:
        m = PY_NAME.match(word)
        if not m or "/" in word or word.endswith((".whl", ".txt", ".gz", ".zip")):
            return None
        name, rest = m.group(1), m.group(2).strip()
        ver = rest.lstrip("=@") if rest.startswith(("==", "@")) else ""
    return name, (ver.lstrip("v") if EXACT.match(ver) else None)


def packages(cmd):
    """(ecosystem, name, version) for every registry package a shell command installs or runs.
    shortcut: requirements files, lockfiles and a bare `npm install` are not read; read them when someone needs it."""
    out = []
    for part in re.split(r"&&|\|\||[;|\n&()]", cmd):
        try:
            words = shlex.split(part)
        except ValueError:
            words = part.split()
        while words and (words[0] in ("sudo", "env", "time") or re.match(r"^\w+=", words[0])):
            words = words[1:]
        if not words:
            continue
        words = [os.path.basename(words[0])] + words[1:]
        if re.match(r"^python[\d.]*$", words[0]) and words[1:2] == ["-m"]:
            words = words[2:]
        if not words or words[0] not in TOOLS:
            continue
        i = 1   # step over flags written before the subcommand: npm --prefix app install x
        while words[0] not in ("npx", "bunx", "uvx") and i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in VALUE_FLAGS["npm"] | VALUE_FLAGS["PyPI"] else 1
        words = words[:1] + words[i:]
        key = next((k for k in (tuple(words[:3]), tuple(words[:2]), tuple(words[:1])) if k in INSTALLERS), None)
        if not key:
            continue
        eco, one = INSTALLERS[key]
        args = iter(words[len(key):])
        for w in args:
            flag, eq, value = w.partition("=")
            if flag in ("-p", "--package", "--from", "--with", "--spec") and (eco == "npm" or flag != "-p"):
                spec = _spec(eco, value if eq else next(args, ""))
                if spec:
                    out.append((eco,) + spec)
                if one and flag != "--with":
                    break
                continue
            if w in VALUE_FLAGS[eco]:
                next(args, None)
                continue
            if w.startswith(("-", ">", "<", "2>")):
                continue
            spec = _spec(eco, w)
            if spec:
                out.append((eco,) + spec)
            if one:
                break
    return out


def _whole_package(vuln):
    """True when a report covers every version, so installing without a version gets the bad code."""
    for a in vuln.get("affected") or []:
        for r in a.get("ranges") or []:
            ev = r.get("events") or []
            if any(e.get("introduced") == "0" for e in ev) and not any("fixed" in e or "last_affected" in e for e in ev):
                return True
    return False


def _osv(body, timeout):
    import urllib.request   # only when the check is on; the hook runs on every tool call
    req = urllib.request.Request(OSV_URL, json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "traxagent-guard"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def bad_package(cmd, query=_osv, budget=5.0):
    """Why this install should be blocked, or None. Fails open: offline or slow never stops an install."""
    end = time.time() + budget
    for eco, name, ver in packages(cmd)[:20]:
        left = end - time.time()
        if left <= 0:
            break
        body = {"package": {"name": name, "ecosystem": eco}}
        if ver:
            body["version"] = ver
        try:
            vulns = query(body, min(left, 3.0)).get("vulns") or []
        except Exception:   # noqa: BLE001 - any lookup failure means "unknown", never a crash in the hook
            continue
        for v in vulns:
            if str(v.get("id", "")).startswith("MAL-") and (ver or _whole_package(v)):
                return f"{name}{'@' + ver if ver else ''} is reported as malicious ({v['id']}, see osv.dev)"
    return None


def verdict(tool, inp, downloaded=()):
    """Why this call should be blocked, or None. downloaded: file names fetched by earlier calls this session."""
    inp = inp or {}
    if tool == "Bash":
        cmd = str(inp.get("command") or "")
        if OFF.search(cmd):
            return "it turns TraxAgent Guard off, or starts another agent without it"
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


def hook(stdin=sys.stdin, stderr=sys.stderr, home=None, check_packages=False):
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
    if tool == "Bash" and not why and check_packages:
        why = bad_package(str((ev.get("tool_input") or {}).get("command") or ""))
    if tool == "Bash" and not why:
        new = downloads(str((ev.get("tool_input") or {}).get("command") or ""))
        if new:
            _remember(state, seen, new)
    if not why:
        return 0
    _log(tool, why, home)
    advice = ("Don't install it: check the name, and pick another package or a safe version." if "reported as malicious" in why else
              "Only the person using this computer can do that, in their own terminal." if "Guard off" in why else
              "If you asked for it yourself, run it in your own terminal, or start Claude Code with TRAXAGENT_GUARD=off for this session.")
    print(f"TraxAgent Guard blocked this {tool} call: {why}. {advice}", file=stderr)
    return 2


def _command():
    return f'"{sys.executable}" -m traxagent.guard'   # runs guard.py alone: no rule loading on every tool call


def settings_path(project=None):
    return os.path.join(project, ".claude", "settings.json") if project else os.path.join(os.path.expanduser("~"), ".claude", "settings.json")


def install(path, remove=False, check_packages=False):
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
        pre.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": _command() + (" --packages" if check_packages else "")}]})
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
    sys.exit(hook(check_packages="--packages" in sys.argv))

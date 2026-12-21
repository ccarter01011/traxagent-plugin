"""The admin's scan list, run from this computer. `traxagent schedule install` makes a daily check; each day it pulls the
enabled targets from TraxAgent and scans the ones that are due, sending the findings the same way `traxagent connect` does.

Targets hold no secrets. A live n8n is read with N8N_API_KEY from the environment or from ~/.traxagent/n8n.key (chmod 600).
A GitHub repo is copied here with git, using GITHUB_TOKEN or ~/.traxagent/github.token (read-only, chmod 600) or git's own sign-in, then scanned.
A folder target that isn't on this computer is skipped, since another computer in the team may have it."""

import base64
import os
import re
import subprocess
import sys
import time

from . import livetest

DIR = os.path.join(os.path.expanduser("~"), ".traxagent", "targets")
REPOS = os.path.join(os.path.expanduser("~"), ".traxagent", "repos")
KINDS = ("n8n", "github", "langgraph", "aws", "folder", "computer")


def github_slug(loc):
    """'owner/repo' from owner/repo, github.com/owner/repo or a full https://github.com/owner/repo(.git) address; None otherwise."""
    s = re.sub(r"^(https?://)?(www\.)?github\.com/", "", str(loc or "").strip(), flags=re.I).rstrip("/")
    s = s[:-4] if s.lower().endswith(".git") else s
    m = re.fullmatch(r"([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})", s)
    return None if not m or {m[1], m[2]} & {".", ".."} else s


def repo_dir(t):
    return os.path.join(REPOS, github_slug(t["location"]).replace("/", "__"))


def _token():
    t = os.environ.get("GITHUB_TOKEN", "").strip()
    if not t:
        try:
            with open(os.path.join(os.path.expanduser("~"), ".traxagent", "github.token")) as f:
                t = f.read().strip()
        except OSError:
            pass
    return t


def sync(t, run=subprocess.run):
    """Copy or refresh the repo into ~/.traxagent/repos. Returns None when it worked, else a short reason.
    Shallow, no hooks, https to github.com only, and the token goes in through the environment so it never shows in `ps`."""
    slug = github_slug(t["location"])
    if not slug:
        return "that isn't a GitHub repository address"
    d = repo_dir(t)
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    tok = _token()
    if tok:
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                   GIT_CONFIG_VALUE_0="Authorization: Basic " + base64.b64encode(f"x-access-token:{tok}".encode()).decode())
    git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
    if os.path.isdir(os.path.join(d, ".git")):
        steps = [git + ["-C", d, "fetch", "--depth", "1", "--no-tags", "origin", "HEAD"], git + ["-C", d, "reset", "--hard", "FETCH_HEAD"]]
    else:
        os.makedirs(REPOS, exist_ok=True)
        steps = [git + ["clone", "--depth", "1", "--no-tags", "--", f"https://github.com/{slug}.git", d]]
    for cmd in steps:
        try:
            r = run(cmd, env=env, capture_output=True, text=True, timeout=300)
        except FileNotFoundError:
            return "git isn't installed on this computer"
        except subprocess.TimeoutExpired:
            return "GitHub took too long to answer"
        if r.returncode:
            return "couldn't copy it (private repo? add a read-only token at ~/.traxagent/github.token)"
    return None


def fetch(url=None):
    return _targets(livetest._call("/cc/scan/targets", None, url))


def _targets(resp):
    return [t for t in (resp.get("targets") or []) if isinstance(t, dict) and t.get("kind") in KINDS and t.get("location")]


def due(t, force=False, now=None, dir=None):
    dir = dir or DIR
    if force:
        return True
    try:
        last = os.path.getmtime(os.path.join(dir, str(t.get("id"))))
    except OSError:
        return True
    return (now or time.time()) - last >= int(t.get("days") or 7) * 86400 - 3600   # an hour of slack so a daily tick never skips a day


def mark(t, dir=None):
    dir = dir or DIR
    os.makedirs(dir, exist_ok=True)
    with open(os.path.join(dir, str(t.get("id"))), "w") as f:
        f.write("ok\n")


def argv(t):
    """The `traxagent connect` arguments that scan and send one target."""
    if t["kind"] == "n8n":
        return ["connect", "--n8n-url", t["location"], "--n8n-only", "--yes", "--source", t["name"]]
    if t["kind"] == "computer":   # the agent settings in this computer's home folder (Claude Code, Cursor, MCP)
        return ["connect", "--yes", "--source", t["name"]]
    if t["kind"] == "github":
        return ["connect", repo_dir(t), "--no-global", "--yes", "--source", t["name"]]
    return ["connect", os.path.expanduser(t["location"]), "--no-global", "--yes", "--source", t["name"]]


def run_due(run, force=False, only=None, out=print):
    """Scan every due target. `run` takes the connect arguments and returns an exit code (cli passes its own entry point).
    Returns how many targets were scanned."""
    try:
        todo = fetch()
    except RuntimeError as e:
        print(f"traxagent: couldn't read the scan list: {e}", file=sys.stderr)
        return 0
    n = 0
    for t in todo:
        if only and only.lower() not in str(t.get("name", "")).lower():
            continue
        if not due(t, force):
            continue
        if t["kind"] == "github":
            why = sync(t)
            if why:
                out(f"Skipped {t['name']}: {why}.")
                continue
        elif t["kind"] not in ("n8n", "computer") and not os.path.isdir(os.path.expanduser(t["location"])):
            out(f"Skipped {t['name']}: {t['location']} isn't on this computer.")
            continue
        out(f"Scanning {t['name']}...")
        try:
            code = run(argv(t))
        except (ValueError, OSError) as e:
            out(f"  {t['name']} failed: {e}")
            continue
        if code in (0, 1):   # 1 only means findings at the fail level; the scan itself ran and was sent
            mark(t)
            n += 1
    return n

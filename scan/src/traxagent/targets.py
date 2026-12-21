"""The admin's scan list, run from this computer. `traxagent schedule install` makes a daily check; each day it pulls the
enabled targets from TraxAgent and scans the ones that are due, sending the findings the same way `traxagent connect` does.

Targets hold no secrets. A live n8n is read with N8N_API_KEY from the environment or from ~/.traxagent/n8n.key (chmod 600).
A folder target that isn't on this computer is skipped, since another computer in the team may have it."""

import os
import sys
import time

from . import livetest

DIR = os.path.join(os.path.expanduser("~"), ".traxagent", "targets")


def fetch(url=None):
    return _targets(livetest._call("/cc/scan/targets", None, url))


def _targets(resp):
    return [t for t in (resp.get("targets") or []) if isinstance(t, dict) and t.get("kind") in ("n8n", "langgraph", "aws", "folder", "computer") and t.get("location")]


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
        if t["kind"] not in ("n8n", "computer") and not os.path.isdir(os.path.expanduser(t["location"])):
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

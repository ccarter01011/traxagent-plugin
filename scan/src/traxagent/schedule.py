"""traxagent schedule: a daily tick (launchd on macOS, cron on Linux) that runs `traxagent livetest --scheduled`.
The tick asks TraxAgent how often the admin wants live tests and only runs when one is due, so changing the
frequency in the dashboard needs no reinstall."""

import os
import plistlib
import subprocess
import sys

LABEL = "io.traxagent.livetest"
PLIST = os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", LABEL + ".plist")
LOG = os.path.join(os.path.expanduser("~"), ".traxagent", "livetest.log")
MARK = "# traxagent livetest"


def argv():
    # 3 runs each, guard off: the scheduled job measures the agent itself; results go to the dashboard
    return [sys.executable, "-m", "traxagent.cli", "livetest", "--scheduled", "--runs", "3"]


def _plist():
    return {"Label": LABEL, "ProgramArguments": argv(), "StartCalendarInterval": {"Hour": 10, "Minute": 0},
            "StandardOutPath": LOG, "StandardErrorPath": LOG, "EnvironmentVariables": {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}}


def _cron_line():
    return f"0 10 * * * {' '.join(repr(x) if ' ' in x else x for x in argv())} >> {LOG} 2>&1 {MARK}"


def install(remove=False, platform=None):
    platform = platform or sys.platform
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    if platform == "darwin":
        if remove:
            if not os.path.exists(PLIST):
                return "Nothing to change: scheduled live tests are already off."
            subprocess.run(["launchctl", "unload", PLIST], capture_output=True)
            os.remove(PLIST)
            return "Scheduled live tests are off."
        os.makedirs(os.path.dirname(PLIST), exist_ok=True)
        with open(PLIST, "wb") as f:
            plistlib.dump(_plist(), f)
        subprocess.run(["launchctl", "unload", PLIST], capture_output=True)
        subprocess.run(["launchctl", "load", PLIST], capture_output=True)
        return (f"Scheduled live tests are on: a check at 10:00 each day runs them when your admin's frequency says they're due. "
                f"Log: {LOG}. Turn off with `traxagent schedule uninstall`.")
    if platform.startswith("linux"):
        cur = subprocess.run(["crontab", "-l"], capture_output=True, text=True).stdout
        lines = [l for l in cur.splitlines() if MARK not in l]
        if not remove:
            lines.append(_cron_line())
        elif len(lines) == len(cur.splitlines()):
            return "Nothing to change: scheduled live tests are already off."
        subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=True)
        return "Scheduled live tests are off." if remove else f"Scheduled live tests are on (daily check at 10:00). Log: {LOG}."
    raise ValueError("traxagent schedule supports macOS and Linux; on Windows, add a daily Task Scheduler job for: " + " ".join(argv()))


def status(platform=None):
    platform = platform or sys.platform
    on = os.path.exists(PLIST) if platform == "darwin" else MARK in subprocess.run(["crontab", "-l"], capture_output=True, text=True).stdout
    return ("Scheduled live tests are on. " if on else "Scheduled live tests are off. Turn on with `traxagent schedule install`. ") + \
        "Your admin sets how often they run in TraxAgent → AI registry."

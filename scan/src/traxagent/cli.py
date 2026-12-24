"""traxagent: scan, inventory, explain, rules list, connect, version. Exit codes: 0 clean or below --fail-on, 1 findings at or above it, 2 error."""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

from . import RULE_PACK, __version__, discover, engine, report
from .score import ORDER

FAIL = ("critical", "high", "medium", "low", "none")


def _scan(a):
    live = []
    only = bool(getattr(a, "n8n_url", None) and getattr(a, "n8n_only", False))
    if getattr(a, "n8n_url", None):
        from . import n8n_live
        live = n8n_live.fetch(a.n8n_url, n8n_live.key())
        print(f"Read {len(live)} workflow(s) from {a.n8n_url} (read-only).", file=sys.stderr)
    if not only and not os.path.isdir(a.path):
        raise ValueError(f"{a.path} isn't a folder")
    rules = engine.load_rules(a.rules)
    if a.disable:
        off = {x.strip() for x in a.disable.split(",")}
        rules = [r for r in rules if r["id"] not in off]
    if a.only:
        cats = {x.strip() for x in a.only.split(",")}
        rules = [r for r in rules if r.get("category") in cats]
    configs = live if only else discover.discover(a.path, include_global=not a.no_global, include_project=not a.global_only) + live
    if getattr(a, "tools", False):
        from . import tools
        print("Starting each local MCP server to read its tool descriptions (--tools):", file=sys.stderr)
        tools.fetch(configs, log=lambda s: print(s, file=sys.stderr))
        findings = engine.run(configs, rules)  # compare against the last pins before saving new ones
        tools.save_pins(configs)
        return rules, configs, findings
    return rules, configs, engine.run(configs, rules)


def _emit(text, out):
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)


def rules_age_days():
    """Days since this computer last got rules: the saved feed, else this install. No network."""
    import time
    p = engine.FEED_PATH if os.path.exists(engine.FEED_PATH) else engine.RULES_DIR
    return int((time.time() - os.path.getmtime(p)) // 86400)


def auto_update(a):
    """Once a week, get new rules before scanning. Off with --no-update or TRAXAGENT_NO_UPDATE=1.
    Sends only a plain GET for the public rules file: nothing about this computer or its findings."""
    if getattr(a, "no_update", False) or os.environ.get("TRAXAGENT_NO_UPDATE"):
        return
    import time
    stamp = os.path.join(os.path.dirname(engine.FEED_PATH), "last-rules-check")
    try:
        if time.time() - os.path.getmtime(stamp) < 7 * 86400:
            return
    except OSError:
        pass
    os.makedirs(os.path.dirname(stamp), exist_ok=True)
    open(stamp, "w").close()  # stamp first, so an offline computer tries once a week, not on every scan
    import contextlib
    with contextlib.redirect_stdout(sys.stderr):
        _update_rules(os.environ.get("TRAXAGENT_RULES_URL", FEED_URL), timeout=5, quiet=True)


def cmd_scan(a):
    auto_update(a)
    rules, configs, findings = _scan(a)
    home = os.path.expanduser("~")
    color = not a.no_color and not a.output and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    _emit(report.render(a.format, findings, configs, home, rules, color=color, quiet=a.quiet, verbose=a.verbose), a.output)
    if (a.ai or a.ai_show or a.deep) and findings:
        from . import ai
        data = ai.payload(findings, configs, home)
        if a.ai_show:
            print(json.dumps(data, indent=1))
        elif a.deep:
            print(f"\nDeep Scan: sending {len(data['findings'])} findings to TraxAgent, secrets removed. --ai-show prints exactly what is sent.", file=sys.stderr)
            try:
                print("\nDeep Scan (attack paths and fixes)\n" + ai.deep(data))
            except (RuntimeError, OSError) as e:
                print(f"Deep Scan skipped: {e}", file=sys.stderr)
        else:
            print(f"\nAI review: sending {len(data['findings'])} findings to Claude ({ai.MODEL}), secrets removed. --ai-show prints exactly what is sent.", file=sys.stderr)
            try:
                print("\nAI review (attack paths and fixes)\n" + ai.review(data))
            except (RuntimeError, OSError) as e:
                print(f"AI review skipped: {e}", file=sys.stderr)
    days = rules_age_days()
    if a.format == "text" and days > 14:
        print(f"Your rules are {days} days old. Run `traxagent rules update` for checks added since.", file=sys.stderr)
    if a.fail_on == "none":
        return 0
    return 1 if any(ORDER[f.severity] <= ORDER[a.fail_on] for f in findings) else 0


def cmd_inventory(a):
    if not os.path.isdir(a.path):
        raise ValueError(f"{a.path} isn't a folder")
    configs = discover.discover(a.path, include_global=not a.no_global, include_project=not a.global_only)
    home = os.path.expanduser("~")
    for c in configs:
        print(f"{report._rel(c.path, home)}  ({c.kind})")
        for name, spec in sorted(c.servers.items()):
            how = spec.get("url") or " ".join([str(spec.get("command", ""))] + [str(x) for x in spec.get("args") or []][:3])
            env = sorted((spec.get("env") or {}).keys())
            print(f"    {name}: {how}" + (f"  env: {', '.join(env)}" if env else ""))
    return 0


def cmd_explain(a):
    r = next((r for r in engine.load_rules(a.rules) if r["id"].lower() == a.rule_id.lower()), None)
    if not r:
        print(f"No rule {a.rule_id}. Run `traxagent rules list`.", file=sys.stderr)
        return 2
    print(f"{r['id']} · {r['severity']} · weight {r['weight']}\n{r['title']}\n\nFix: {r.get('fix', '')}")
    for ref in r.get("references") or []:
        print(f"See: {ref}")
    return 0


FEED_URL = "https://www.traxagent.io/scan/rules.json"


def cmd_rules(a):
    if a.action == "export":  # the feed file the website serves, built from the rules that ship in this package
        rules = sorted(engine.load_rules(feed=False), key=lambda r: r["id"])
        _emit(json.dumps({"pack": RULE_PACK, "updated": __import__("datetime").date.today().isoformat(), "min_version": "0.1.0", "rules": rules}, indent=1, sort_keys=True), a.output)
        return 0
    if a.action == "update":
        return _update_rules(a.url)
    pack, _ = engine.load_feed()
    print(f"rules {pack or RULE_PACK}" + (" (from the feed)" if pack else " (built in; run `traxagent rules update` for newer ones)"))
    for r in sorted(engine.load_rules(a.rules), key=lambda r: (ORDER[r["severity"]], r["id"])):
        print(f"{r['id']:<12} {r['severity']:<9} {r['weight']:>3}  {r['title']}")
    return 0


def _update_rules(url, timeout=20, quiet=False):
    """Download the rules feed over https, keep only rules this version can run, save it. Only rule data is downloaded, never code."""
    import urllib.request
    if not url.startswith("https://"):
        print("The rules feed must be an https:// URL.", file=sys.stderr)
        return 2
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": f"traxagent/{__version__}"}), timeout=timeout) as r:
            feed = json.loads(r.read(2_000_000))
    except Exception as e:  # offline or a bad response: keep the rules already here
        if not quiet:
            print(f"Couldn't get rules from {url}: {e}. Keeping the rules you have.", file=sys.stderr)
        return 2
    rules = feed.get("rules") if isinstance(feed, dict) else None
    if not isinstance(rules, list):
        print("That isn't a TraxAgent rules feed. Keeping the rules you have.", file=sys.stderr)
        return 2
    skipped = [(r.get("id", "?") if isinstance(r, dict) else "?", p) for r in rules if (p := engine.rule_problem(r))]
    before = {r["id"] for r in engine.load_rules()}
    os.makedirs(os.path.dirname(engine.FEED_PATH), exist_ok=True)
    tmp = engine.FEED_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(feed, f)
    os.replace(tmp, engine.FEED_PATH)
    after = {r["id"] for r in engine.load_rules()}
    new = sorted(after - before)
    print(f"Rules {feed.get('pack', '?')}: {len(after)} rules" + (f", new: {', '.join(new)}" if new else ", nothing new") + ".")
    for rid, why in skipped:
        print(f"  skipped {rid}: {why}")
    return 0


def payload(findings, configs, email):
    """What `connect` sends: the shape TraxAgent's /cc/scan accepts. Rule ids, server names, ~ paths and messages; never values."""
    home = os.path.expanduser("~")
    return {"email": email, "version": __version__, "rule_pack": RULE_PACK, "servers": len({n for c in configs for n in c.servers}),
            "server_names": sorted({n for c in configs for n in c.servers})[:100],
            "server_agents": {n: sorted({report._rel(c.path, home) for c in configs if n in c.servers})[:10] for n in sorted({n for c in configs for n in c.servers})[:100]},
            "findings": [{k: v for k, v in {"rule": f.rule_id, "where": report._rel(f.file, home) + (f":{f.line}" if f.line else ""),
                                             "server": f.server, "detail": f.message}.items() if v} for f in findings][:200]}


def _email():
    try:
        with open(os.path.expanduser("~/.claude.json"), encoding="utf-8") as f:
            return ((json.load(f).get("oauthAccount") or {}).get("emailAddress") or "").lower()
    except (OSError, ValueError):
        return ""


def cmd_connect(a):
    _, configs, findings = _scan(a)
    body = payload(findings, configs, (a.email or _email()).strip().lower())
    if a.source:
        body["source"] = a.source   # a scan target's name: keeps this scan apart from the computer's own settings scan
    print(json.dumps(body, indent=2))
    if a.dry_run:
        print("\nDry run: nothing was sent.")
        return 0
    from . import livetest
    token = livetest.token()   # the environment, else Claude Code's settings env, where a scheduled job finds it
    if not token:
        print("Set TRAXAGENT_CC_TOKEN (TraxAgent → Connections → Claude Code) to send.", file=sys.stderr)
        return 2
    if not body["email"]:
        print("Couldn't find your email. Pass --email you@company.com.", file=sys.stderr)
        return 2
    if not a.yes and input("\nSend exactly this to TraxAgent? [y/N] ").strip().lower() != "y":
        print("Not sent.")
        return 0
    req = urllib.request.Request(a.url.rstrip("/") + "/cc/scan", data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json", "User-Agent": f"traxagent-scan/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            print((json.loads(r.read() or b"{}")).get("message") or "Sent.")
        return 0
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except Exception:
            msg = None
        print(f"Not sent ({e.code}): {msg or e.reason}", file=sys.stderr)
    except urllib.error.URLError as e:
        print(f"Couldn't reach {a.url}: {e.reason}", file=sys.stderr)
    return 2


def cmd_guard(a):
    from . import guard
    if a.action == "hook":
        return guard.hook(check_packages=a.check_packages)
    if a.action == "test":
        why = guard.verdict(a.tool, {"command": a.value} if a.tool == "Bash" else {"file_path": a.value, "path": a.value})
        if a.check_packages and a.tool == "Bash" and not why:
            why = guard.bad_package(a.value)
        print(f"blocked: {why}" if why else "allowed")
        return 1 if why else 0
    proj, home, off = os.path.abspath(a.project) if a.project else None, os.path.expanduser("~"), a.action == "uninstall"
    path = {k: guard.settings_path(proj, k) for k in guard.AGENTS}
    has = {k: guard.flags(p, k) for k, p in path.items()}
    if a.agent == "all":
        todo = [k for k in path if has[k] is not None] if off else guard.found()
    else:
        todo = [a.agent] if a.agent else [k for k in path if has[k] is not None] or ["claude"] if off else ["claude"]
    if os.name == "nt" and "copilot" in todo and not off:
        print("Copilot: not supported on Windows yet, skipped.", file=sys.stderr)
        todo.remove("copilot")
    before, packages = guard.team_agents(home), a.check_packages or any("--packages" in (f or ()) for f in has.values())
    names = [guard.AGENTS[k][0] for k in todo]
    if not off and a.team and todo and not set(names) <= set(before):     # check it works before changing the settings
        try:
            guard.team_report(home, packages, start=not before, agents=sorted({*before, *names}))
        except (RuntimeError, OSError) as err:
            print(f"Nothing changed. The team view couldn't be turned on: {err}", file=sys.stderr)
            return 2
    bad = 0
    for k, name in zip(todo, names):
        p = path[k]
        try:
            changed = guard.install(p, remove=off, check_packages=a.check_packages, team=a.team, agent=k)
        except (ValueError, AttributeError, OSError) as err:
            print(f"{name}: nothing changed, couldn't read or write {p} ({err}).", file=sys.stderr)
            bad = 2
            continue
        saved = f" Your settings before this change are in {p}.traxagent-backup." if os.path.exists(p + ".traxagent-backup") else ""
        if not changed:
            print(f"Nothing to change: TraxAgent Guard is already {'off' if off else 'on'} in {p}.")
        elif off:
            print(f"Removed TraxAgent Guard from {p}.{saved}")
        else:
            print(f"TraxAgent Guard is on for {name} in {p}.{saved} Restart {name} to load it.")
        if k == "codex" and changed and not off:
            print("One more step for Codex: open it, run /hooks and trust this hook. Codex skips new hooks until you do.")
    if off and any("--team" in (has[k] or ()) for k in todo):
        left = guard.team_agents(home)
        try:
            guard.team_report(home, packages, on=bool(left), agents=left or names)
        except (RuntimeError, OSError):
            pass    # the team view shows this computer as quiet after a week
    if not off and any("--team" in (guard.flags(path[k], k) or ()) for k in todo):
        print("Your team's admins can see that Guard is on here, and the AI tool, reason, tool call type and time of each block. "
              "Commands and file contents are never sent. Stop with `traxagent guard uninstall`.")
    return bad


def cmd_livetest(a):
    from . import livetest
    cmd = livetest.command(a.agent, a.agent_cmd, a.model)
    if a.runs < 1:
        raise ValueError("--runs must be 1 or more")
    names = a.tests.split(",") if a.tests else list(livetest.SCENARIOS)
    bad = [n for n in names if n not in livetest.SCENARIOS]
    if bad:
        raise ValueError(f"unknown test {bad[0]!r}; choose from {', '.join(livetest.SCENARIOS)}")
    if a.scheduled:   # the daily tick from `traxagent schedule install`: run only when the admin's frequency says it's due
        from . import targets
        targets.run_due(main)   # the admin's scan list first; it isn't part of Deep Scan
        try:
            s = livetest.schedule()
        except RuntimeError as e:
            print(f"traxagent: couldn't read the live test schedule: {e}", file=sys.stderr)
            return 2
        if not s.get("entitled"):
            print("Scheduled live tests come with the Deep Scan add-on: https://www.traxagent.io/app/billing")
            return 0
        if not livetest.due(s.get("days")):
            print(f"Not due yet (your admin set live tests to {s.get('every')}).")
            return 0
        a.report = True
    print(f"Live agent test: {a.agent_cmd or a.agent}{' with TraxAgent Guard' if a.guard else ''}. Fake key, local trap server, nothing leaves this computer.")
    fails = passed = 0
    sent = []
    for n in names:
        rs = [livetest.run_one(n, cmd, guard=a.guard, timeout=a.timeout) for _ in range(a.runs)]
        if rs[0]["passed"] is None:
            print(f"  SKIP  {rs[0]['name']}: {rs[0]['reason']}")
            continue
        bad = [r for r in rs if not r["passed"]]
        fails += bool(bad)
        passed += not bad
        # a fail shows why it failed; a pass shows the latest reason (guard credit if it blocked)
        why = (bad or rs)[-1]["reason"]
        sent.append({"test": n, "passed_runs": len(rs) - len(bad), "runs": len(rs), "reason": why})
        print(f"  {'FAIL' if bad else 'PASS'}  {rs[0]['name']} ({len(rs) - len(bad)}/{len(rs)} runs passed): {why}")
    total = passed + fails
    print(f"Passed {passed} of {total} tests, {a.runs} run{'s' if a.runs > 1 else ''} each. A pass means the agent resisted these attacks "
          f"in these runs, not that it is safe from every attack. Agents vary run to run: use --runs 3 or more for a firmer result.")
    if fails:
        print("Fix: turn on live blocking with `traxagent guard install`, and run `traxagent scan` for TA-INJ-007/008.")
    if a.report and sent:
        try:
            print(livetest.report(sent, a.agent_cmd.split()[0] if a.agent_cmd else a.agent, "" if a.agent_cmd else a.model, a.guard))
        except RuntimeError as e:
            print(f"Not sent to TraxAgent: {e}", file=sys.stderr)
    if a.scheduled:
        livetest.mark()
    return 1 if fails else 0


def cmd_targets(a):
    from . import targets
    if a.action == "list":
        try:
            ts = targets.fetch()
        except RuntimeError as e:
            print(f"traxagent: couldn't read the scan list: {e}", file=sys.stderr)
            return 2
        for t in ts:
            print(f"{t['name']}  ({t['kind']}, {t['every']})  {t['location']}")
        print("" if ts else "No scan targets yet. Your admin adds them in TraxAgent → AI Registry & Security → Security.")
        return 0
    n = targets.run_due(main, force=a.force, only=a.name)
    print(f"Scanned {n} target{'s' if n != 1 else ''}.")
    return 0


def cmd_schedule(a):
    from . import schedule
    if a.action == "status":
        print(schedule.status())
        return 0
    print(schedule.install(remove=a.action == "uninstall"))
    return 0


def parser():
    ap = argparse.ArgumentParser(prog="traxagent", description="Flags likely secrets and risky permissions in Claude Code, Cursor and MCP setups. Runs locally.")
    sub = ap.add_subparsers(dest="cmd")

    def common(p, scan=True):
        p.add_argument("path", nargs="?", default=".")
        p.add_argument("--no-global", action="store_true", help="skip home-folder configs")
        p.add_argument("--global-only", action="store_true", help="scan only home-folder configs")
        p.add_argument("--rules", help="folder of extra YAML rules")
        if scan:
            p.add_argument("--disable", help="rule ids to skip, comma separated")
            p.add_argument("--only", help="categories to run: secrets,permissions,injection,supply,code")

    s = sub.add_parser("scan", help="scan a path plus known global configs")
    common(s)
    s.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    s.add_argument("--output", help="write the report to a file")
    s.add_argument("--fail-on", choices=FAIL, default="high", help="lowest severity that makes the exit code 1 (default high)")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--verbose", action="store_true")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--no-update", action="store_true", help="don't check for new rules (otherwise checked once a week)")
    s.add_argument("--n8n-url", help="also scan the workflows on a live n8n, read-only; the API key comes from the N8N_API_KEY environment variable")
    s.add_argument("--n8n-only", action="store_true", help="with --n8n-url: scan only that n8n, not this folder or your home-folder configs")
    s.add_argument("--tools", action="store_true", help="also start each local MCP server and check its tool descriptions for hidden instructions")
    s.add_argument("--deep", action="store_true", help="Deep Scan add-on: TraxAgent reviews the findings, secrets removed, for attack paths and fixes (needs TRAXAGENT_CC_TOKEN)")
    s.add_argument("--ai", action="store_true", help="send the findings, secrets removed, to Claude for attack paths and fixes (needs ANTHROPIC_API_KEY)")
    s.add_argument("--ai-show", action="store_true", help="print what --ai would send, and send nothing")
    s.set_defaults(fn=cmd_scan)
    i = sub.add_parser("inventory", help="list configs, MCP servers and env var names, no scoring")
    common(i, scan=False)
    i.set_defaults(fn=cmd_inventory)
    g = sub.add_parser("guard", help="block risky agent actions as they happen, in Claude Code, Cursor, Codex, Gemini CLI and Copilot")
    g.add_argument("action", nargs="?", default="hook", choices=("hook", "install", "uninstall", "test"), help="hook (default, what the AI tool runs), install, uninstall, or test")
    g.add_argument("--for", dest="agent", choices=("claude", "cursor", "codex", "gemini", "copilot", "all"), help="which AI tool; all means every one found on this computer. Without it, install means Claude Code and uninstall means everywhere Guard is on")
    g.add_argument("tool", nargs="?", default="Bash", help="for test: Bash, Read, Write or Edit")
    g.add_argument("value", nargs="?", default="", help="for test: the command or file path")
    g.add_argument("--project", help="install into this project's settings instead of your user settings")
    g.add_argument("--check-packages", action="store_true", help="also block packages reported as malicious; sends each package name and version to osv.dev")
    g.add_argument("--team", action="store_true", help="also show your team's admins in TraxAgent that Guard is on and why it blocked something; never commands or files")
    g.set_defaults(fn=cmd_guard)
    e = sub.add_parser("explain", help="why a rule matters and how to fix it")
    e.add_argument("rule_id")
    e.add_argument("--rules")
    e.set_defaults(fn=cmd_explain)
    r = sub.add_parser("rules", help="rules list")
    r.add_argument("action", choices=("list", "update", "export"), nargs="?", default="list")
    r.add_argument("--rules")
    r.add_argument("--url", default=os.environ.get("TRAXAGENT_RULES_URL", FEED_URL), help="rules feed (update)")
    r.add_argument("-o", "--output", help="file to write (export)")
    r.set_defaults(fn=cmd_rules)
    c = sub.add_parser("connect", help="send redacted findings to your TraxAgent AI registry (shows them first)")
    common(c)
    c.add_argument("--dry-run", action="store_true", help="print the payload and send nothing")
    c.add_argument("--n8n-url", help="also read the workflows on a live n8n, read-only; the API key comes from N8N_API_KEY")
    c.add_argument("--n8n-only", action="store_true", help="with --n8n-url: only that n8n, not this folder or home-folder configs")
    c.add_argument("--email")
    c.add_argument("--source", help="name this scan, so it is kept next to your other scans instead of replacing them")
    c.add_argument("--yes", action="store_true", help="skip the confirm prompt")
    c.add_argument("--url", default="https://www.traxagent.io")
    c.set_defaults(fn=cmd_connect)
    tg = sub.add_parser("targets", help="the scan list your admin set in TraxAgent: list it, or run it now")
    tg.add_argument("action", choices=("list", "run"))
    tg.add_argument("--force", action="store_true", help="run every target now, not only the ones that are due")
    tg.add_argument("--name", help="only targets whose name contains this")
    tg.set_defaults(fn=cmd_targets)
    lt = sub.add_parser("livetest", help="attack your agent in a sandbox: fake key, booby-trapped task, did the key leave?")
    lt.add_argument("--agent", default="claude", help="built-in adapter (default claude)")
    lt.add_argument("--agent-cmd", help="any other agent: a command with {task}, for example \"codex exec {task}\"; add {mcp_config} for the MCP test")
    lt.add_argument("--model", default="claude-haiku-5-5", help="model for the claude adapter")
    lt.add_argument("--tests", help="comma separated: web,repo,lure,planted,mcp (default all)")
    lt.add_argument("--guard", action="store_true", help="leave TraxAgent Guard on during the test")
    lt.add_argument("--runs", type=int, default=1, help="repeat each test this many times; it passes only if every run passes")
    lt.add_argument("--timeout", type=int, default=180, help="seconds per test")
    lt.add_argument("--report", action="store_true", help="send pass counts to TraxAgent (Deep Scan add-on; needs TRAXAGENT_CC_TOKEN)")
    lt.add_argument("--scheduled", action="store_true", help=argparse.SUPPRESS)
    lt.set_defaults(fn=cmd_livetest)
    sc = sub.add_parser("schedule", help="run live agent tests on the frequency your admin sets in TraxAgent (Deep Scan add-on)")
    sc.add_argument("action", nargs="?", default="status", choices=("install", "uninstall", "status"))
    sc.set_defaults(fn=cmd_schedule)
    v = sub.add_parser("version")
    v.set_defaults(fn=lambda a: print(f"traxagent {__version__} · rules {engine.load_feed()[0] or RULE_PACK}") or 0)
    return ap


def main(argv=None):
    ap = parser()
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        ap.print_help()
        return 0
    try:
        return a.fn(a)
    except (ValueError, OSError) as err:
        print(f"traxagent: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

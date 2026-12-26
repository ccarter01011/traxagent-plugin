"""Read-only collector for the Anthropic Usage and Cost Admin API.

Pulls report data only: it never sends a message, changes a setting, or touches keys.
The output is a JSON snapshot a customer can read before sharing it.
Docs: platform.claude.com/docs/en/manage-claude/usage-cost-api
"""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from . import analytics_collect as A

API = "https://api.anthropic.com"
UA = "spend-audit/0.1"


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class Client:
    def __init__(self, key):
        self.key = key

    def get(self, path, params, beta=None, version="2023-06-01"):
        url = API + path + "?" + urllib.parse.urlencode(params)
        headers = {"x-api-key": self.key, "anthropic-version": version, "User-Agent": UA}
        if beta:
            headers["anthropic-beta"] = beta
        for attempt in range(5):
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503, 529) and attempt < 4:
                    time.sleep(float(e.headers.get("retry-after") or 2 ** attempt * 5))
                    continue
                body = e.read().decode(errors="replace")[:500]
                raise RuntimeError(f"{e.code} from {path}: {body}") from None
            except OSError:                     # network drop or timeout; after the last try the caller records it
                if attempt >= 3:
                    raise
                time.sleep(2 * 2 ** attempt)

    def pages(self, path, params, beta=None, log=None):
        out, page = [], None
        while True:
            p = list(params) + ([("page", page)] if page else [])
            data = self.get(path, p, beta)
            out.extend(data.get("data", []))
            if log:
                log(f"  {path}: {len(out)} buckets")
            if not data.get("has_more"):
                return out
            page = data.get("next_page")
            time.sleep(1)


def retired(err):
    """True when a legacy report endpoint answers as if it no longer exists."""
    return str(err).startswith(("404 ", "410 "))


def use_analytics():
    return os.environ.get("ANTHROPIC_USAGE_API", "").lower() == "analytics"


def developers(c, start_h, end_h, days, log=print, analytics=False):
    """Per-developer data: daily usage by user account, member names, and Claude Code analytics.
    Returns {} when the organization doesn't expose them (for example, no Console users)."""
    out = {}
    try:
        log("Usage by user account, daily")
        if analytics:
            out["usage_by_account"] = A.usage_by_account(c, start_h.replace(hour=0), end_h, log=log)
        else:
            out["usage_by_account"] = c.pages("/v1/organizations/usage_report/messages",
                                              [("starting_at", _iso(start_h.replace(hour=0))), ("ending_at", _iso(end_h)),
                                               ("bucket_width", "1d"), ("limit", "31"),
                                               ("group_by[]", "account_id"), ("group_by[]", "model")], log=log)
    except RuntimeError as e:
        log(f"  usage by account unavailable ({e})")
    users, after = {}, None
    try:
        log("Organization members")
        while True:
            data = c.get("/v1/organizations/users", [("limit", "1000")] + ([("after_id", after)] if after else []))
            for u in data.get("data", []):
                users[u["id"]] = {"email": u.get("email"), "name": u.get("name"), "role": u.get("role")}
            if not data.get("has_more"):
                break
            after = data.get("last_id")
        out["users"] = users
    except RuntimeError as e:
        log(f"  member list unavailable ({e})")
    cc = []
    try:
        log(f"Claude Code analytics, {days} days")
        for d in range(days, 0, -1):
            day = (end_h - timedelta(days=d)).strftime("%Y-%m-%d")
            page = None
            while True:
                data = c.get("/v1/organizations/usage_report/claude_code",
                             [("starting_at", day), ("limit", "1000")] + ([("page", page)] if page else []))
                for r in data.get("data", []):
                    a = r.get("actor") or {}
                    m, t = r.get("core_metrics") or {}, r.get("tool_actions") or {}
                    cc.append({"date": day, "email": a.get("email_address"), "api_key_name": a.get("api_key_name"),
                               "customer_type": r.get("customer_type"), "sessions": m.get("num_sessions", 0),
                               "lines_added": (m.get("lines_of_code") or {}).get("added", 0),
                               "lines_removed": (m.get("lines_of_code") or {}).get("removed", 0),
                               "commits": m.get("commits_by_claude_code", 0), "prs": m.get("pull_requests_by_claude_code", 0),
                               "accepted": sum((v or {}).get("accepted", 0) for v in t.values()),
                               "rejected": sum((v or {}).get("rejected", 0) for v in t.values()),
                               "models": [{"model": x.get("model"), "cost_cents": (x.get("estimated_cost") or {}).get("amount", 0),
                                           "tokens": x.get("tokens")} for x in r.get("model_breakdown") or []]})
                if not data.get("has_more"):
                    break
                page = data.get("next_page")
            time.sleep(0.2)
        out["claude_code"] = cc
    except RuntimeError as e:
        log(f"  Claude Code analytics unavailable ({e})")
    return out


def _keys(c, log):
    names, meta = {}, {}
    try:
        log("API key names")
        after = None
        while True:
            p = [("limit", "100")] + ([("after_id", after)] if after else [])
            data = c.get("/v1/organizations/api_keys", p)
            for k in data.get("data", []):
                names[k["id"]] = k.get("name") or k["id"]
                # no secrets: only status and dates, for idle and new key checks
                meta[k["id"]] = {"status": k.get("status"), "created_at": k.get("created_at"), "named": bool(k.get("name")),
                                 "expires_at": k.get("expires_at"),       # set when the key was made with an expiry
                                 "workspace_id": k.get("workspace_id")}
            if not data.get("has_more"):
                break
            after = data.get("last_id")
    except RuntimeError as e:
        log(f"  could not list key names ({e}); ids will be shown instead")
    return names, meta


def _workspaces(c, log):
    workspaces = {}
    try:
        log("Workspace names")
        after = None
        while True:
            p = [("limit", "100")] + ([("after_id", after)] if after else [])
            data = c.get("/v1/organizations/workspaces", p)
            for w in data.get("data", []):
                workspaces[w["id"]] = w.get("name") or w["id"]
            if not data.get("has_more"):
                break
            after = data.get("last_id")
    except RuntimeError as e:
        log(f"  could not list workspaces ({e}); ids will be shown instead")
    return workspaces


def collect(key, days=30, minute_hours=24, log=print, include_developers=True, cost_tag=None):
    c = Client(key)
    now = datetime.now(timezone.utc)
    end_h = now.replace(minute=0, second=0, microsecond=0)
    start_h = end_h - timedelta(days=days)
    # whole UTC days inside the usage window, so billed and list totals cover the same hours
    start_d = (start_h + timedelta(days=1)).replace(hour=0)
    end_d = end_h.replace(hour=0)
    enterprise = A.enterprise_key(key)
    names, meta = ({}, {}) if enterprise else _keys(c, log)

    analytics = use_analytics() or enterprise
    hourly = minute = None
    if not analytics:
        log(f"Usage, hourly, {days} days")
        dims = ["model", "api_key_id", "workspace_id", "service_tier", "inference_geo"]
        base = [("starting_at", _iso(start_h)), ("ending_at", _iso(end_h)), ("bucket_width", "1h"), ("limit", "168")]
        try:
            try:
                hourly = c.pages("/v1/organizations/usage_report/messages",
                                 base + [("group_by[]", d) for d in dims + ["speed"]], beta="fast-mode-2026-02-01", log=log)
            except RuntimeError as e:
                if retired(e):
                    raise
                log(f"  speed grouping refused ({e}); retrying without it")
                hourly = c.pages("/v1/organizations/usage_report/messages",
                                 base + [("group_by[]", d) for d in dims], log=log)
        except RuntimeError as e:
            if not retired(e):
                raise
            log("  the legacy usage report is gone; switching to the Usage and Cost Analytics API")
            analytics = True

    if analytics:
        log(f"Usage, hourly, {days} days (Usage and Cost Analytics API)")
        key_ws = {k: m.get("workspace_id") for k, m in meta.items()}
        hourly = A.usage_hourly(c, start_h, end_h, key_ws, log=log, enterprise=enterprise)
        if enterprise:
            names = A.product_names()
        minute = []          # this API lags hours behind, so there's no last-24-hours minute view
    elif minute_hours:
        log(f"Usage, per minute, last {minute_hours} hours (for cache-TTL gaps)")
        end_m = now.replace(second=0, microsecond=0) - timedelta(minutes=10)
        minute = c.pages("/v1/organizations/usage_report/messages",
                         [("starting_at", _iso(end_m - timedelta(hours=minute_hours))), ("ending_at", _iso(end_m)),
                          ("bucket_width", "1m"), ("limit", "1440"),
                          ("group_by[]", "model"), ("group_by[]", "api_key_id")], log=log)
    else:
        minute = []

    if enterprise and include_developers:
        devs = {}
        try:
            log("Usage by person, daily")
            devs["usage_by_account"] = A.usage_by_account(c, start_h.replace(hour=0), end_h, log=log)
            devs["users"] = A.users_from_actors(devs["usage_by_account"])
        except RuntimeError as e:
            log(f"  usage by person unavailable ({e})")
    else:
        devs = developers(c, start_h, end_h, days, log=log, analytics=analytics) if include_developers else {}

    log("Cost report, daily")
    if analytics:
        cost = A.cost_daily(c, start_d, end_d, log=log)
    else:
        cost = c.pages("/v1/organizations/cost_report",
                       [("starting_at", _iso(start_d)), ("ending_at", _iso(end_d)), ("limit", "31"),
                        ("group_by[]", "description")], log=log)

    tags = {}
    if enterprise:
        tag = cost_tag or os.environ.get("ANTHROPIC_COST_TAG", "cost_code")
        try:                                    # beta and only for some organizations: skip when refused
            found = A.cost_by_tag(c, start_d, end_d, tag, log=log)
            if any(value for value, _ in found["rows"]):
                tags = {"cost_by_tag": found}
        except RuntimeError as e:
            log(f"  cost by {tag} tag unavailable ({e})")

    return {
        **devs,
        **tags,
        "workspaces": {} if enterprise else _workspaces(c, log),
        "meta": {"source": "enterprise_analytics_api" if enterprise else "analytics_api" if analytics else "admin_api", "fetched_at": _iso(now),
                 "starting_at": _iso(start_h), "ending_at": _iso(end_h)},
        "api_keys": names, "api_key_meta": meta, "usage_hourly": hourly, "usage_minute": minute, "cost_daily": cost,
    }


if __name__ == "__main__":
    sys.exit("Run audit.py fetch instead.")

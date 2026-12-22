"""Read-only collector for Anthropic's Usage and Cost Analytics API (beta).

The legacy usage_report and cost_report endpoints are still the main source: their data arrives
within minutes, while this API refreshes every 4 to 24 hours. collect.collect() switches here
when the legacy endpoints are retired (404 or 410), or when ANTHROPIC_USAGE_API=analytics is set.

Rows come back ranked, one per combination of dimensions, so they're regrouped into the legacy
bucket shape ({starting_at, ending_at, results: [...]}) and the rest of the audit reads them unchanged.
Docs: platform.claude.com/docs/en/manage-claude/usage-cost-analytics-api
"""

import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

BETA = "analytics-usage-cost-2026-08-24"
VERSION = "2026-10-21"
USAGE, COST = "/v1/organizations/analytics/usage", "/v1/organizations/analytics/cost"
MAX_SPAN = timedelta(days=31)
EARLIEST = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _rows(c, path, params, start, end, log=None):
    """Every row between start and end, split into requests of at most 31 days."""
    start = max(start, EARLIEST, datetime.now(timezone.utc) - timedelta(days=364))
    out, a = [], start
    while a < end:
        b = min(a + MAX_SPAN, end)
        page = None
        while True:
            p = [("starting_at", _iso(a)), ("ending_at", _iso(b)), ("limit", "1000")] + list(params) + ([("page", page)] if page else [])
            data = c.get(path, p, beta=BETA, version=VERSION)
            out.extend(data.get("data") or [])
            if log:
                log(f"  {path}: {len(out)} rows")
            if not data.get("has_more"):
                break
            page = data.get("next_page")
            time.sleep(0.5)
        a = b
    return out


def _buckets(rows, flatten):
    """Regroup ranked rows into time buckets, oldest first, like the legacy reports."""
    by_t = OrderedDict()
    for r in sorted(rows, key=lambda r: r["starting_at"]):
        b = by_t.setdefault(r["starting_at"], {"starting_at": r["starting_at"], "ending_at": r["ending_at"], "results": []})
        b["results"].append(flatten(r))
    return list(by_t.values())


PRODUCTS = {"chat": "Claude chat", "claude_code": "Claude Code", "cowork": "Cowork", "claude_tag": "Claude in Slack",
            "excel": "Claude for Excel", "chrome": "Claude in Chrome"}


def enterprise_key(key):
    """Claude Enterprise Analytics keys come from claude.ai, not the Console: anything that isn't an Admin or personal key."""
    return key.startswith("sk-ant-") and not key.startswith(("sk-ant-admin", "sk-ant-usr", "sk-ant-api"))


def product_key(product):
    """Enterprise usage has no API keys, so each Claude product stands in for one."""
    return "product:" + (product or "other")


def product_names():
    return {product_key(k): v for k, v in PRODUCTS.items()} | {product_key(None): "Other Claude use"}


def _usage_result(r, key_ws=None):
    g, u = r.get("group") or {}, r.get("usage") or {}
    actor = g.get("actor") or {}
    out = {
        "model": g.get("model"),
        "api_key_id": g.get("api_key_id") or (product_key(g.get("product")) if "product" in (key_ws or {}).get("__dims", ()) else None),
        "workspace_id": g.get("workspace_id") or (key_ws or {}).get(g.get("api_key_id")),
        "service_tier": g.get("service_tier") or "standard",               # legacy wrote "standard" where this writes null
        "inference_geo": g.get("inference_geo") or "not_available",
        "speed": g.get("speed"), "context_window": g.get("context_window"),
        "account_id": actor.get("user_id"),
        "_actor": actor or None,
        "uncached_input_tokens": u.get("uncached_input_tokens") or 0,
        "cache_creation": {"ephemeral_5m_input_tokens": (u.get("cache_creation") or {}).get("ephemeral_5m_input_tokens") or 0,
                           "ephemeral_1h_input_tokens": (u.get("cache_creation") or {}).get("ephemeral_1h_input_tokens") or 0},
        "cache_read_input_tokens": u.get("cache_read_input_tokens") or 0,
        "output_tokens": u.get("output_tokens") or 0,
        "server_tool_use": u.get("server_tool_use") or {},
        "num_model_requests": u.get("requests") or 0,
    }
    return out


def _cost_result(r):
    g, c = r.get("group") or {}, r.get("cost") or {}
    model, tt = g.get("model"), g.get("token_type")
    return {"amount": c.get("amount") or "0", "list_amount": c.get("list_amount"), "currency": c.get("currency") or "USD",
            "model": model, "cost_type": g.get("cost_type"), "token_type": tt,
            "service_tier": g.get("service_tier"), "context_window": g.get("context_window"),
            "inference_geo": g.get("inference_geo"), "speed": g.get("speed"),
            "description": " · ".join(x for x in (model, g.get("cost_type"), tt) if x) or "Other"}


def usage_hourly(c, start, end, key_ws, log=None, enterprise=False):
    # five dimensions at most; the workspace comes from each key's own workspace instead.
    # Enterprise has no API keys or workspaces, so it groups by Claude product instead.
    dims = ["model", "product" if enterprise else "api_key_id", "service_tier", "inference_geo", "speed"]
    ctx = dict(key_ws or {}, __dims=("product",) if enterprise else ())
    rows = _rows(c, USAGE, [("time_bucket_width", "1h")] + [("group_by[]", d) for d in dims], start, end, log)
    return _buckets(rows, lambda r: _usage_result(r, ctx))


def users_from_actors(buckets):
    """Names for the developer view, from whatever the actor rows carry (Enterprise keys can't list members)."""
    out = {}
    for b in buckets:
        for r in b["results"]:
            if r.get("account_id") and r.get("_actor"):
                a = r["_actor"]
                out[r["account_id"]] = {"email": a.get("email_address") or a.get("email"), "name": a.get("name") or a.get("user_name"), "role": None}
    return out


def usage_by_account(c, start, end, log=None):
    rows = _rows(c, USAGE, [("time_bucket_width", "1d"), ("group_by[]", "actor"), ("group_by[]", "model")], start, end, log)
    return _buckets([r for r in rows if ((r.get("group") or {}).get("actor") or {}).get("user_id")], _usage_result)


def cost_daily(c, start, end, log=None):
    dims = ["model", "cost_type", "token_type", "service_tier", "context_window"]
    rows = _rows(c, COST, [("time_bucket_width", "1d")] + [("group_by[]", d) for d in dims], start, end, log)
    return _buckets(rows, _cost_result)


def cost_by_tag(c, start, end, tag, log=None):
    """Spend per value of one chat/session/project tag, such as a cost code. Beta, eligible Claude Enterprise only.
    "" is usage with no value. Amounts arrive in cents."""
    totals = {}
    for r in _rows(c, COST, [("group_by[]", f"tags.claude_apps[{tag}]")], start, end, log):
        value = (((r.get("group") or {}).get("tags") or {}).get("claude_apps") or {}).get(tag) or ""
        totals[value] = totals.get(value, 0.0) + float((r.get("cost") or {}).get("amount") or 0) / 100
    return {"key": tag, "starting_at": _iso(start), "ending_at": _iso(end),
            "rows": sorted(([v, round(usd, 2)] for v, usd in totals.items()), key=lambda x: -x[1])}


def test(c):
    """One small read; raises RuntimeError like the legacy test does."""
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    c.get(USAGE, [("starting_at", _iso(today - timedelta(days=2))), ("ending_at", _iso(today)), ("limit", "1")],
          beta=BETA, version=VERSION)

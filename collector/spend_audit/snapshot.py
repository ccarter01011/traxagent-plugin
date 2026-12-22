"""Snapshot layout, merging, and the single row shape the analyzer works on.

A snapshot is one JSON file. Anthropic data sits at the top level exactly as the Admin API
returns it, so snapshots made before OpenAI support still load. OpenAI data sits under "openai",
also exactly as returned:

  {"meta": {...}, "api_keys": {...}, "usage_hourly": [...], "usage_minute": [...], "cost_daily": [...],
   "openai": {"meta": {...}, "api_keys": {...}, "projects": {...}, "bucket_width": "1h",
              "usage": [...completions usage buckets...], "costs": [...cost buckets...]}}

Normalized rows use the Anthropic result field names plus "provider", "t" (bucket start) and
"width_h" (bucket width in hours). OpenAI fields map as:
  input_uncached_tokens        -> uncached_input_tokens
  input_cached_tokens          -> cache_read_input_tokens
  input_cache_write_tokens     -> cache_creation.ephemeral_5m_input_tokens  (30-minute retention)
  input_cache_write_12h_tokens -> cache_creation.ephemeral_1h_input_tokens  (12-hour retention)
  batch=true / service_tier    -> service_tier: standard | batch | flex | fast | ultrafast | ...
"""

from datetime import datetime, timedelta, timezone

from . import pricing as P
from . import gemini_pricing as G

PROVIDERS = ("anthropic", "openai", "google")


def _iso_t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _unix_t(x):
    return datetime.fromtimestamp(int(x), tz=timezone.utc)


def has(snap, prov):
    if prov == "anthropic":
        return bool(snap.get("usage_hourly"))
    if prov == "google":
        return bool((snap.get("gemini") or {}).get("usage"))
    return bool((snap.get("openai") or {}).get("usage"))


def providers(snap):
    return [p for p in PROVIDERS if has(snap, p)]


# ---------- usage rows ----------
def anthropic_rows(buckets):
    rows = []
    for b in buckets or []:
        t = _iso_t(b["starting_at"])
        width = (_iso_t(b["ending_at"]) - t).total_seconds() / 3600 if b.get("ending_at") else 1.0     # Bedrock buckets are whole days
        for r in b.get("results", []):
            row = dict(r)
            row.update(t=t, provider="anthropic", width_h=width)
            rows.append(row)
    return rows


def _openai_tier(r):
    if r.get("batch") is True:
        return "batch"
    st = (r.get("service_tier") or "").lower()
    w = str(r.get("completion_window") or "").lower()
    for h in ("8h", "2h"):        # Responses API background completion windows, however the report spells them
        if h in st or w == h:
            return "window_" + h
    if "private" in st:           # shortcut: the usage report's exact label for Private Inference isn't published; match on the word, tighten when it is
        return "private_inference"
    if st in ("", "default", "auto", "standard"):
        return "standard"
    if st == "priority":          # renamed to Fast mode on 2026-07-30
        return "fast"
    return st


def openai_row(r):
    cached = r.get("input_cached_tokens") or 0
    w30 = r.get("input_cache_write_tokens") or 0
    w12 = r.get("input_cache_write_12h_tokens") or 0
    uncached = r.get("input_uncached_tokens")
    if uncached is None:
        uncached = max(0, (r.get("input_tokens") or 0) - cached - w30 - w12)
    return {
        "provider": "openai",
        "api_key_id": r.get("api_key_id"), "project_id": r.get("project_id"), "model": r.get("model"),
        "service_tier": _openai_tier(r), "inference_geo": None, "speed": None,
        "uncached_input_tokens": uncached,
        "cache_read_input_tokens": cached,
        "cache_creation": {"ephemeral_5m_input_tokens": w30, "ephemeral_1h_input_tokens": w12},
        "output_tokens": r.get("output_tokens") or 0,
        "num_model_requests": r.get("num_model_requests") or 0,
    }


def openai_rows(buckets):
    rows = []
    for b in buckets or []:
        t = _unix_t(b["start_time"])
        width = (int(b["end_time"]) - int(b["start_time"])) / 3600.0
        for r in b.get("results", []):
            row = openai_row(r)
            row.update(t=t, width_h=width)
            rows.append(row)
    return rows


GEMINI_TIER = {"batch": "batch", "flex": "flex", "priority": "priority"}


def gemini_rows(usage):
    """Gemini billing lines (day, project, model, kind, tier, tokens, cost) -> one daily row per day, project, model and tier.
    The project stands in for the API key: Google bills Gemini per Cloud project, not per key."""
    agg = {}
    for u in usage or []:
        if u.get("kind") == "storage" or not u.get("day") or u.get("model") not in G.PRICES:
            continue                      # no list price (Lyria songs, a brand-new model): its dollars count via cost_rows only
        k = (u["day"], u.get("project") or "", u["model"], u.get("tier") or "standard")
        a = agg.setdefault(k, {"uncached_input_tokens": 0.0, "cache_read_input_tokens": 0.0, "output_tokens": 0.0})
        a[{"input": "uncached_input_tokens", "cache": "cache_read_input_tokens", "output": "output_tokens", "thinking": "output_tokens"}[u["kind"]]] += float(u.get("tokens") or 0)
    out = []
    for (day, proj, model, tier), a in agg.items():
        t = datetime.fromisoformat(str(day)[:10]).replace(tzinfo=timezone.utc)
        out.append({"provider": "google", "t": t, "width_h": 24.0, "api_key_id": "gm:" + proj if proj else None, "project_id": proj or None,
                    "model": model, "service_tier": GEMINI_TIER.get(tier, "standard"), "inference_geo": None, "speed": None,
                    "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}, "num_model_requests": 0, **a})
    return out


def rows(snap):
    """Every hourly (or coarser) usage row in the snapshot, all providers, one shape."""
    return (anthropic_rows(snap.get("usage_hourly")) + openai_rows((snap.get("openai") or {}).get("usage"))
            + gemini_rows((snap.get("gemini") or {}).get("usage")))


def window_days(snap):
    """Days of usage each provider's data covers."""
    out = {}
    if has(snap, "anthropic"):
        out["anthropic"] = len(snap["usage_hourly"]) / 24.0
    if has(snap, "openai"):
        b = snap["openai"]["usage"]
        lo = min(int(x["start_time"]) for x in b)
        hi = max(int(x["end_time"]) for x in b)
        out["openai"] = (hi - lo) / 86400.0
    if has(snap, "google"):
        days = sorted({str(u["day"])[:10] for u in snap["gemini"]["usage"] if u.get("day")})
        if days:
            out["google"] = (datetime.fromisoformat(days[-1]) - datetime.fromisoformat(days[0])).days + 1.0
    return out


def key_meta(snap):
    return {**(snap.get("api_key_meta") or {}), **((snap.get("openai") or {}).get("api_key_meta") or {})}


def key_names(snap):
    gm = {"gm:" + p: f"Gemini · {p}" for p in {u.get("project") for u in ((snap.get("gemini") or {}).get("usage") or [])} if p}
    return {**(snap.get("api_keys") or {}), **((snap.get("openai") or {}).get("api_keys") or {}), **gm}


# ---------- cost rows ----------
def spend_kind(kind):
    """Plain name for a cost line the usage data can't explain. Anthropic hasn't documented the session-runtime label, so match loosely."""
    k = (kind or "").lower()
    for words, name in ((("session",), "Managed Agents session runtime"), (("code_execution", "code execution"), "code execution"),
                        (("web_search", "web search"), "web search"), (("web_fetch", "web fetch"), "web fetch"),
                        (("embedding",), "embeddings"), (("image",), "images"), (("audio", "transcri", "tts"), "audio"), (("storage",), "storage"), (("realtime", "gpt-live"), "realtime")):
        if any(w in k for w in words):
            return name
    return "other"


def cost_rows(snap):
    """Billed dollars per day, both providers: {provider, t, t_end, usd, model, tokens}.
    tokens is False for spend the usage data can't explain (tools, storage, images, ...)."""
    out = []
    for b in snap.get("cost_daily") or []:
        t, te = _iso_t(b["starting_at"]), _iso_t(b["ending_at"])
        for c in b.get("results", []):
            out.append({"provider": "anthropic", "t": t, "t_end": te, "usd": float(c["amount"]) / 100.0,
                        "model": c.get("model"), "tokens": c.get("cost_type") in (None, "tokens"),
                        "kind": c.get("cost_type") or c.get("description")})
    for b in (snap.get("openai") or {}).get("costs") or []:
        t, te = _unix_t(b["start_time"]), _unix_t(b["end_time"])
        for c in b.get("results", []):
            # line_item reads like "gpt-6-astra, input_tokens"; the model is the part before the comma
            item = c.get("line_item") or ""
            model = item.split(",")[0].strip() or None
            out.append({"provider": "openai", "t": t, "t_end": te,
                        "usd": float((c.get("amount") or {}).get("value") or 0),
                        "model": model, "tokens": P.provider(model) == "openai", "line_item": item, "kind": item})
    for u in (snap.get("gemini") or {}).get("usage") or []:          # Google's own billed dollars
        if not u.get("day"):
            continue
        t = datetime.fromisoformat(str(u["day"])[:10]).replace(tzinfo=timezone.utc)
        out.append({"provider": "google", "t": t, "t_end": t + timedelta(days=1), "usd": float(u.get("cost") or 0),
                    "model": u.get("model"), "tokens": u.get("kind") != "storage" and u.get("model") in G.PRICES})
    return out


# ---------- merging ----------
ANTHROPIC_FIELDS = ("api_keys", "api_key_meta", "workspaces", "users", "usage_by_account", "claude_code", "usage_hourly", "usage_minute", "cost_daily", "cost_by_tag")


def merge(*snaps):
    """Combine single-provider snapshots (e.g. from two fetch runs) into one."""
    out = {}
    metas = []
    for s in snaps:
        for prov in providers(s):
            if has(out, prov):
                raise ValueError(f"two snapshots both contain {P.PROVIDER_LABEL[prov]} data; pass one per provider")
            if prov == "anthropic":
                out.update({k: s.get(k) for k in ANTHROPIC_FIELDS})
            elif prov == "google":
                out["gemini"] = s["gemini"]
            else:
                out["openai"] = s["openai"]
        metas.append(s.get("meta") or {})
    starts = [m["starting_at"] for m in metas if m.get("starting_at")]
    ends = [m["ending_at"] for m in metas if m.get("ending_at")]
    out["meta"] = {
        "source": " + ".join(dict.fromkeys(m.get("source", "?") for m in metas)),
        "org": next((m["org"] for m in metas if m.get("org")), None),
        "fetched_at": max((m.get("fetched_at", "") for m in metas), default=""),
        "starting_at": min(starts) if starts else None, "ending_at": max(ends) if ends else None,
    }
    return out

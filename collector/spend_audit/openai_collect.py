"""Read-only collector for the OpenAI organization Usage and Costs API.

Only GET requests to report and listing endpoints: it never sends a completion, changes a
setting, or touches keys. The output holds token counts, request counts, model ids, project and
key names and dollar totals. No prompts or outputs (the API doesn't expose them), and no key
owners, emails or redacted key values (the key listing returns those; they are dropped here).

Docs (fetched 2026-10-15):
  developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/usage
  /organization/usage/completions, /organization/costs, /organization/projects,
  /organization/projects/{project_id}/api_keys
"""

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

API = "https://api.openai.com/v1"
UA = "spend-audit/0.2"
BUCKET_LIMIT = {"1m": 1440, "1h": 168, "1d": 31}


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _unix(dt):
    return int(dt.timestamp())


class Client:
    def __init__(self, key):
        self.key = key

    def get(self, path, params):
        url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
        headers = {"Authorization": f"Bearer {self.key}", "User-Agent": UA}
        for attempt in range(5):
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503) and attempt < 4:
                    time.sleep(float(e.headers.get("retry-after") or 2 ** attempt * 5))
                    continue
                body = e.read().decode(errors="replace")[:500]
                raise RuntimeError(f"{e.code} from {path}: {body}") from None
            except OSError:                     # network drop or timeout; after the last try the caller records it
                if attempt >= 3:
                    raise
                time.sleep(2 * 2 ** attempt)

    def buckets(self, path, params, log=None):
        """Usage/costs pages: cursor in next_page, passed back as page=."""
        out, page = [], None
        while True:
            data = self.get(path, list(params) + ([("page", page)] if page else []))
            out.extend(data.get("data", []))
            if log:
                log(f"  {path}: {len(out)} buckets")
            if not data.get("has_more") or not data.get("next_page"):
                return out
            page = data["next_page"]
            time.sleep(0.5)

    def listing(self, path, params=()):
        """Object lists: cursor is the last id, passed back as after=."""
        out, after = [], None
        while True:
            data = self.get(path, list(params) + [("limit", "100")] + ([("after", after)] if after else []))
            out.extend(data.get("data", []))
            if not data.get("has_more") or not data.get("last_id"):
                return out
            after = data["last_id"]


def collect(key, days=30, bucket_width="1h", log=print):
    c = Client(key)
    now = datetime.now(timezone.utc)
    end = now.replace(minute=0, second=0, microsecond=0)
    if bucket_width == "1d":
        end = end.replace(hour=0)
    start = end - timedelta(days=days)

    log(f"OpenAI completions usage, {bucket_width} buckets, {days} days")
    base = [("start_time", _unix(start)), ("end_time", _unix(end)),
            ("bucket_width", bucket_width), ("limit", BUCKET_LIMIT[bucket_width])]
    dims = ["model", "project_id", "api_key_id", "batch"]
    try:
        usage = c.buckets("/organization/usage/completions",
                          base + [("group_by", d) for d in dims + ["service_tier"]], log=log)
    except RuntimeError as e:
        log(f"  service_tier grouping refused ({e}); retrying without it")
        usage = c.buckets("/organization/usage/completions", base + [("group_by", d) for d in dims], log=log)

    log("OpenAI costs, daily")
    # whole UTC days inside the usage window, so billed and list totals cover the same hours
    start_d = start if start.hour == 0 else (start + timedelta(days=1)).replace(hour=0)
    end_d = end.replace(hour=0)
    costs = c.buckets("/organization/costs",
                      [("start_time", _unix(start_d)), ("end_time", _unix(end_d)), ("bucket_width", "1d"),
                       ("limit", 180), ("group_by", "line_item"), ("group_by", "project_id")], log=log)

    projects, keys, meta = {}, {}, {}
    try:
        log("Project and API key names")
        for p in c.listing("/organization/projects", [("include_archived", "true")]):
            projects[p["id"]] = p.get("name") or p["id"]
        for pid, pname in projects.items():
            for k in c.listing(f"/organization/projects/{pid}/api_keys", [("owner_project_access", "any")]):
                keys[k["id"]] = f"{pname} / {k.get('name') or k['id']}"
                ts = lambda v: datetime.fromtimestamp(int(v), timezone.utc).isoformat() if v else None
                meta[k["id"]] = {"status": "active", "created_at": ts(k.get("created_at")), "last_used_at": ts(k.get("last_used_at")),
                                 "named": bool(k.get("name")), "owner": ((k.get("owner") or {}).get("type"))}
    except RuntimeError as e:
        log(f"  could not list names ({e}); ids will be shown instead")

    try:   # who may create new project keys (Admin API, 2026-12-04); a key without organization.read just skips the check
        key_settings = c.get("/organization/api_key_settings", [])
    except RuntimeError as e:
        key_settings = None
        log(f"  could not read API key settings ({e})")
    try:   # which optional service tiers (flex, fast, ultrafast) projects may use: enabled_tiers is "all" or a list
        tier_settings = c.get("/organization/service_tier_settings", [])
    except RuntimeError as e:
        tier_settings = None
        log(f"  could not read service tier settings ({e})")

    return {
        "meta": {"source": "openai_admin_api", "fetched_at": _iso(now),
                 "starting_at": _iso(start), "ending_at": _iso(end)},
        "openai": {"meta": {"source": "openai_admin_api", "fetched_at": _iso(now),
                            "starting_at": _iso(start), "ending_at": _iso(end)},
                   "bucket_width": bucket_width, "api_keys": keys, "api_key_meta": meta, "projects": projects, "api_key_settings": key_settings, "service_tier_settings": tier_settings,
                   "usage": usage, "costs": costs},
    }

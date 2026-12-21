"""Read the workflows on a live n8n instance, read-only, so the n8n checks can run on what is deployed.

One GET per page of /api/v1/workflows with an API key. Nothing is written to n8n and nothing is sent anywhere else.
Credentials come back as names and ids only, never values.
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .discover import Config

MAX_PAGES = 40            # shortcut: 40 pages of 100 workflows; raise if an instance has more
MAX_BYTES = 20 * 1024 * 1024


KEYFILE = os.path.join(os.path.expanduser("~"), ".traxagent", "n8n.key")


def key():
    """N8N_API_KEY from the environment, else the first line of ~/.traxagent/n8n.key (where a scheduled scan finds it).
    shortcut: one n8n key per computer; use the environment variable for a second instance."""
    k = os.environ.get("N8N_API_KEY", "").strip()
    if not k:
        try:
            with open(KEYFILE, encoding="utf-8") as f:
                k = f.readline().strip()
        except OSError:
            pass
    return k


def fetch(url, key, timeout=20):
    """The instance's workflows as scanner configs. Raises ValueError with a plain message on a bad URL, key or reply."""
    u = urllib.parse.urlparse(url if "//" in url else "https://" + url)
    if u.scheme not in ("http", "https") or not u.netloc:
        raise ValueError(f"{url} isn't a web address")
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("Use https:// for a remote n8n: the API key would travel in the clear over http://")
    if not key:
        raise ValueError("No n8n API key. Create one in n8n (Settings, n8n API), then run:  export N8N_API_KEY=...  and scan again.")
    root = f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"
    out, cursor = [], None
    for _ in range(MAX_PAGES):
        q = {"limit": "100"}
        if cursor:
            q["cursor"] = cursor
        req = urllib.request.Request(f"{root}/api/v1/workflows?" + urllib.parse.urlencode(q), headers={"X-N8N-API-KEY": key, "Accept": "application/json", "User-Agent": "traxagent-scan"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                page = json.loads(r.read(MAX_BYTES))
        except urllib.error.HTTPError as e:
            raise ValueError("n8n refused the API key (check the key and that the n8n API is on)" if e.code in (401, 403) else f"n8n answered {e.code} at {root}/api/v1/workflows")
        except (urllib.error.URLError, OSError) as e:
            raise ValueError(f"Couldn't reach {root}: {getattr(e, 'reason', e)}")
        except ValueError:
            raise ValueError(f"{root}/api/v1/workflows didn't return JSON: is that the n8n address?")
        for wf in page.get("data") or []:
            if isinstance(wf, dict) and isinstance(wf.get("nodes"), list):
                text = json.dumps(wf, indent=1)
                label = f"n8n://{u.netloc}/{wf.get('name') or wf.get('id')}"
                out.append(Config(label, "n8n", text, wf, scope="project"))
        cursor = page.get("nextCursor")
        if not cursor:
            break
    return out

"""WPVulnerability client (https://www.wpvulnerability.net) with an incremental cache.

The API is queried one unit at a time (there is no bulk export):
  - plugin/<slug> and theme/<slug>: slugs already known from other sources;
  - core/<version>: every published WordPress version.
The least recently checked keys are refreshed first.

Cache: the core vulnerabilities returned for each version are aggregated under
the single key "core/wordpress" (deduplicated by id). Cache records are slim:
    {"name": "Plugin P", "vulns": [{"id", "title", "cves", "date", "range",
                                    "unfixed", "closed", "wf_ids", "wf_titles"}]}
(empty fields are omitted). `wf_ids` / `wf_titles` describe the Wordfence sources of a
vulnerability; they let build.py merge it with the matching Wordfence record when there
is no CVE to join on.
"""
import datetime as dt
import gzip
import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from ranges import mk_range

BASE = "https://www.wpvulnerability.net"
CORE_VERSIONS_URL = "https://api.wordpress.org/core/stable-check/1.0/"
# Politely identifies this client to the (volunteer-run) API
UA = "wp-cve-mapping (+https://github.com/peter17/wordpress-cve)"
INCLUSIVE = {"ge", "gte", "le", "lte", "eq", ">=", "<=", "="}
VERSION_RE = re.compile(r"^\d+\.\d+(\.\d+)?$")   # excludes beta/RC (invalid format on the API side)
WF_ID_RE = re.compile(r"wordfence\.com/threat-intel/vulnerabilities/id/([0-9a-f-]{36})", re.I)


def load(path):
    """Load a JSON file; falls back to <path>.gz; returns {} if neither exists."""
    if not os.path.exists(path) and os.path.exists(path + ".gz"):
        with gzip.open(path + ".gz", "rt", encoding="utf-8") as f:
            return json.load(f)
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def core_versions():
    """List of published WordPress versions (api.wordpress.org). [] on failure."""
    try:
        req = urllib.request.Request(CORE_VERSIONS_URL, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.load(r)
        return sorted(v for v in data if VERSION_RE.match(v))
    except Exception as e:  # noqa: BLE001
        print(f"Warning: WordPress core version list unavailable ({e}); skipping core")
        return []


def fetch(ptype, slug, retries=3):
    url = f"{BASE}/{ptype}/{urllib.parse.quote(slug, safe='')}/"
    for i in range(retries):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {}
            if e.code in (429, 500, 502, 503, 504):
                time.sleep((2 ** (i + 1)) * (5 if e.code == 429 else 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            time.sleep(2 ** (i + 1))
    raise RuntimeError(f"request failed: {url}")


def _inc(op):
    return True if op is None else op in INCLUSIVE


def _flag(x):
    return str(x) in ("1", "True", "true")


def normalize(payload):
    """API payload -> (name, [slim vulnerability records])."""
    data = (payload or {}).get("data") or {}
    vulns = []
    for v in data.get("vulnerability") or []:
        op = v.get("operator") or {}
        srcs = v.get("source") or []
        wf = [s for s in srcs if "wordfence.com" in (s.get("link") or "")]
        rec = {
            "id": v.get("uuid"),
            "title": v.get("name"),
            "cves": sorted({s["id"] for s in srcs
                            if str(s.get("id", "")).startswith("CVE-")}),
            "date": min((s["date"][:10] for s in srcs if s.get("date")), default=None),
            "range": (mk_range(op.get("min_version"), _inc(op.get("min_operator")),
                               op.get("max_version"), _inc(op.get("max_operator")))
                      if op else None),
            "unfixed": _flag(op.get("unfixed")),
            "closed": _flag(op.get("closed")),
            "wf_ids": sorted({m.group(1).lower() for s in wf
                              for m in [WF_ID_RE.search(s["link"])] if m}),
            "wf_titles": sorted({html.unescape(s["name"]).strip() for s in wf if s.get("name")}),
        }
        vulns.append({k: x for k, x in rec.items() if x not in (None, "", [], False)})
    return data.get("name"), vulns


def _vuln_id(v):
    return v.get("id") or v.get("title") or json.dumps(v, sort_keys=True)


def refresh(keys, cache, checked, max_per_run=2500, time_budget=1200,
            workers=3, delay=0.4):
    """Update `cache` (content) and `checked` (dates) for the oldest-checked keys."""
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    todo = sorted(keys, key=lambda k: (checked.get(k, ""), k))[:max_per_run]
    deadline = time.monotonic() + time_budget
    abort = {"v": False}

    def work(k):
        if abort["v"] or time.monotonic() > deadline:
            return k, None
        time.sleep(delay)
        ptype, slug = k.split("/", 1)
        try:
            return k, fetch(ptype, slug)
        except Exception as e:  # noqa: BLE001
            return k, e

    ok = errors = 0
    with ThreadPoolExecutor(workers) as ex:
        for k, res in ex.map(work, todo):
            if res is None:
                continue
            if isinstance(res, Exception):
                errors += 1
                if errors >= 50:
                    abort["v"] = True
                continue
            name, vulns = normalize(res)
            if k.startswith("core/"):
                entry = cache.setdefault("core/wordpress", {"name": "WordPress", "vulns": []})
                by_id = {_vuln_id(v): v for v in entry["vulns"]}
                by_id.update({_vuln_id(v): v for v in vulns})
                entry["vulns"] = [by_id[i] for i in sorted(by_id)]
            else:
                cache[k] = {"name": name, "vulns": vulns}
            checked[k] = today
            ok += 1
    never = len([k for k in keys if k not in checked])
    print(f"WPVulnerability: {ok} keys refreshed, {errors} errors, {never} never checked")


def prune(cache, checked, keys, max_ratio=0.1):
    """Forget keys that are no longer known (slug gone from every source, version removed).

    "core/wordpress" (the core aggregate) is always kept, and core/<version> dates are kept
    when `keys` has no core version at all (version list unavailable). As a safety net,
    nothing is removed when more than `max_ratio` of the entries would go: that rather
    points to an incomplete source than to real removals.
    """
    keep_core = not any(k.startswith("core/") for k in keys)
    stale_cache = [k for k in cache if k != "core/wordpress" and k not in keys]
    stale_checked = [k for k in checked if k not in keys
                     and not (keep_core and k.startswith("core/"))]
    total = len(cache) + len(checked)
    removed = len(stale_cache) + len(stale_checked)
    if total and removed > max_ratio * total:
        print(f"Warning: WPVulnerability prune skipped ({removed} of {total} entries "
              f"would be removed, above {max_ratio:.0%})")
        return 0
    for k in stale_cache:
        del cache[k]
    for k in stale_checked:
        del checked[k]
    print(f"WPVulnerability: {len(stale_cache)} cache keys and {len(stale_checked)} "
          f"check dates pruned")
    return removed

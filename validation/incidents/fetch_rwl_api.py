# Copyright (C) 2026  wmtang2
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
#!/usr/bin/env python3
"""Fetch ransomware.live victim posts via the official public API (v2).

API docs: https://www.ransomware.live/apidocs (base https://api.ransomware.live/v2).
No authentication; anonymous access is rate-limited to 1 request per minute
(exceeded requests get HTTP 429), so a full monthly backfill takes about a
minute per month.

/victims/<year>/<month> buckets victims by ATTACK date: the attackdate month
matches the requested month for ~97% of rows, while `discovered` (when the
leak-site post was found) trails it by a median of 0 days (p90 34 days). The
API holds data from at least 2020-01; the default --from-year 2021 matches the
study window.

Output (gitignored - ransomware.live terms prohibit redistribution, this script
is the extraction path):
  incidents/raw/rwl_victims_<YYYY>-<MM>.json  one file per (/victims/y/m)
  incidents/raw/rwl_recent_victims.json       latest victims (/recentvictims)
  incidents/raw/rwl_groups.json               group reference (/groups)

The name rwl_recent_victims.json is deliberate: parse_incidents.py and
scenario_calibration.py glob `rwl_victims_*.json`, so a second file matching
that glob would be counted twice by scenario_calibration.py.

Records are stored as returned by the API plus legacy alias keys
(post_title/group_name/published/post_url) that the downstream parsers read.
The `published` alias carries `attackdate` (the incident date), falling back to
`discovered`. Alias text is whitespace-collapsed and entity-decoded, because
the API HTML-escapes some victim names; the raw API keys are left untouched.
Alias keys in cached files are recomputed on every run (local, no network).

Caching: a month with no victims returns HTTP 404 and is NOT cached, so it is
retried on the next run. Older cached months are skipped; the most recent
--refresh-months months and the recent feed are always re-fetched, because
late-discovered victims keep landing in their attack month.
"""
import argparse
import glob
import html
import json
import os
import time
from datetime import date

import requests

BASE = "https://api.ransomware.live/v2"
RAW = "incidents/raw"
MIN_INTERVAL = 62  # observed anonymous limit: 1 request per minute
RECENT = "rwl_recent_victims.json"
LEGACY_RECENT = "rwl_victims_recent.json"  # old name; matched the month glob

_last = 0.0


def throttled_get(path, tries=10):
    """GET with the 1 req/min budget enforced client-side and retries.

    Returns the decoded list, or None when the endpoint reports 404 (a month
    with no victims). Anything else that is not a JSON list is retried.
    """
    global _last
    for attempt in range(tries):
        wait = MIN_INTERVAL - (time.time() - _last)
        if wait > 0:
            time.sleep(wait)
        _last = time.time()
        try:
            r = requests.get(f"{BASE}/{path}", timeout=60)
        except Exception as e:
            print(f"  {path}: {e}; retry in 15s")
            time.sleep(15)
            continue
        if r.status_code == 404:
            return None
        if r.status_code == 200:
            try:
                data = r.json()
            except ValueError:
                data = None
            if isinstance(data, list):
                return data
            print(f"  {path}: unexpected 200 body {str(data)[:60]}; "
                  f"retry in {MIN_INTERVAL}s")
        else:
            print(f"  {path}: HTTP {r.status_code}; retry in {MIN_INTERVAL}s")
        time.sleep(MIN_INTERVAL)
    raise RuntimeError(f"{path}: giving up after {tries} attempts")


ALIAS_KEYS = ("post_title", "group_name", "published", "post_url")


def _clean(v):
    """Collapse whitespace and decode entities. The API HTML-escapes some
    victim names, and not consistently: the same victim appears as
    "News-Press &amp; Gazette", "&amp;amp;" and so on up to four layers deep,
    so decoding repeats until the text is stable."""
    if not v:
        return ""
    s = str(v)
    for _ in range(10):
        u = html.unescape(s)
        if u == s:
            break
        s = u
    return " ".join(s.split())


def with_aliases(r):
    """Add the legacy scrape-format keys the downstream parsers read."""
    out = dict(r)
    out["post_title"] = _clean(r.get("post_title") or r.get("victim"))
    out["group_name"] = _clean(r.get("group_name") or r.get("group"))
    out["published"] = r.get("published") or r.get("attackdate") or r.get("discovered") or ""
    out["post_url"] = r.get("post_url") or r.get("claim_url") or r.get("url") or ""
    return out


def normalize_cached():
    """Recompute alias keys in cached files (local only, no network), so
    files written by an earlier version pick up normalization."""
    changed = 0
    for name in sorted(glob.glob(os.path.join(RAW, "rwl_victims_*.json")) + [os.path.join(RAW, RECENT)]):
        try:
            with open(name, encoding="utf-8") as f:
                records = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(records, list):
            continue
        fresh = []
        for r in records:
            if not isinstance(r, dict):
                fresh.append(r)
                continue
            raw_keys = {k: v for k, v in r.items() if k not in ALIAS_KEYS}
            fresh.append(with_aliases(raw_keys) if "victim" in raw_keys or "group" in raw_keys else r)
        if fresh != records:
            dump(fresh, name)
            changed += 1
    if changed:
        print(f"normalized alias keys in {changed} cached file(s)")


def dump(records, path):
    """Write JSON atomically so an interrupted run cannot leave a torn file."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(records, f)
    os.replace(tmp, path)


def fetch_month(y, m, refresh):
    path = f"{RAW}/rwl_victims_{y:04d}-{m:02d}.json"
    if os.path.exists(path) and not refresh:
        return "cached"
    d = throttled_get(f"victims/{y}/{m}")
    if d is None:
        return "empty"  # 404: no victims for this month; leave uncached
    dump([with_aliases(r) for r in d], path)
    return "fetched"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--from-year", type=int, default=2021,
                    help="first backfill year (default 2021)")
    ap.add_argument("--to-year", type=int, default=date.today().year,
                    help="last backfill year (default current; clamped to it)")
    ap.add_argument("--force", action="store_true",
                    help="re-fetch every month, ignoring the cache")
    ap.add_argument("--refresh-months", type=int, default=2,
                    help="always re-fetch the most recent N months (default 2)")
    ap.add_argument("--no-recent", action="store_true",
                    help="skip /recentvictims")
    ap.add_argument("--no-groups", action="store_true",
                    help="skip /groups reference metadata")
    args = ap.parse_args()

    os.makedirs(RAW, exist_ok=True)
    today = date.today()
    to_year = min(args.to_year, today.year)

    # migrate the pre-rename recent file instead of leaving it inside the glob
    legacy = os.path.join(RAW, LEGACY_RECENT)
    recent_path = os.path.join(RAW, RECENT)
    if os.path.exists(legacy):
        os.replace(legacy, recent_path)
        print(f"renamed {LEGACY_RECENT} -> {RECENT} (old name matched the "
              "rwl_victims_* glob)")
    normalize_cached()

    if not args.no_groups:
        path = f"{RAW}/rwl_groups.json"
        if args.force or not os.path.exists(path):
            g = throttled_get("groups")
            if g is not None:
                dump(g, path)
                print(f"groups: {len(g)} written -> {path}")
        else:
            print("groups: cached")

    months = [(y, m) for y in range(args.from_year, to_year + 1)
              for m in range(1, 13) if (y, m) <= (today.year, today.month)]
    counts = {"fetched": 0, "cached": 0, "empty": 0}
    for i, (y, m) in enumerate(months):
        refresh = args.force or i >= len(months) - max(args.refresh_months, 0)
        state = fetch_month(y, m, refresh)
        counts[state] += 1
        print(f"{y}-{m:02d}: {state}")
    print(f"months: {counts['fetched']} fetched, {counts['cached']} cached, "
          f"{counts['empty']} with no victims")

    if not args.no_recent:
        d = throttled_get("recentvictims")
        if d is not None:
            dump([with_aliases(r) for r in d], recent_path)
            print(f"recent: {len(d)} victims -> {recent_path}")


if __name__ == "__main__":
    main()

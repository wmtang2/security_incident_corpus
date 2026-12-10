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
No authentication; anonymous access is rate-limited to ~1 request/minute, so a
full 2021-present monthly backfill takes about an hour. Month files already on
disk are skipped unless --force, making the fetch resumable.

Output (gitignored - ransomware.live terms prohibit redistribution, this script
is the extraction path):
  incidents/raw/rwl_victims_<YYYY>-<MM>.json  historical months (/victims/y/m)
  incidents/raw/rwl_victims_recent.json       latest disclosed victims
  incidents/raw/rwl_groups.json               group reference metadata

Records are stored as returned by the API plus legacy alias keys
(post_title/group_name/published/post_url) that parse_incidents.py and
scenario_calibration.py expect on the rwl_victims_*.json glob.
"""
import argparse
import json
import os
import time
from datetime import date

import requests

BASE = "https://api.ransomware.live/v2"
RAW = "incidents/raw"
MIN_INTERVAL = 62  # observed anonymous limit: 1 request per minute

_last = 0.0


def throttled_get(path, tries=10):
    """GET with the 1 req/min budget enforced client-side and rate-limit retries."""
    global _last
    wait = MIN_INTERVAL - (time.time() - _last)
    if wait > 0:
        time.sleep(wait)
    for attempt in range(tries):
        _last = time.time()
        try:
            r = requests.get(f"{BASE}/{path}", timeout=60)
        except Exception as e:
            print(f"  {path}: {e}; retry in 15s")
            time.sleep(15)
            continue
        if r.status_code == 200:
            try:
                return r.json()
            except ValueError:
                print(f"  {path}: non-JSON 200 body; retry in 15s")
                time.sleep(15)
                continue
        if r.status_code == 404:
            return None
        print(f"  {path}: HTTP {r.status_code}; retry in {MIN_INTERVAL}s")
        time.sleep(MIN_INTERVAL)
    raise RuntimeError(f"{path}: giving up after {tries} attempts")


def with_aliases(r):
    """Add the legacy scrape-format keys the downstream parsers read."""
    out = dict(r)
    out["post_title"] = r.get("post_title") or r.get("victim") or ""
    out["group_name"] = r.get("group_name") or r.get("group") or ""
    out["published"] = r.get("published") or r.get("attackdate") or r.get("discovered") or ""
    out["post_url"] = r.get("post_url") or r.get("claim_url") or r.get("url") or ""
    return out


def fetch_month(y, m, force):
    path = f"{RAW}/rwl_victims_{y:04d}-{m:02d}.json"
    if os.path.exists(path) and not force:
        return False
    d = throttled_get(f"victims/{y}/{m}")
    records = [with_aliases(r) for r in d] if isinstance(d, list) else []
    json.dump(records, open(path, "w"))
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--from-year", type=int, default=2021,
                    help="first backfill year (default 2021)")
    ap.add_argument("--to-year", type=int, default=date.today().year,
                    help="last backfill year (default current)")
    ap.add_argument("--force", action="store_true",
                    help="re-fetch months already on disk")
    ap.add_argument("--no-recent", action="store_true",
                    help="skip /recentvictims")
    ap.add_argument("--no-groups", action="store_true",
                    help="skip /groups reference metadata")
    args = ap.parse_args()

    os.makedirs(RAW, exist_ok=True)
    today = date.today()

    if not args.no_groups:
        path = f"{RAW}/rwl_groups.json"
        if args.force or not os.path.exists(path):
            g = throttled_get("groups")
            if isinstance(g, list):
                json.dump(g, open(path, "w"))
                print(f"groups: {len(g)} written -> {path}")
        else:
            print("groups: cached")

    n_new = 0
    n_cached = 0
    for y in range(args.from_year, args.to_year + 1):
        m_start = 1 if y > args.from_year else 1
        m_end = 12 if y < args.to_year else today.month
        for m in range(m_start, m_end + 1):
            if fetch_month(y, m, args.force):
                n_new += 1
                print(f"{y}-{m:02d}: fetched ({n_new} new, {n_cached} cached)")
            else:
                n_cached += 1
                print(f"{y}-{m:02d}: cached ({n_new} new, {n_cached} cached)")

    if not args.no_recent:
        path = f"{RAW}/rwl_victims_recent.json"
        if args.force or not os.path.exists(path):
            d = throttled_get("recentvictims")
            records = [with_aliases(r) for r in d] if isinstance(d, list) else []
            json.dump(records, open(path, "w"))
            print(f"recent: {len(records)} victims -> {path}")
        else:
            print("recent: cached")

    print(f"done: {n_new} months fetched, {n_cached} cached")


if __name__ == "__main__":
    main()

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
"""Fetch CISA Vulnrichment SSVC decision records for every CVE needed by the
incident study.

Source: https://github.com/cisagov/vulnrichment (US Government work, public
domain; default branch: develop). CISA's ADP enriches CVEs, mostly 2021 onward
and not all of them, with SSVC decision points under
containers.adp[title="CISA ADP Vulnrichment"]:
  Exploitation      none | poc | active
  Automatable       yes | no
  Technical Impact  partial | total
Each enriched CVE file holds one SSVC entry: its current state, not a history.

Coverage is partial (for example CVE-2023-4966 is not enriched); CVEs without
an entry are simply absent from the summary table. Checked against the scored
set: every CVE behind a scored incident (all known-exploited) reads `active`,
and no control CVE does.

Cache: incidents/vulnrichment_cache/{cve}.json (gitignored). CISA revises
decisions (none -> poc -> active) and enriches more CVEs over time, so a
cached file is re-fetched when older than --max-age-days (default 30). A file
holding only {} records that the CVE had no entry; it is re-probed on the same
schedule. A CVE that cannot be fetched is reported and leaves no cache entry.

Summary: data/vulnrichment_ssvc.csv with columns cve, exploitation,
automatable, technical_impact, kev_added, ssvc_updated; joinable on cve.
"""
import argparse
import csv
import json
import os
import sys
import time

import requests

BRANCH = "develop"
GH = f"https://raw.githubusercontent.com/cisagov/vulnrichment/{BRANCH}"
CACHE = "incidents/vulnrichment_cache"
OUT = "data/vulnrichment_ssvc.csv"
FIELDS = ["cve", "exploitation", "automatable", "technical_impact",
          "kev_added", "ssvc_updated"]
BACKOFF = (5, 10, 20)  # seconds between retries for transient failures


def needed_cves():
    cves = set()
    try:
        with open("data/incidents_all.csv", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                cves.update(c for c in r["cve"].split(";") if c)
    except FileNotFoundError:
        print("data/incidents_all.csv not found; run parse_incidents.py first")
    try:
        with open("incidents/nvd_needed.txt", encoding="utf-8") as f:
            cves.update(line.strip() for line in f if line.strip())
    except FileNotFoundError:
        pass
    with open("incidents/group_cve_map.json", encoding="utf-8") as f:
        gm = json.load(f)
    for k, v in gm.items():
        if not k.startswith("_"):
            cves.update(v["cves"])
    return sorted(c for c in cves if c.startswith("CVE-"))


def bucket(cve):
    return f"{int(cve.split('-')[2]) // 1000}xxx"


def cached(path, max_age_days):
    """Return the cached record, or None if absent, stale or unreadable."""
    if not os.path.exists(path):
        return None
    if (time.time() - os.path.getmtime(path)) > max_age_days * 86400:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except ValueError:
        return None  # torn write; fetch again


def fetch(cve):
    """Return the record dict, {} for a CVE with no entry, or None on failure."""
    y = cve.split("-")[1]
    url = f"{GH}/{y}/{bucket(cve)}/{cve}.json"
    for wait in (0,) + BACKOFF:
        time.sleep(wait)
        try:
            r = requests.get(url, timeout=30)
        except Exception as e:
            print(f"  {cve}: {e}")
            continue
        if r.status_code == 200:
            try:
                rec = r.json()
            except ValueError:
                print(f"  {cve}: non-JSON body")
                continue
            if isinstance(rec, dict):
                return rec
            print(f"  {cve}: unexpected body {str(rec)[:60]}")
        elif r.status_code == 404:
            return {}
        else:
            print(f"  {cve}: HTTP {r.status_code}")
    return None


def store(rec, path):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rec, f)
    os.replace(tmp, path)


def ssvc_of(rec):
    """Return ({decision point: value}, kev_added date, ssvc timestamp)."""
    opts, kev_added, updated = {}, "", ""
    for c in (rec.get("containers") or {}).get("adp") or []:
        if "Vulnrichment" not in (c.get("title") or ""):
            continue
        for m in c.get("metrics") or []:
            o = m.get("other") or {}
            content = o.get("content") or {}
            if o.get("type") == "ssvc":
                for e in content.get("options") or []:
                    opts.update(e)
                updated = (content.get("timestamp") or "")[:10]
        for t in c.get("timeline") or []:
            if "added to CISA KEV" in (t.get("value") or "") and not kev_added:
                kev_added = (t.get("time") or "")[:10]
    return opts, kev_added, updated


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--max-age-days", type=int, default=30,
                    help="re-fetch cached records older than this (default 30)")
    ap.add_argument("--force", action="store_true",
                    help="re-fetch every CVE regardless of cache age")
    args = ap.parse_args()
    max_age = 0 if args.force else args.max_age_days

    os.makedirs(CACHE, exist_ok=True)
    os.makedirs("data", exist_ok=True)
    cves = needed_cves()
    print(f"unique CVEs: {len(cves)}")

    rows, failed = [], []
    n_fetch = n_hit = n_miss = 0
    for i, cve in enumerate(cves):
        path = f"{CACHE}/{cve}.json"
        rec = cached(path, max_age)
        if rec is None:
            rec = fetch(cve)
            if rec is None:
                failed.append(cve)
                continue
            store(rec, path)
            n_fetch += 1
            time.sleep(0.1)
        opts, kev_added, updated = ssvc_of(rec)
        if opts:
            n_hit += 1
            rows.append({
                "cve": cve,
                "exploitation": opts.get("Exploitation", ""),
                "automatable": opts.get("Automatable", ""),
                "technical_impact": opts.get("Technical Impact", ""),
                "kev_added": kev_added,
                "ssvc_updated": updated,
            })
        else:
            n_miss += 1
        if (i + 1) % 500 == 0:
            print(f"  {i + 1}/{len(cves)} ({n_hit} enriched)")

    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    print(f"done: {len(cves)} CVEs, {n_fetch} fetched, {n_hit} enriched, "
          f"{n_miss} without an entry -> {OUT}")
    if failed:
        print(f"WARNING: {len(failed)} CVEs could not be fetched and are "
              f"missing from the summary: {' '.join(failed[:10])}"
              + (" ..." if len(failed) > 10 else ""))
        sys.exit(1)


if __name__ == "__main__":
    main()

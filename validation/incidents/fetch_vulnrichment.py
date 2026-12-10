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

Source: https://github.com/cisagov/vulnrichment (US Gov work, public domain,
default branch: develop). CISA's ADP enriches CVEs (mostly 2021+ with gaps)
with SSVC decision points - Exploitation (none|public|active), Automatable,
Technical Impact - under containers.adp[title="CISA ADP Vulnrichment"].

Coverage is partial (e.g. CVE-2023-4966 is not enriched); missing CVEs are
simply absent from the summary table. Cache:
incidents/vulnrichment_cache/{cve}.json, summary data/vulnrichment_ssvc.csv
(cve, exploitation, automatable, technical_impact, kev_added) joinable by cve.
"""
import csv
import json
import os
import time
from datetime import date, timedelta

import requests

BRANCH = "develop"
GH = f"https://raw.githubusercontent.com/cisagov/vulnrichment/{BRANCH}"
CACHE = "incidents/vulnrichment_cache"
OUT = "data/vulnrichment_ssvc.csv"

os.makedirs(CACHE, exist_ok=True)
os.makedirs("data", exist_ok=True)

cves = set()
try:
    for r in csv.DictReader(open("data/incidents_all.csv")):
        if r["cve"]:
            cves.update(r["cve"].split(";"))
except FileNotFoundError:
    print("data/incidents_all.csv not found; run parse_incidents.py first")
try:
    with open("incidents/nvd_needed.txt") as f:
        cves.update(line.strip() for line in f if line.strip())
except FileNotFoundError:
    pass
gm = json.load(open("incidents/group_cve_map.json"))
for k, v in gm.items():
    if not k.startswith("_"):
        cves.update(v["cves"])
cves = sorted(c for c in cves if c.startswith("CVE-"))
print(f"unique CVEs: {len(cves)}")


def bucket(cve):
    seq = int(cve.split("-")[2])
    return f"{seq // 1000}xxx"


def ssvc_of(rec):
    opts = {}
    kev_added = ""
    for c in (rec.get("containers") or {}).get("adp") or []:
        if "Vulnrichment" not in (c.get("title") or ""):
            continue
        for m in c.get("metrics") or []:
            o = m.get("other") or {}
            if o.get("type") == "ssvc":
                for e in (o.get("content") or {}).get("options") or []:
                    opts.update(e)
        for t in c.get("timeline") or []:
            txt = t.get("value") or ""
            if "added to CISA KEV" in txt and not kev_added:
                kev_added = (t.get("timestamp") or "")[:10]
    return opts, kev_added


rows = []
n_fetch = 0
n_hit = 0
for i, cve in enumerate(cves):
    path = f"{CACHE}/{cve}.json"
    rec = None
    if os.path.exists(path):
        rec = json.load(open(path))
    else:
        y = cve.split("-")[1]
        url = f"{GH}/{y}/{bucket(cve)}/{cve}.json"
        try:
            r = requests.get(url, timeout=30)
            if r.status_code == 200:
                open(path, "w").write(r.text)
                rec = r.json()
            elif r.status_code == 404:
                # not in vulnrichment (most pre-2021 CVEs); cache the miss so
                # re-runs don't re-probe thousands of permanent 404s
                open(path, "w").write("{}")
        except Exception as e:
            print(f"  {cve}: {e}")
        time.sleep(0.1)
        n_fetch += 1
    if rec:
        opts, kev_added = ssvc_of(rec)
        if opts:
            n_hit += 1
            rows.append({
                "cve": cve,
                "exploitation": opts.get("Exploitation", ""),
                "automatable": opts.get("Automatable", ""),
                "technical_impact": opts.get("Technical Impact", ""),
                "kev_added": kev_added,
            })
    if (i + 1) % 100 == 0:
        print(f"  {i+1}/{len(cves)} cves ({n_hit} enriched)")

with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["cve", "exploitation", "automatable",
                                      "technical_impact", "kev_added"])
    w.writeheader()
    w.writerows(rows)
print(f"done: {n_fetch} fetched, {n_hit}/{len(cves)} enriched -> {OUT}")

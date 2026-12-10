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
"""Fetch US state Attorney General data breach notification registries
(public records; extraction script only, data not redistributed).

Iowa AG: yearly listing pages of breaches reported to the AG
  https://www.iowaattorneygeneral.gov/for-consumers/security-breach-notifications/
  {year}-security-breach-notification  (article.sby-record-card: business
  name, industry, dates, notice links)
California AG: paginated breach notice list (50 rows/page, ~110 pages)
  https://oag.ca.gov/privacy/databreach/list?page=N  (table: organization,
  date(s) of breach, reported date)

Texas AG also publishes a registry but only through a Salesforce portal
(oag.my.site.com) with no machine-readable export - not fetched here.
Maine AG's portal (the historic JSON API) is offline since the June 2026
fake-submission incident.

Output: incidents/raw/iowa_ag_breaches.json, incidents/raw/ca_ag_breaches.json
(list of {org, breach_dates, reported, industry?}).
"""
import argparse
import json
import os
import re
import time

import requests

UA = {"User-Agent": "Mozilla/5.0"}
OUT_IOWA = "incidents/raw/iowa_ag_breaches.json"
OUT_CA = "incidents/raw/ca_ag_breaches.json"

os.makedirs("incidents/raw", exist_ok=True)


def us_iso(s):
    """Normalize 'M-D-YYYY' / 'MM/DD/YYYY' to ISO, else ''."""
    m = re.match(r"(\d{1,2})[-/](\d{1,2})[-/](\d{4})", (s or "").strip())
    if not m:
        return ""
    return f"{m.group(3)}-{int(m.group(1)):02d}-{int(m.group(2)):02d}"


def fetch_iowa(years):
    records = []
    for year in years:
        url = ("https://www.iowaattorneygeneral.gov/for-consumers/"
               f"security-breach-notifications/{year}-security-breach-notification")
        r = requests.get(url, timeout=60, headers=UA)
        if r.status_code != 200:
            print(f"iowa {year}: HTTP {r.status_code}, skipping")
            continue
        html = r.text
        n = 0
        for card in re.findall(r'<article class="sby-record-card".*?</article>',
                               html, re.S):
            org_m = re.search(r'class="sby-business-name"[^>]*>([^<]+)<', card)
            ind_m = re.search(r'data-industry="([^"]*)"', card)
            date_m = re.search(r'class="sby-date-value"[^>]*>([^<]+)<', card)
            link_m = re.search(r'class="sby-file-link primary" href="([^"]+)"',
                               card)
            if not org_m:
                continue
            records.append({
                "org": org_m.group(1).strip(),
                "industry": ind_m.group(1) if ind_m else "",
                # Iowa renders "M-D-YYYY" with dashes; normalize to ISO
                "date": us_iso(date_m.group(1).strip()) if date_m else "",
                "year": year,
                "notice_url": ("https://www.iowaattorneygeneral.gov"
                               + link_m.group(1)) if link_m else "",
            })
            n += 1
        print(f"iowa {year}: {n} records")
        time.sleep(1)
    return records


def fetch_california(max_pages):
    records = []
    page = 0
    while page <= max_pages:
        r = requests.get("https://oag.ca.gov/privacy/databreach/list",
                         params={"page": page}, timeout=60, headers=UA)
        if r.status_code != 200:
            print(f"ca page {page}: HTTP {r.status_code}, stopping")
            break
        rows = re.findall(r"<tr[^>]*>(.*?)</tr>", r.text, re.S)
        n = 0
        for row in rows:
            cells = [re.sub(r"<[^>]*>", "", c).strip()
                     for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)]
            if len(cells) < 3 or cells[0] == "Organization Name":
                continue
            records.append({
                "org": cells[0],
                "breach_dates": cells[1],
                "reported": cells[2],
            })
            n += 1
        if n == 0:
            break
        print(f"ca page {page}: {n} records")
        page += 1
        time.sleep(1)
    return records


ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
ap.add_argument("--iowa-years", type=int, nargs="*", default=[2023, 2024, 2025, 2026],
                help="Iowa listing years to fetch")
ap.add_argument("--ca-pages", type=int, default=200,
                help="max California list pages to walk (0 = skip)")
ap.add_argument("--only", choices=["iowa", "ca"], help="fetch only one registry")
args = ap.parse_args()

if args.only != "ca":
    recs = fetch_iowa(args.iowa_years)
    json.dump(recs, open(OUT_IOWA, "w"))
    print(f"iowa total: {len(recs)} -> {OUT_IOWA}")

if args.only != "iowa" and args.ca_pages > 0:
    recs = fetch_california(args.ca_pages)
    json.dump(recs, open(OUT_CA, "w"))
    print(f"ca total: {len(recs)} -> {OUT_CA}")

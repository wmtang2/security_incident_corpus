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

Iowa AG: one listing page per year
  https://www.iowaattorneygeneral.gov/for-consumers/security-breach-notifications/
  {year}-security-breach-notification
  Each notice is an <article>. Most carry class="sby-record-card" and a
  data-industry attribute, but a sizeable minority are plain <article>
  elements without them, so every <article> is read, and records are cut at
  the next opening <article> rather than at </article>, because some cards
  lack a closing tag. Newer pages also carry a "Related Breaches" block after
  the primary record; only the primary record is taken. Pages exist for 2020
  and 2023 onward (2021-2022 return 404).

California AG: paginated breach notice list, 50 rows per page
  https://oag.ca.gov/privacy/databreach/list?page=N
  Columns: organization, date(s) of breach ("n/a" when not given), reported
  date. Out-of-range pages return an empty table, which ends the walk.

Texas AG also publishes a registry but only through a Salesforce portal
(oag.my.site.com) with no machine-readable export - not fetched here.
Maine AG's portal (the historic JSON API) is offline since the June 2026
fake-submission incident.

Output: incidents/raw/iowa_ag_breaches.json (list of {org, industry, date,
year, notice_url}) and incidents/raw/ca_ag_breaches.json (list of {org,
breach_dates, reported, notice_url}). Dates are ISO; text is entity-decoded.
"""
import argparse
import datetime as dt
import html
import json
import os
import re
import time

import requests

UA = {"User-Agent": "Mozilla/5.0"}
OUT_IOWA = "incidents/raw/iowa_ag_breaches.json"
OUT_CA = "incidents/raw/ca_ag_breaches.json"
IOWA_BASE = ("https://www.iowaattorneygeneral.gov/for-consumers/"
             "security-breach-notifications/")
CA_URL = "https://oag.ca.gov/privacy/databreach/list"


def us_iso(s):
    """Normalize US 'M-D-YYYY' / 'M/D/YYYY' to ISO; '' when not a valid date.

    Separators may repeat or be surrounded by spaces ("4--9-2024" occurs).
    """
    m = re.match(r"\s*(\d{1,2})\s*[-/]+\s*(\d{1,2})\s*[-/]+\s*(\d{4})", s or "")
    if not m:
        return ""
    try:
        d = dt.date(int(m.group(3)), int(m.group(1)), int(m.group(2)))
    except ValueError:
        return ""
    return d.isoformat()


def text_of(fragment):
    return " ".join(html.unescape(re.sub(r"<[^>]*>", "", fragment)).split())


def parse_iowa_page(page, year):
    """Return (records, problems) for one Iowa year page.

    Records are delimited by opening <article> tags only. Some pages omit
    </article> on one card and add an extra elsewhere, so pairing an opening
    tag with the next closing tag would merge two notices and lose one.
    """
    records, problems = [], []
    opens = list(re.finditer(r"<article\b[^>]*>", page))
    for i, m in enumerate(opens):
        art = page[m.start():opens[i + 1].start() if i + 1 < len(opens) else len(page)]
        main = art.split('class="sby-related-breaches"', 1)[0]  # primary record
        org_m = re.search(r'class="sby-business-name"[^>]*>(.*?)</p>', main, re.S)
        if not org_m:
            continue
        ind_m = (re.search(r'data-industry="([^"]*)"', art.split(">", 1)[0])
                 or re.search(r'class="sby-industry-value"[^>]*>(.*?)</p>', main, re.S))
        date_m = re.search(r'class="sby-date-value"[^>]*>(.*?)</p>', main, re.S)
        link_m = re.search(r'class="sby-file-link primary" href="([^"]+)"', main)
        raw_date = text_of(date_m.group(1)) if date_m else ""
        org = text_of(org_m.group(1))
        if not us_iso(raw_date):
            problems.append((year, org, raw_date))
        records.append({
            "org": org,
            "industry": text_of(ind_m.group(1)) if ind_m else "",
            "date": us_iso(raw_date),
            "year": year,
            "notice_url": ("https://www.iowaattorneygeneral.gov" + link_m.group(1))
                          if link_m else "",
        })
    return records, problems


def fetch_iowa(years):
    records, problems = [], []
    for year in years:
        r = requests.get(f"{IOWA_BASE}{year}-security-breach-notification",
                         timeout=60, headers=UA)
        if r.status_code != 200:
            print(f"iowa {year}: HTTP {r.status_code}, no page")
            continue
        found, bad = parse_iowa_page(r.text, year)
        records.extend(found)
        problems.extend(bad)
        print(f"iowa {year}: {len(found)} records")
        time.sleep(1)
    return records, problems


def parse_ca_page(page):
    """Return data rows of one California list page as {org, breach_dates, ...}."""
    out = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", page, re.S):
        cells = re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)
        if len(cells) < 3 or text_of(cells[0]) == "Organization Name":
            continue
        link_m = re.search(r"<a[^>]+href=\"([^\"]+)\"", cells[0])
        out.append({
            "org": text_of(cells[0]),
            "breach_dates": text_of(cells[1]),
            "reported": text_of(cells[2]),
            "notice_url": html.unescape(link_m.group(1)) if link_m else "",
        })
    return out


def fetch_california(max_pages):
    """Walk list pages until the table comes back empty.

    Returns (records, truncated): truncated is True when the walk stopped at
    max_pages while rows were still being returned.
    """
    records, page, truncated = [], 0, False
    while True:
        r = requests.get(CA_URL, params={"page": page}, timeout=60, headers=UA)
        if r.status_code != 200:
            print(f"ca page {page}: HTTP {r.status_code}, stopping")
            truncated = True
            break
        found = parse_ca_page(r.text)
        if not found:
            break
        records.extend(found)
        if page % 20 == 0:
            print(f"ca page {page}: {len(records)} records so far")
        page += 1
        if page > max_pages:
            truncated = True
            break
        time.sleep(1)
    return records, truncated


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    this_year = dt.date.today().year
    ap.add_argument("--iowa-years", type=int, nargs="*",
                    default=list(range(2020, this_year + 1)),
                    help="Iowa listing years to fetch (default 2020..current)")
    ap.add_argument("--ca-pages", type=int, default=200,
                    help="max California list pages to walk (0 = skip)")
    ap.add_argument("--only", choices=["iowa", "ca"], help="fetch only one registry")
    args = ap.parse_args()

    os.makedirs("incidents/raw", exist_ok=True)
    if args.only != "ca":
        recs, problems = fetch_iowa(args.iowa_years)
        with open(OUT_IOWA, "w", encoding="utf-8") as f:
            json.dump(recs, f)
        print(f"iowa total: {len(recs)} records "
              f"({sum(1 for r in recs if not r['industry'])} without industry) "
              f"-> {OUT_IOWA}")
        for year, org, raw in problems:
            print(f"WARNING: iowa {year}: unreadable reported date {raw!r} "
                  f"for {org!r}; record kept without a date")

    if args.only != "iowa" and args.ca_pages > 0:
        recs, truncated = fetch_california(args.ca_pages)
        with open(OUT_CA, "w", encoding="utf-8") as f:
            json.dump(recs, f)
        print(f"ca total: {len(recs)} records -> {OUT_CA}")
        if truncated:
            print("WARNING: stopped at --ca-pages while the list continued; "
                  "the registry is incomplete, raise --ca-pages")


if __name__ == "__main__":
    main()

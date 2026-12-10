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
"""Fetch Google Project Zero's 0-day "In the Wild" tracking sheet.

Source: https://projectzero.google/0day.html (curated by Maddie Stone / PZ).
The sheet has one data tab per vendor/platform year range, all with columns:
CVE, Vendor, Product, Type, Description, Date Discovered, Date Patched,
Advisory, Analysis URL, Root Cause Analysis, Reported By.

Output (extraction script only - data not redistributed): incidents/raw/
gpz_0day_itw.csv with all tabs concatenated plus a `sheet` column. Use for
zero_day_flag validation: an incident CVE that appears here with
"Date Discovered" before the vendor patch date was exploited as a 0-day.
"""
import csv
import os
import time

import requests

SHEET = "1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY"
DATA_GIDS = [
    1190662839, 1331951416, 1662223764, 1746868651,
    1869060786, 2017152157, 2129022708, 367654126,
]
OUT = "incidents/raw/gpz_0day_itw.csv"

os.makedirs("incidents/raw", exist_ok=True)

rows = []
for gid in DATA_GIDS:
    url = (f"https://docs.google.com/spreadsheets/d/{SHEET}"
           f"/export?format=csv&gid={gid}")
    r = requests.get(url, timeout=60)
    r.raise_for_status()
    text = r.text
    reader = csv.DictReader(text.splitlines())
    n = 0
    for row in reader:
        cve = (row.get("CVE") or "").strip()
        if cve.startswith("CVE-"):
            row["sheet"] = str(gid)
            rows.append(row)
            n += 1
    print(f"gid {gid}: {n} rows")
    time.sleep(1)

FIELDNAMES = ["CVE", "Vendor", "Product", "Type", "Description",
              "Date Discovered", "Date Patched", "Advisory", "Analysis URL",
              "Root Cause Analysis", "Reported By", "sheet"]

with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=FIELDNAMES, extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
print(f"done: {len(rows)} ITW 0-day records -> {OUT}")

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

Source: https://projectzero.google/0day.html (tracking sheet linked from there;
the Introduction tab carries the scope notes summarised below).

The sheet has an "All" tab plus one tab per year (2014 onward). The year tabs
are subsets of "All", so only "All" is exported; concatenating the year tabs
would double-count. Columns: CVE, Vendor, Product, Type, Description,
Date Discovered, Date Patched, Advisory, Analysis URL, Root Cause Analysis,
Reported By.

What a row means, in the sheet's own terms: a zero-day exploit that was
detected in the wild, i.e. the vulnerability was used in real attacks before
it was known to the public or the vendor. So the presence of a CVE in this
file is the 0-day signal; no date comparison is needed. Scope caveats from
the Introduction tab: only software Project Zero researches, nothing EOL at
the time of discovery, no exploits that appeared only after public disclosure,
and some rows rest on "reasonable inference" from leaks rather than a seen
attack. "Date Discovered" is "???" whenever the reporter gave no exact date.

Output (extraction script only - data not redistributed):
incidents/raw/gpz_0day_itw.csv, with a `sheet` column naming the source tab.
"""
import csv
import re

import requests

SHEET = "1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY"
ALL_TAB = "All"
ALL_TAB_FALLBACK_GID = "1190662839"  # used if the tab list cannot be read
OUT = "incidents/raw/gpz_0day_itw.csv"
FIELDNAMES = ["CVE", "Vendor", "Product", "Type", "Description",
              "Date Discovered", "Date Patched", "Advisory", "Analysis URL",
              "Root Cause Analysis", "Reported By", "sheet"]


def discover_tabs():
    """Return {tab name: gid} from the sheet's HTML view."""
    r = requests.get(f"https://docs.google.com/spreadsheets/d/{SHEET}/htmlview",
                     timeout=60)
    r.raise_for_status()
    tabs = dict(re.findall(r'name:\s*"([^"]*)",\s*pageUrl:\s*"[^"]*?gid=(\d+)',
                           r.text))
    if not tabs:
        raise RuntimeError("could not read the tab list from the sheet")
    return tabs


def export_csv(gid):
    r = requests.get(f"https://docs.google.com/spreadsheets/d/{SHEET}"
                     f"/export?format=csv&gid={gid}", timeout=60)
    r.raise_for_status()
    return r.text


def main():
    try:
        tabs = discover_tabs()
        gid = tabs.get(ALL_TAB, ALL_TAB_FALLBACK_GID)
        print("tabs: " + ", ".join(tabs))
    except Exception as e:
        print(f"tab discovery failed ({e}); using the known gid for "
              f"'{ALL_TAB}'")
        gid = ALL_TAB_FALLBACK_GID
    print(f"exporting tab '{ALL_TAB}' (gid {gid})")

    reader = csv.DictReader(export_csv(gid).splitlines())
    header = reader.fieldnames or []
    missing = [c for c in ("CVE", "Date Discovered", "Date Patched") if c not in header]
    if missing:
        raise RuntimeError(f"sheet columns changed; missing {missing} in {header}")

    rows = [r for r in reader if (r.get("CVE") or "").strip().startswith("CVE-")]
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            r["sheet"] = ALL_TAB
            w.writerow(r)
    print(f"done: {len(rows)} rows, {len({r['CVE'].strip() for r in rows})} "
          f"distinct CVEs -> {OUT}")


if __name__ == "__main__":
    main()

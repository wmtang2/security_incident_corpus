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
"""Fetch CSIS "Significant Cyber Incidents" (state-linked notable incidents
since 2006).

Source: https://www.csis.org/programs/strategic-technologies-program/
significant-cyber-incidents (copyright CSIS; extraction script only, data not
redistributed). The live page sits behind a Cloudflare challenge for plain
HTTP clients, so this script falls back to the CSIS-published PDF snapshot on
their S3 bucket and parses entries with pdfplumber (optional dependency:
pip install pdfplumber).

Output: incidents/raw/csis_incidents.json - list of {date, text} entries.
Entry text is "Title - description" per CSIS; org extraction happens at
parse time (parse_incidents.py, source "csis", tier3).
"""
import json
import os
import re

import requests

PAGE = ("https://www.csis.org/programs/strategic-technologies-program/"
        "significant-cyber-incidents")
UA = {"User-Agent": "Mozilla/5.0"}
PDF_FALLBACK = ("https://csis-website-prod.s3.amazonaws.com/s3fs-public/"
                "2024-04/240418_Cyber_Events.pdf"
                "?VersionId=TlrSq2hBc9eZ0dxXgNfkeJpmn169IIOh")
OUT = "incidents/raw/csis_incidents.json"

os.makedirs("incidents/raw", exist_ok=True)

DATE_RE = re.compile(
    r"(January|February|March|April|May|June|July|August|September|October|"
    r"November|December)\s+(20\d\d)[.:]", re.I)


def from_html():
    r = requests.get(PAGE, timeout=60, headers=UA)
    if r.status_code != 200 or "Attention Required" in r.text:
        return None
    # Drupal view rows: look for date-prefixed entries in the page body
    entries = []
    for m in re.finditer(r"<time[^>]*datetime=\"(20\d\d-\d\d-\d\d)[^\"]*\"",
                         r.text):
        entries.append({"date": m.group(1), "text": ""})
    return entries or None


def from_pdf(path="incidents/raw/csis_events.pdf"):
    try:
        import pdfplumber
    except ImportError:
        print("pdfplumber not installed (pip install pdfplumber); "
              "cannot parse the CSIS PDF fallback")
        return None
    r = requests.get(PDF_FALLBACK, timeout=180, headers=UA)
    r.raise_for_status()
    open(path, "wb").write(r.content)
    entries = []
    with pdfplumber.open(path) as pdf:
        text = "\n".join((p.extract_text() or "") for p in pdf.pages)
    matches = list(DATE_RE.finditer(text))
    for i, m in enumerate(matches):
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        month = {"january": 1, "february": 2, "march": 3, "april": 4, "may": 5,
                 "june": 6, "july": 7, "august": 8, "september": 9,
                 "october": 10, "november": 11, "december": 12}[m.group(1).lower()]
        yy = int(m.group(2))
        entries.append({
            "date": f"{yy:04d}-{month:02d}-15",  # month precision
            "text": " ".join(text[start:end].split())[:500],
        })
    return entries


entries = from_html()
source = "live page"
if not entries:
    entries = from_pdf()
    source = "PDF snapshot (may lag the live list)"
if entries:
    json.dump(entries, open(OUT, "w"))
    print(f"done: {len(entries)} entries via {source} -> {OUT}")
else:
    print("failed: neither the live page nor the PDF fallback produced entries")

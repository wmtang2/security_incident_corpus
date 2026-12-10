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
"""Fetch CSIS "Significant Cyber Incidents" (notable state-linked and
large-loss incidents since 2006).

Source: https://www.csis.org/programs/strategic-technologies-program/
significant-cyber-incidents (copyright CSIS; extraction script only, data not
redistributed). No CSIS entry names a CVE ID, so every entry is tier3 in the
catalog.

Two sources, merged:
  1. The PDF list CSIS publishes ("Significant Cyber Events List"), which is
     the complete archive. Each snapshot stays online after it is superseded,
     but a new one only appears every year or two, so the script reports the
     newest entry it found. Pass --pdf-url to use a newer snapshot.
  2. The live web page, which carries the most recent few years. It sits
     behind a Cloudflare challenge that rejects scripts (HTTP 403), so the
     script tries it once and otherwise needs a copy saved from a browser:
     --html PAGE.html ("Save page as", HTML only). Entries there are one <p>
     each, starting with a bold "Month YYYY:" heading in several markup
     variants, so the parser works on paragraph text, not on tags.

An entry starts only at the beginning of a line with "Month YYYY." or
"Month YYYY:" (also compound headings such as "March-April 2011." or
"November 2022 and January 2023."). Month-year mentions inside descriptions
("...back in November 2023.") are not headings; matching them anywhere but at
line start splits the real entry and fabricates a phantom one.

Output: incidents/raw/csis_incidents.json - list of
{date, heading, text, source}; date is YYYY-MM-15 (month precision) for the
first month of the heading.
"""
import argparse
import datetime as dt
import json
import os
import re
from html.parser import HTMLParser

import requests

PAGE = ("https://www.csis.org/programs/strategic-technologies-program/"
        "significant-cyber-incidents")
PDF_SNAPSHOTS = [  # newest first
    "https://csis-website-prod.s3.amazonaws.com/s3fs-public/2026-11/261105_STP_Cyber_Events.pdf",
    "https://csis-website-prod.s3.amazonaws.com/s3fs-public/2024-04/240418_Cyber_Events.pdf",
]
PDF_LOCAL = "incidents/raw/csis_events.pdf"
OUT = "incidents/raw/csis_incidents.json"
UA = {"User-Agent": "Mozilla/5.0"}
STALE_AFTER_DAYS = 120

MONTH = (r"(January|February|March|April|May|June|July|August|September|"
         r"October|November|December)")
HEAD = re.compile(
    rf"^{MONTH}(?:\s+(20\d\d))?"                          # first month
    rf"(?:\s*(?:[-\u2013\u2014/]|and)\s*{MONTH}(?:\s+(20\d\d))?)?"  # range end
    r"\s*[.:](?=\s)", re.I)
FOOTER = re.compile(r"^[A-Z]\s?enter for Strategic and International Studies.*$",
                    re.M)  # running footer; pdfplumber splits the small-caps "C"
MONTH_NO = {m.lower(): i for i, m in enumerate(
    "January February March April May June July August September October "
    "November December".split(), 1)}


def entry_date(heading):
    """Parse a heading line; return (YYYY-MM-15, heading text) or None."""
    m = HEAD.match(heading.strip())
    if not m:
        return None
    month = MONTH_NO[m.group(1).lower()]
    year = int(m.group(2) or m.group(4))
    return f"{year}-{month:02d}-15", heading.strip()[:m.end()].strip()


def parse_pdf_text(text):
    """Line-oriented parse: a heading line starts an entry, later lines continue it."""
    entries, cur = [], None
    for line in FOOTER.sub("", text).split("\n"):
        hit = entry_date(line) if line.strip() else None
        if hit:
            date, heading = hit
            cur = {"date": date, "heading": heading,
                   "text": line.strip()[len(heading):].strip(), "source": "pdf"}
            entries.append(cur)
        elif cur is not None and line.strip():
            cur["text"] += " " + line.strip()
    for e in entries:
        e["text"] = " ".join(e["text"].split())
    return entries


def from_pdf(path):
    try:
        import pdfplumber
    except ImportError:
        print("pdfplumber not installed (pip install pdfplumber); "
              "cannot parse the CSIS PDF")
        return None
    with pdfplumber.open(path) as doc:
        text = "\n".join((p.extract_text() or "") for p in doc.pages)
    return parse_pdf_text(text)


class _Paragraphs(HTMLParser):
    """Collect the text of every <p> and every link to a .pdf."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.paras, self._buf, self.pdf_links = [], None, []

    def _flush(self):
        if self._buf is not None:
            self.paras.append("".join(self._buf))
            self._buf = None

    def handle_starttag(self, tag, attrs):
        if tag == "p":  # a new <p> closes an unclosed one, as browsers do
            self._flush()
            self._buf = []
        elif tag == "br" and self._buf is not None:
            self._buf.append(" ")
        elif tag == "a":
            href = dict(attrs).get("href") or ""
            if re.search(r"\.pdf(\?|$)", href, re.I):
                self.pdf_links.append(href)

    def handle_endtag(self, tag):
        if tag == "p":
            self._flush()

    def handle_data(self, data):
        if self._buf is not None:
            self._buf.append(data)


def parse_html_text(markup):
    """Entries from the live page: one <p> each, dated by its leading heading."""
    p = _Paragraphs()
    p.feed(markup)
    entries = []
    for para in p.paras:
        text = " ".join(para.split())
        hit = entry_date(text)
        if hit:
            date, heading = hit
            entries.append({"date": date, "heading": heading,
                            "text": text[len(heading):].strip(), "source": "html"})
    return entries, p.pdf_links


def text_key(e):
    return re.sub(r"[^a-z0-9]", "", e["text"].lower())


def same_entry(a, b, minimum=40):
    """Same month, and one text starts with the other (case/spacing ignored).

    Comparing fixed-length prefixes would let a short text fail to match a
    longer one. `minimum` guards against treating a shared opening as identity.
    """
    if a["date"][:7] != b["date"][:7]:
        return False
    x, y = text_key(a), text_key(b)
    n = min(len(x), len(y))
    return n >= minimum and x[:n] == y[:n]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--pdf-url",
                    help="CSIS PDF list to use instead of the known snapshots")
    ap.add_argument("--html", metavar="FILE",
                    help="browser-saved copy of the live page to merge in")
    ap.add_argument("--no-page", action="store_true",
                    help="do not try to fetch the live page")
    args = ap.parse_args()

    os.makedirs("incidents/raw", exist_ok=True)

    # ---- live page
    html_entries, pdf_links = [], []
    if args.html:
        with open(args.html, encoding="utf-8", errors="replace") as f:
            html_entries, pdf_links = parse_html_text(f.read())
        print(f"saved page {args.html}: {len(html_entries)} entries")
    if not args.no_page:
        try:
            r = requests.get(PAGE, timeout=60, headers=UA)
            live, live_links = parse_html_text(r.text) if r.status_code == 200 else ([], [])
            # a Cloudflare challenge page is a 200-less, entry-less shell
            if live and all(e["text"] for e in live):
                html_entries, pdf_links = live, live_links
                print(f"live page: {len(live)} entries")
            else:
                print("live page: not retrievable by script (HTTP "
                      f"{r.status_code}, Cloudflare challenge)")
        except Exception as e:
            print(f"live page: fetch failed ({e})")

    # ---- PDF
    urls = ([args.pdf_url] if args.pdf_url else []) + pdf_links + PDF_SNAPSHOTS
    pdf_entries = []
    for url in urls:
        try:
            r = requests.get(url, timeout=180, headers=UA)
            if r.status_code != 200 or not r.content.startswith(b"%PDF"):
                print(f"pdf {url.split('/')[-1][:40]}: not a PDF (HTTP {r.status_code})")
                continue
            with open(PDF_LOCAL, "wb") as f:
                f.write(r.content)
            pdf_entries = from_pdf(PDF_LOCAL) or []
        except Exception as e:
            print(f"pdf {url.split('/')[-1][:40]}: {e}")
            continue
        print(f"pdf {url.rsplit('/', 1)[-1].split('?')[0]}: {len(pdf_entries)} entries")
        break

    # ---- merge. The PDF is kept exactly as CSIS lists it (repeats included);
    # the key only decides which page entries are absent from the PDF.
    pdf_by_month = {}
    for e in pdf_entries:
        pdf_by_month.setdefault(e["date"][:7], []).append(e)
    page_only = [e for e in html_entries
                 if not any(same_entry(e, p) for p in pdf_by_month.get(e["date"][:7], []))]
    all_entries = sorted(pdf_entries + page_only,
                         key=lambda e: e["date"], reverse=True)
    n_pdf = len(pdf_entries)
    empty = sum(1 for e in all_entries if not e["text"])
    if not all_entries:
        raise SystemExit("failed: no entries from the PDF or the page")
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(all_entries, f, ensure_ascii=False, indent=0)
    newest = all_entries[0]["date"]
    age = (dt.date.today() - dt.date.fromisoformat(newest)).days
    print(f"done: {len(all_entries)} entries ({n_pdf} pdf + "
          f"{len(page_only)} page-only), {empty} without text, "
          f"newest {newest} -> {OUT}")
    if age > STALE_AFTER_DAYS:
        print(f"WARNING: newest entry is {age} days old. The list may have moved "
              f"on; open\n  {PAGE}\nin a browser and pass the current PDF link "
              f"with --pdf-url, or save the page and pass --html.")


if __name__ == "__main__":
    main()

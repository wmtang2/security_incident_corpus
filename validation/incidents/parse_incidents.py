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
"""Parse all acquired incident sources into one exhaustive catalog.

Unified schema (validation/data/incidents_all.csv):
  source, org, date, date_precision, cve, group, cost_usd, records, tier, ref,
  sector

`org` is the affected organization's name for every source except "csis",
whose entries are descriptive headlines with no structured organization; there
`org` holds the headline and must not be used as an organization key.

Tiers:
  tier1 = CVE explicitly named in the source record (hard linkage)
  tier2 = ransomware incident attributed to a group with documented exploited CVEs
  tier3 = no CVE linkage (catalog only; used for loss distributions)

Sources: VCDB, ransomware.live, ransomwatch, SEC EDGAR 8-K Item 1.05,
GDPR Enforcement Tracker (mirror), Wikipedia lists, HHS OCR, WA AG, PRC,
SansTrace observatoire (CNIL sanctions + French leaks), Iowa AG, California AG,
CSIS significant incidents.
"""
import csv
import glob
import hashlib
import json
import re
from datetime import date

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
RAW = "incidents/raw"
OUT = "data/incidents_all.csv"

rows = []


def add(source, org, dt, prec, cve, group, cost, records, tier, ref, sector=""):
    if not org:
        return
    rows.append({
        "source": source, "org": org.strip()[:200], "date": dt,
        "date_precision": prec, "cve": cve or "", "group": group or "",
        "cost_usd": cost if cost else "", "records": records if records else "",
        "tier": tier, "ref": (ref or "")[:300], "sector": (sector or "")[:80],
    })


# ---------------- VCDB (tier1: structured CVE fields)
for f in glob.glob(f"{RAW}/vcdb/data/json/validated/*.json"):
    txt = open(f, encoding="utf-8", errors="replace").read()
    m = CVE_RE.findall(txt)
    if not m:
        continue
    d = json.loads(txt)
    act = d.get("action", {})
    cve_field = (act.get("hacking", {}) or {}).get("cve") or (act.get("malware", {}) or {}).get("cve")
    cves = CVE_RE.findall(cve_field or "") or m
    tl = d.get("timeline", {}).get("incident", {})
    y, mo, da = tl.get("year"), tl.get("month"), tl.get("day")
    if not y:
        continue
    prec = "day" if da else ("month" if mo else "year")
    dt = f"{y:04d}-{mo or 7:02d}-{da or 15:02d}"
    org = (d.get("victim", {}) or {}).get("victim_id") or "unknown"
    # records / cost if present
    records = None
    for dd in d.get("attribute", {}).get("confidentiality", {}).get("data", []):
        if isinstance(dd.get("amount"), (int, float)):
            records = (records or 0) + dd["amount"]
    cost = None
    imp = d.get("impact", {}) or {}
    if isinstance(imp.get("overall_amount"), (int, float)):
        cost = imp["overall_amount"]
    add("vcdb", org, dt, prec, ";".join(sorted(set(cves))), "", cost, records, "tier1",
        (d.get("reference") or "")[:200])

# ---------------- ransomware.live (tier2: group attribution)
for f in glob.glob(f"{RAW}/rwl_victims_*.json"):
    try:
        d = json.load(open(f))
    except Exception:
        continue
    if not isinstance(d, list):
        continue
    for r in d:
        dt = (r.get("published") or r.get("discovered") or "")[:10]
        if not dt:
            continue
        org = r.get("post_title") or r.get("website") or ""
        add("ransomware.live", org, dt, "day", "", r.get("group_name") or "",
            None, None, "tier2", r.get("post_url") or "")

# ---------------- ransomwatch (tier2; dedupe later)
try:
    d = json.load(open(f"{RAW}/ransomwatch_posts.json"))
    for r in d:
        dt = (r.get("discovered") or "")[:10]
        if not dt:
            continue
        add("ransomwatch", r.get("post_title") or "", dt, "day", "",
            r.get("group_name") or "", None, None, "tier2", "")
except Exception as e:
    print("ransomwatch parse failed:", e)

# ---------------- GDPR fines (tier3, real monetary losses)
try:
    with open(f"{RAW}/gdpr_fines.csv", encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            dt = r.get("Date", "")[:10]
            fine = r.get("Fine_cleaned") or ""
            try:
                cost = float(fine) * 1.08  # EUR -> USD approx
            except ValueError:
                cost = None
            add("gdpr_fines", r.get("Controller", ""), dt, "day", "", "", cost,
                None, "tier3", r.get("Source", ""))
except Exception as e:
    print("gdpr parse failed:", e)

print(f"parsed so far: {len(rows)}")
import collections
print(collections.Counter(r["source"] for r in rows))

# ---------------- SEC 8-K Item 1.05 material cyber incidents (tier3)
seen_cik_date = set()
for f in ("sec_item105.json", "sec_item105_b.json"):
    try:
        d = json.load(open(f"{RAW}/{f}"))
    except Exception:
        continue
    for h in d.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        names = s.get("display_names") or []
        org = names[0].split("  ")[0] if names else ""
        dt = (s.get("period_ending") or s.get("file_date") or "")[:10]
        key = (org, dt)
        if key in seen_cik_date:
            continue
        seen_cik_date.add(key)
        acc = h.get("_id", "").split(":")[0].replace("-", "")
        cik = (s.get("ciks") or [""])[0].lstrip("0")
        doc = h.get("_id", "").split(":")[-1]
        ref = f"https://www.sec.gov/Archives/edgar/data/{cik}/{acc}/{doc}" if acc else ""
        add("sec_8k_item105", org, dt, "day", "", "", None, None, "tier3", ref)

# ---------------- Wikipedia lists (tier1 if CVE mentioned else tier3)
def parse_wiki(fname, source):
    try:
        d = json.load(open(f"{RAW}/{fname}"))
        text = d["parse"]["wikitext"]
    except Exception as e:
        print(f"wiki {source} parse failed:", e)
        return
    # table rows look like: | org || year || records || ... (varies); extract per line-block
    cur = []
    for line in text.splitlines():
        if line.startswith("|-"):
            if cur:
                handle_wiki_row(cur, source)
            cur = []
        elif line.startswith("|") and not line.startswith("|}") and not line.startswith("|+"):
            cur.append(line)
    if cur:
        handle_wiki_row(cur, source)


CELL_RE = re.compile(r"\[\[(?:[^\]|]*\|)?([^\]|]+)\]\]|\{\{[^}]*\}\}")


def handle_wiki_row(lines, source):
    cells = []
    for ln in lines:
        ln = ln.lstrip("|!").strip()
        for part in re.split(r"\|\|", ln):
            part = CELL_RE.sub(lambda m: m.group(1) or "", part).strip()
            part = re.sub(r"'''", "", part)
            if part:
                cells.append(part)
    if len(cells) < 2:
        return
    joined = " | ".join(cells)
    cves = ";".join(sorted(set(CVE_RE.findall(joined))))
    year_m = re.search(r"\b(19|20)\d{2}\b", joined)
    org = cells[0][:120]
    if org.lower() in ("entity", "organisation", "organization", "company", "name", "year"):
        return
    records = None
    cost = None
    for c in cells:
        cm = re.match(r"^([\d,.]+)\s*(million|billion)?$", c.replace(" records", "").strip(), re.I)
        if cm and records is None:
            try:
                v = float(cm.group(1).replace(",", ""))
                mult = {"million": 1e6, "billion": 1e9}.get((cm.group(2) or "").lower(), 1)
                if v * mult >= 10:
                    records = int(v * mult)
            except ValueError:
                pass
        dm = re.search(r"\$\s*([\d,.]+)\s*(million|billion)", c, re.I)
        if dm and cost is None:
            try:
                v = float(dm.group(1).replace(",", ""))
                cost = v * (1e9 if dm.group(2).lower() == "billion" else 1e6)
            except ValueError:
                pass
    dt = f"{year_m.group(0)}-07-01" if year_m else ""
    tier = "tier1" if cves else "tier3"
    add(source, org, dt, "year", cves, "", cost, records, tier, "wikipedia")


parse_wiki("wiki_breaches.json", "wiki_data_breaches")
parse_wiki("wiki_cyberattacks.json", "wiki_cyberattacks")

# ---------------- HHS OCR + WA AG + PRC (tier3, records-based losses)
try:
    with open("data/hhs_breach_clean.csv", encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            try:
                n = float(r["Individuals Affected"])
            except (ValueError, KeyError):
                continue
            if n <= 0:
                continue
            dt = (r.get("Breach Submission Date") or "")[:10]
            add("hhs_ocr", r.get("Name of Covered Entity", ""), dt, "day", "", "",
                None, int(n), "tier3", "")
except Exception as e:
    print("hhs parse failed:", e)

try:
    d = json.load(open("data/wa_breaches.json"))
    for r in d:
        try:
            n = float(r["washingtoniansaffected"])
        except (ValueError, KeyError):
            continue
        if n <= 0:
            continue
        dt = (r.get("datestart") or r.get("dateaware") or "")[:10]
        add("wa_ag", r.get("name", ""), dt, "day", "", "", None, int(n), "tier3", "")
except Exception as e:
    print("wa parse failed:", e)

# ---------------- SansTrace observatoire (CC BY 4.0): CNIL sanctions (tier3,
# real monetary losses in EUR -> USD like the GDPR tracker) + leaks it tracks
# (tier3, records-based, like WA/HHS; records = accounts in the breach per
# Have I Been Pwned, mostly non-French companies)
def us_date(s):
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", (s or "").strip())
    return f"{m.group(3)}-{int(m.group(1)):02d}-{int(m.group(2)):02d}" if m else ""

try:
    with open(f"{RAW}/sanstrace.csv", encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            kind = (r.get("type") or "").strip()
            org = (r.get("organisme") or "").strip()
            dt = (r.get("date") or "")[:10]
            if not org or not dt:
                continue
            if kind == "sanction":
                try:
                    cost = float(r["montant_euros"]) * 1.08  # EUR -> USD approx
                except (ValueError, KeyError):
                    cost = None
                add("sanstrace_cnil", org, dt, "day", "", "", cost, None, "tier3",
                    r.get("permalien") or "")
            elif kind == "fuite":
                try:
                    n = int(r["personnes"])
                except (ValueError, KeyError):
                    n = None
                add("sanstrace_leak", org, dt, "day", "", "", None, n, "tier3",
                    r.get("permalien") or "")
except Exception as e:
    print("sanstrace parse failed:", e)

# ---------------- Iowa AG breach registry (tier3, public records)
try:
    with open(f"{RAW}/iowa_ag_breaches.json", encoding="utf-8") as f:
        d = json.load(f)
    for r in d:
        dt = (r.get("date") or "")[:10]
        if not dt:
            continue
        add("iowa_ag", r.get("org", ""), dt, "day", "", "", None, None, "tier3",
            r.get("notice_url") or "iowaattorneygeneral.gov",
            r.get("industry", ""))
except Exception as e:
    print("iowa parse failed:", e)

# ---------------- California AG breach registry (tier3, public records)
try:
    with open(f"{RAW}/ca_ag_breaches.json", encoding="utf-8") as f:
        d = json.load(f)
    for r in d:
        dt = us_date(r.get("breach_dates", "").split(",")[0]) or \
            us_date(r.get("reported", ""))
        if not dt:
            continue
        add("ca_ag", r.get("org", ""), dt, "day", "", "", None, None, "tier3",
            r.get("notice_url") or "oag.ca.gov")
except Exception as e:
    print("ca parse failed:", e)

# ---------------- CSIS significant cyber incidents (tier3, notable
# state-linked incidents). CSIS entries are descriptive headlines, not
# structured org names: `org` carries the headline and `ref` a content hash
# that identifies the entry, so two incidents opening with the same words in
# the same month are not merged.
try:
    with open(f"{RAW}/csis_incidents.json", encoding="utf-8") as f:
        d = json.load(f)
    for r in d:
        dt = (r.get("date") or "")[:10]
        text = (r.get("text") or "").strip()
        if not dt or not text:
            continue
        add("csis", text, dt, "month", "", "", None, None, "tier3",
            "csis:" + hashlib.sha1(f"{dt[:7]}|{text}".encode("utf-8")).hexdigest()[:12])
except Exception as e:
    print("csis parse failed:", e)

# ---------------- UK ICO personal-data-breach reports (tier3; anonymized
# BI references as pseudo-orgs, quarter-precision dates, records-based losses;
# sector/type detail stays in the raw CSV for scenario work). One report spans
# several rows (per data type / decision), so collapse to one row per BI
# reference with the max records count.
def ico_quarter_date(year, qtr):
    m = {"Qtr 1": "-03-31", "Qtr 2": "-06-30", "Qtr 3": "-09-30", "Qtr 4": "-12-31"}
    tail = m.get((qtr or "").strip())
    return f"{year}{tail}" if year and tail else ""


ICO_BANDS = {
    # the ICO publishes records affected as bands; map to geometric midpoints
    # (open-ended band -> lower bound, conservative)
    "1 to 9": 3,
    "10 to 99": 31,
    "100 to 1k": 316,
    "1k to 10k": 3162,
    "10k to 100k": 31623,
    "100k and above": 100000,
}

try:
    ico_ref = {}
    ico_sector = {}
    with open("incidents/ico_incident_trends.csv", encoding="utf-8-sig",
              errors="replace") as f:
        for r in csv.DictReader(f):
            ref = (r.get("BI Reference") or "").strip()
            dt = ico_quarter_date(r.get("Year", ""), r.get("Quarter", ""))
            if not ref or not dt:
                continue
            try:
                n = ICO_BANDS[(r["No. Data Subjects Affected"] or "").strip()]
            except (KeyError, TypeError):
                n = None  # "Unknown" or unparsed band
            sector = (r.get("Sector") or "").strip()
            if sector:
                ico_sector[ref] = sector
            cur = ico_ref.get(ref)
            if cur is None:
                ico_ref[ref] = [dt, n]
            else:
                cur[0] = min(cur[0], dt)
                if n and (cur[1] or 0) < n:
                    cur[1] = n
    for ref, (dt, n) in ico_ref.items():
        add("ico_dbi", f"ico:{ref}", dt, "month", "", "", None, n, "tier3",
            "ico.org.uk", ico_sector.get(ref, ""))
except Exception as e:
    print("ico parse failed:", e)

# ---------------- dedupe (org-month-source-family) and write
def norm(org):
    return re.sub(r"[^a-z0-9]", "", org.lower())[:40]


# Sources whose rows are individual records rather than reports of one
# incident: regulatory fines (one row per sanction) and the CSIS headline
# feed. Two such rows can share an org label and a month and still be
# distinct records - CNIL anonymizes entities as "AVOCAT" or "MEDECIN", and
# separate CSIS incidents open with the same words - so their identity also
# includes the amount and the reference. For every other source the org-month
# key stands: repeated rows there are the same incident reported again.
RECORD_SOURCES = {"gdpr_fines", "sanstrace_cnil", "csis"}


def dedupe_key(r):
    family = "tier2" if r["tier"] == "tier2" else r["source"]
    identity = (r["cost_usd"], r["ref"]) if r["source"] in RECORD_SOURCES else ""
    return (norm(r["org"]), r["date"][:7], family, identity)


seen = {}
for r in rows:
    key = dedupe_key(r)
    if key not in seen:
        seen[key] = r
    else:
        # prefer records with more info (cve > records > cost)
        cur, new = seen[key], r
        def score(x):
            return bool(x["cve"]) * 4 + bool(x["records"]) * 2 + bool(x["cost_usd"])
        if score(new) > score(cur):
            seen[key] = new

final = sorted(seen.values(), key=lambda r: r["date"])
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(final)

import collections

print(f"total incidents written: {len(final)} -> {OUT}")
print("by source:", collections.Counter(r["source"] for r in final).most_common())
print("by tier:", collections.Counter(r["tier"] for r in final))
print("tier1 (CVE-linked):", sum(1 for r in final if r["tier"] == "tier1"))


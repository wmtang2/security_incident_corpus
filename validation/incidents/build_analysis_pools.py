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
"""Build source-balanced tier3 analysis pools from the unified catalog.

Raw tier3 counts in incidents_all.csv are volume-dominated by the largest
registry (the UK ICO alone is ~90k of ~97k rows here). This script applies
incidents/source_policy.py so downstream work starts balanced:

  data/tier3_freq_pool.csv    org-identifiable rows only (per-org/sector rates)
  data/tier3_loss_pool.csv    equal-count records sample: every source
                              contributes k = min(--cap, smallest source) rows
  data/tier3_loss_summary.csv per-source n + records quantiles (use these)
  data/source_year_counts.csv tier3 counts per source per year (use with
                              jurisdiction denominators, never blended)
"""
import argparse
import csv
import os
import sys
from collections import Counter

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from source_policy import (DEFAULT_LOSS_CAP, SEED, SOURCE_COVERAGE,  # noqa: E402
                           freq_pool, loss_pool, source_year_counts)

CATALOG = "data/incidents_all.csv"
OUT_DIR = "data"

ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
ap.add_argument("--cap", type=int, default=DEFAULT_LOSS_CAP,
                help=f"max loss rows per source (default {DEFAULT_LOSS_CAP})")
ap.add_argument("--seed", type=int, default=SEED)
args = ap.parse_args()

with open(CATALOG, encoding="utf-8") as f:
    rows = [r for r in csv.DictReader(f) if r["tier"] == "tier3"]
print(f"catalog tier3 rows: {len(rows)}")
print("raw by source:")
for src, n in sorted(
        {s: sum(1 for r in rows if r["source"] == s)
         for s in {r["source"] for r in rows}}.items(),
        key=lambda kv: -kv[1]):
    meta = SOURCE_COVERAGE.get(src)
    tag = f"{meta[0]}, org={meta[1]}, records={meta[2]}" if meta else "NOT IN POLICY"
    print(f"  {src:16} {n:7,}  ({tag})")
unlisted = sorted({r["source"] for r in rows} - set(SOURCE_COVERAGE))
if unlisted:
    print(f"WARNING: sources missing from SOURCE_COVERAGE are excluded from "
          f"the pools: {unlisted}")

# ---- frequency pool (org-identifiable only)
fp = freq_pool(rows)
with open(f"{OUT_DIR}/tier3_freq_pool.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["source", "org", "date", "sector"])
    w.writeheader()
    for r in fp:
        w.writerow({"source": r["source"], "org": r["org"],
                    "date": r["date"], "sector": r.get("sector", "")})
print(f"freq pool: {len(fp)} rows -> {OUT_DIR}/tier3_freq_pool.csv")

# ---- loss pool (equal-count sample) + per-source quantiles
pooled, per_source = loss_pool(rows, cap=args.cap, seed=args.seed)
with open(f"{OUT_DIR}/tier3_loss_pool.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["source", "records"])
    w.writeheader()
    for src, rec in pooled:
        w.writerow({"source": src, "records": rec})
per_source_n = Counter(src for src, _ in pooled)
print(f"loss pool: {len(pooled)} rows, equal count per source "
      f"({dict(per_source_n)}) -> {OUT_DIR}/tier3_loss_pool.csv")

summary = {}
for src, vals in per_source.items():
    a = np.array(vals)
    summary[src] = {
        "n": int(a.size),
        "median_records": float(np.median(a)),
        "p25": float(np.percentile(a, 25)),
        "p75": float(np.percentile(a, 75)),
        "p90": float(np.percentile(a, 90)),
        "sampled_into_pool": per_source_n.get(src, 0),
    }
with open(f"{OUT_DIR}/tier3_loss_summary.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["source", "n", "median_records", "p25",
                                      "p75", "p90", "sampled_into_pool"])
    w.writeheader()
    for src, s in summary.items():
        w.writerow({"source": src, **s})
print("per-source records quantiles (use these, not pooled):")
for src, s in summary.items():
    print(f"  {src:16} n={s['n']:7,} median={s['median_records']:12,.0f} "
          f"p90={s['p90']:12,.0f}")

# ---- per-source-year counts (jurisdiction denominators are external:
# see SOURCE_COVERAGE + README)
counts = source_year_counts(rows)
with open(f"{OUT_DIR}/source_year_counts.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["source", "year", "n"])
    w.writeheader()
    for src, years in counts.items():
        for y, n in years.items():
            w.writerow({"source": src, "year": y, "n": n})
print(f"source-year counts -> {OUT_DIR}/source_year_counts.csv "
      f"({len(counts)} sources)")

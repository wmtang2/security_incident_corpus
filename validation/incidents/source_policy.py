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
"""Source-balance policy for tier3 (registry) analyses.

The unified catalog mixes registries with wildly different population bases
(jurisdictions, reporting thresholds, anonymization rules) and volumes: the
UK ICO contributes ~90k anonymized quarterly reports while the Iowa AG
registry holds ~300 records. Pooling tier3 rows as if they sampled one
population biases any loss-magnitude or frequency statistic toward whichever
registry is largest.

Policy (enforced by the pool builders below, not by opinion at analysis time):
  1. Frequency analyses use only ORG-IDENTIFIABLE sources. Anonymized
     pseudo-org rows (ico_dbi) cannot support per-org or per-sector rates and
     are excluded; they are counted per jurisdiction-year instead.
  2. Loss-magnitude analyses use only RECORDS-BEARING sources and compute
     PER-SOURCE quantiles first. A pooled view is provided only as an
     equal-capped sample (default 2,500 rows per source, seed 42) so no
     registry dominates by volume.
  3. Per-source-per-year counts are emitted alongside, so frequencies are
     computed against jurisdiction-appropriate denominators, never blended.

Sources not listed in SOURCE_COVERAGE are treated as ineligible for both
pools (fail-closed) - extend the table when adding a registry.
"""
import random
from collections import defaultdict

DEFAULT_LOSS_CAP = 2500
SEED = 42  # matches repo convention

SOURCE_COVERAGE = {
    # source: (jurisdiction, org_identifiable, records_bearing, date_precision)
    "ico_dbi":        ("UK", False, True, "month"),
    "hhs_ocr":        ("US-healthcare", True, True, "day"),
    "wa_ag":          ("US-WA", True, True, "day"),
    "ca_ag":          ("US-CA", True, False, "day"),
    "iowa_ag":        ("US-IA", True, False, "day"),
    "sanstrace_leak": ("FR/intl", True, True, "day"),
    "sanstrace_cnil": ("FR", True, False, "day"),
    "csis":           ("global", True, False, "month"),
    "gdpr_fines":     ("EU", True, False, "day"),
    "sec_8k_item105": ("US", True, False, "day"),
}


def _covered(rows):
    for r in rows:
        if r.get("source") in SOURCE_COVERAGE:
            yield r


def freq_pool(rows):
    """Org-identifiable tier3 rows usable for per-org/per-sector rates."""
    return [r for r in _covered(rows)
            if SOURCE_COVERAGE[r["source"]][1] and r.get("org")]


def loss_pool(rows, cap=DEFAULT_LOSS_CAP, seed=SEED):
    """Equal-capped records-bearing sample plus per-source groups.

    Returns (pooled_sample, per_source): pooled_sample is a list of
    (source, records) pairs capped at `cap` rows per source; per_source maps
    source -> ALL records (floats). Compute quantiles per_source; use
    pooled_sample only for volume-balanced plotting/regression.
    """
    rng = random.Random(seed)
    by_source = defaultdict(list)
    for r in _covered(rows):
        if not SOURCE_COVERAGE[r["source"]][2]:
            continue
        try:
            n = float(r.get("records") or 0)
        except (TypeError, ValueError):
            continue
        if n > 0:
            by_source[r["source"]].append(n)
    pooled = []
    for src, vals in by_source.items():
        if len(vals) > cap:
            pooled.extend((src, v) for v in rng.sample(vals, cap))
        else:
            pooled.extend((src, v) for v in vals)
    return pooled, dict(by_source)


def source_year_counts(rows):
    """tier3 counts per source per year - use with jurisdiction denominators."""
    counts = defaultdict(lambda: defaultdict(int))
    for r in _covered(rows):
        y = (r.get("date") or "")[:4]
        if y.isdigit():
            counts[r["source"]][y] += 1
    return {s: dict(sorted(v.items())) for s, v in counts.items()}

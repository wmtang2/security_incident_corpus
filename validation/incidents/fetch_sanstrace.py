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
"""Fetch the Observatoire SansTrace daily export of data leaks and CNIL
sanctions.

Source: https://sanstrace.fr/observatoire/ (CC BY 4.0; rows carry their own
licence/attribution columns). Per-record rows:
  type=fuite    a data leak tracked by this French observatory. Every leak
                row is sourced from Have I Been Pwned (itself CC BY 4.0) and
                most concern non-French companies; `personnes` is the number
                of accounts in the breach, not a count of French subjects.
  type=sanction a CNIL sanction: date, organisme, montant_euros (fine in EUR;
                empty for about a quarter of rows, which carry no monetary
                amount). `organisme` can be a generic anonymized label such
                as "AVOCAT", shared by otherwise unrelated sanctioned
                entities.

CNIL's own data.gouv.fr exports are aggregate pivots only (cross-check
anchors, not record-level), so this observatoire is the record-level feed.

Output (data not redistributed): incidents/raw/sanstrace.csv.
"""
import csv
import os
from collections import Counter

import requests

URL = "https://sanstrace.fr/observatoire/fuites.csv"
OUT = "incidents/raw/sanstrace.csv"

os.makedirs("incidents/raw", exist_ok=True)

r = requests.get(URL, timeout=60)
r.raise_for_status()
with open(OUT, "w", encoding="utf-8", newline="") as f:
    f.write(r.text)

with open(OUT, encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))
kinds = Counter(r["type"] for r in rows)
no_amount = sum(1 for r in rows if r["type"] == "sanction" and not r["montant_euros"].strip())
print(f"done: {len(rows)} rows {dict(kinds)} ({no_amount} sanctions without a "
      f"monetary amount) -> {OUT}")

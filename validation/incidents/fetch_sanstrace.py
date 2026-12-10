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
"""Fetch the Observatoire SansTrace daily export of French data leaks and
CNIL sanctions.

Source: https://sanstrace.fr/observatoire/ (CC BY 4.0; rows carry their own
licence/attribution columns; largely compiled from Have I Been Pwned (CC BY)
and CNIL sanction decisions). Per-incident rows:
  type=fuite    French data leak: date, organisme, personnes (records affected)
  type=sanction CNIL sanction: date, organisme, montant_euros (fine in EUR)

CNIL's own data.gouv.fr exports are aggregate pivots only (cross-check
anchors, not incident-level), so this observatoire is the per-incident feed.

Output (data not redistributed): incidents/raw/sanstrace.csv.
"""
import os

import requests

URL = "https://sanstrace.fr/observatoire/fuites.csv"
OUT = "incidents/raw/sanstrace.csv"

os.makedirs("incidents/raw", exist_ok=True)

r = requests.get(URL, timeout=60)
r.raise_for_status()
open(OUT, "w", encoding="utf-8", newline="").write(r.text)

lines = r.text.splitlines()
kinds = {}
for line in lines[1:]:
    kind = line.split(",")[1] if "," in line else "?"
    kinds[kind] = kinds.get(kind, 0) + 1
print(f"done: {len(lines)-1} rows {kinds} -> {OUT}")

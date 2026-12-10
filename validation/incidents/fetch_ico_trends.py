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
"""Fetch the UK ICO "data security incident trends" dataset.

Source: https://ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/
data-security-incident-trends/ (Open Government Licence v3; contains public
sector information licensed under the OGL v3). Despite the page name, the
download is an incident-level CSV (~38 MB): one row per reported personal-data
breach with BI Reference (anonymized), Year/Quarter, Data Subject Type, Data
Type, Decision Taken, Incident Category/Type, No. Data Subjects Affected,
Sector, and Time Taken to Report. Reports are anonymized (no org names);
quarter precision only.

Output: incidents/ico_incident_trends.csv (committed; OGL attribution required).
"""
import re

import requests

PAGE = ("https://ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/"
        "data-security-incident-trends/")
OUT = "incidents/ico_incident_trends.csv"

r = requests.get(PAGE, timeout=60, headers={"User-Agent": "Mozilla/5.0"})
r.raise_for_status()
m = re.search(r'href="(/media2/[^"]*\.csv)"', r.text)
if not m:
    raise RuntimeError("no CSV download link found on the ICO trends page")
csv_url = "https://ico.org.uk" + m.group(1)
print("downloading:", csv_url)

d = requests.get(csv_url, timeout=300, headers={"User-Agent": "Mozilla/5.0"})
d.raise_for_status()
open(OUT, "wb").write(d.content)
print(f"done: {len(d.content) / 1e6:.1f} MB -> {OUT}")

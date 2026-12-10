# Cyber Security Incident Dataset

This folder is a **curated dataset** of cyber security incident information,
assembled from public sources for research and analysis purposes.

**What's here:**
- ~1,400 scored real-world incidents with CVE linkages, EPSS exploitation
  likelihoods, loss estimates, and risk scores
- ~8,300 date-matched controls (non-exploited CVEs) for comparison
- 9,700+ breach loss records from US healthcare, Washington State, and
  Privacy Rights Clearinghouse
- Breach registries from Iowa and California AGs, CNIL sanctions and
  Have I Been Pwned-sourced leaks (SansTrace), and CSIS notable incidents
- 89.6k anonymized UK ICO personal-data-breach reports with sector and
  incident type
- EPSS daily time-series (2021–2026) for thousands of CVEs
- CISA SSVC exploitation decisions (Vulnrichment) and GPZ in-the-wild
  0-day records for `zero_day` validation
- Ransomware group → CVE mapping grounded in CISA advisories
- Pre-computed analysis results, metrics, and visualizations

---

## Dataset Contents

### Committed data files

| File | Size | Description |
|---|---|---|
| `incidents/scored.csv` | ~1.8 MB | 1,364 incidents + 8,312 controls, each scored through a risk model |
| `incidents/score_set.csv` | ~1.1 MB | Pre-scoring entity set (incidents + controls with raw inputs) |
| `incidents/sec_costs.json` | ~17 KB | Quantified cost mentions from SEC 8-K Item 1.05 filings |
| `incidents/group_cve_map.json` | ~5 KB | Ransomware group → exploited CVEs (CISA-sourced) |
| `incidents/nvd_needed.txt` | ~118 KB | CVEs needing NVD records for the incident study |
| `incidents/ico_incident_trends.csv` | ~38 MB | UK ICO personal-data-breach reports: 237.7k rows = 89.6k anonymized reports (BI refs, quarter precision, sector, incident category/type, banded records affected; OGL v3) |
| `results/scenario_table.csv` | ~3 KB | Per-sector per-scenario risk data |
| `results/losses.npz` | ~78 KB | Loss arrays (HHS/WA/PRC) for plotting |
| `results/study_*.json` | 1–12 KB each | Pre-computed analysis results |
| `results/*.png` | 30–150 KB each | Pre-computed visualizations |
| `REPORT.md` | ~40 KB | Full analysis report |

### Schema: `incidents/scored.csv`

| Column | Description |
|---|---|
| `kind` | `incident` or `control` |
| `inc_id` | Unique incident identifier |
| `source` | Origin (vcdb, ransomwatch, sec_edgar, wikipedia, etc.) |
| `org` | Affected organization name |
| `date` | Incident date (ISO 8601) |
| `cve` | Primary CVE identifier |
| `cve_all` | All CVEs associated with the incident (semicolon-separated) |
| `group` | Ransomware group name (for tier2 incidents) |
| `tier` | `tier1` (CVE-linked), `tier2` (group-attributed), `tier3` (no CVE) |
| `cost_usd` | Disclosed dollar loss (if available) |
| `records` | Number of records affected (if available) |
| `tef` | EPSS exploitation probability at incident date |
| `zero_day_flag` | 1 if no EPSS score existed at incident date (0-day) |
| `cve_primary` | The CVE used for scoring (max-EPSS among cve_all) |
| `tef_final` | Final threat event frequency used |
| `zero_day` | Binary: was this a 0-day? |
| `vuln_final` | Vulnerability prior (0.85 exploit existed, 0.25 otherwise) |
| `lm_usd` | Loss magnitude in USD (disclosed, records×$165, or class bucket) |
| `lm_src` | Source of loss magnitude (realized, records_x_perrecord, class_bucket) |
| `lm_universe` | Loss magnitude normalized to [0, 10] universe |
| `score` | Risk score (0–100) |
| `level` | Linguistic risk level (low/medium/high/critical) |

### Source-balance policy for tier3 analyses

The unified catalog mixes registries with different population bases
(jurisdictions, reporting thresholds, anonymization) and volumes - the UK ICO
alone is ~90k of ~97k tier3 rows, while the Iowa registry holds ~400. **Do not
pool tier3 rows as if they sampled one population.** `incidents/source_policy.py`
encodes the policy and `incidents/build_analysis_pools.py` applies it:

| Artifact | Contents | Rule |
|---|---|---|
| `data/tier3_freq_pool.csv` | org-identifiable rows only | anonymized sources (`ico_dbi` pseudo-orgs) and headline feeds (`csis`) cannot support per-org rates and are excluded |
| `data/tier3_loss_pool.csv` | equal-count records sample (seed 42) | every records-bearing source contributes the same number of rows, `k = min(2,500, smallest source)`, so no registry dominates by volume |
| `data/tier3_loss_summary.csv` | per-source n + records quantiles | **compute loss statistics per source; the pooled sample is for plotting only** |
| `data/source_year_counts.csv` | counts per source per year | pair with jurisdiction-appropriate denominators, never blended |

A source missing from `SOURCE_COVERAGE` is excluded from both pools
(fail-closed); `build_analysis_pools.py` warns when the catalog contains one.

Three conventions to know:
- ICO "No. Data Subjects Affected" is published as **bands** ("1 to 9" ... "100k
  and above"); the catalog stores geometric band midpoints (open band -> lower
  bound 100k), so ICO records are order-of-magnitude, not exact. About two
  thirds of ICO reports are classed "Non Cyber" (lost devices, misdirected
  email), consistent with the theft/loss scenarios already in the taxonomy.
- For source `csis` the `org` column holds the incident headline, not an
  organization name. Regulatory fines (`gdpr_fines`, `sanstrace_cnil`) and
  CSIS entries are deduplicated by amount + reference as well as org-month,
  because distinct records can share an anonymized label ("AVOCAT") or an
  opening phrase; every other source keeps the org-month key.
- `scored.csv` is unaffected by any of this: it contains only tier1/tier2
  incidents + CVE controls (`build_score_set.py` ignores tier3).

### Schema: `results/scenario_table.csv`

| Column | Description |
|---|---|
| `sector` | Industry sector (healthcare, business, finance, etc.) |
| `scenario` | Breach type (hacking_incident, ransomware, phishing, etc.) |
| `n` | Number of observed incidents |
| `freq_per_org_yr` | Annualized frequency per organization |
| `median_records` | Median records affected |
| `median_loss_usd` | Median loss in USD |
| `annualized_loss_usd` | Annualized loss (freq × median loss) |
| `score` | Risk score |
| `level` | Risk level |

---

## Data Sources

All data is drawn from public, independently produced sources:

| Source | Data Provided |
|---|---|
| **[CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)** | Known exploited vulnerabilities catalog |
| **[FIRST.org EPSS](https://www.first.org/epss)** | Daily probability-of-exploitation scores for all CVEs |
| **[NVD (FKIE-CAD mirror)](https://github.com/fkie-cad/nvd-json-data-feeds)** | CVSS scores, CWEs, and vulnerability metadata |
| **[Exploit-DB](https://www.exploit-db.com)** | Public exploit publication dates (extraction script only; data not redistributed) |
| **[HHS OCR Breach Portal](https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf)** | US healthcare breach records (7,800+ incidents) |
| **[WA AG Breach Notifications](https://fortress.wa.gov/atg/formbuilder/DataBreachSearch)** | Washington State breach notifications (1,650+ incidents) |
| **[Privacy Rights Clearinghouse](https://privacyrights.org/data-breaches)** | Research breach database |
| **[VCDB](https://github.com/vz-risk/VCDB)** | VERIS Community Database — structured breach records |
| **[ransomware.live](https://www.ransomware.live)** | Ransomware victim posts via the official public API ([API docs](https://www.ransomware.live/apidocs)) (extraction script only; data not redistributed) |
| **[ransomwatch](https://ransomwatch.telemetry.ltd)** | Ransomware blog mirror |
| **SEC EDGAR** | Public company 8-K Item 1.05 cyber-event filings |
| **Wikipedia** | Data breach and cyberattack lists |
| **[GDPR Enforcement Tracker](https://www.enforcementtracker.com)** | Regulatory fines |
| **[SansTrace Observatoire](https://sanstrace.fr/observatoire/)** | Record-level CNIL sanctions (390, with fine amounts) + 473 data leaks tracked by this French observatoire, all Have I Been Pwned-sourced and mostly non-French companies (CC BY 4.0) |
| **[Iowa AG Breach Notifications](https://www.iowaattorneygeneral.gov/for-consumers/security-breach-notifications)** | Iowa breach registry, 2020 and 2023 on (public records; extraction script only) |
| **[California AG Breach List](https://oag.ca.gov/privacy/databreach/list)** | California breach notices (public records; extraction script only) |
| **[CSIS Significant Cyber Incidents](https://www.csis.org/programs/strategic-technologies-program/significant-cyber-incidents)** | Notable state-linked and large-loss incidents since 2006, 1,264 through October 2026 (extraction script only; data not redistributed) |
| **[CISA Vulnrichment](https://github.com/cisagov/vulnrichment)** | SSVC decision points (Exploitation/Automatable/Technical Impact) per enriched CVE |
| **[GPZ 0-day "In the Wild"](https://projectzero.google/0day.html)** | 413 curated in-the-wild 0-day exploits, 2014 on; presence of a CVE is the 0-day signal (extraction script only) |
| **[UK ICO incident trends](https://ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/data-security-incident-trends/)** | 89.6k anonymized personal-data-breach reports (sector, incident category/type, banded records affected, quarter; committed CSV, OGL v3) |
| **Sophos State of Ransomware 2024** | Ransomware victimization rates (cited constants only; no bulk data) |
---

## Maintenance Scripts

The scripts in this folder are tools for **extending and maintaining
the dataset** by fetching fresh data from public sources and reprocessing it.
They are organized as a staged pipeline:

| Stage | Scripts | What it does |
|---|---|---|
| **Fetch** | `build_sample.py`, `fetch_nvd.sh` + `fetch_one.sh`, `incidents/fetch_epss_series.py`, `incidents/fetch_sec_texts.py`, `incidents/fetch_rwl_api.py`, `incidents/fetch_vulnrichment.py`, `incidents/fetch_gpz_0day.py`, `incidents/fetch_sanstrace.py`, `incidents/fetch_ico_trends.py`, `incidents/fetch_csis.py`, `incidents/fetch_state_ag.py` | Download or build CVEs / NVD records / EPSS time-series / SEC texts / ransomware.live victims / SSVC decisions / GPZ 0-days / CNIL+French registry / ICO trends / CSIS incidents / state AG registries |
| **Parse** | `incidents/parse_incidents.py`, `incidents/build_analysis_pools.py`, `extract_features.py`, `build_features2.py` | Normalize raw sources into unified catalog / feature tables; apply the source-balance policy to tier3 |
| **Score** | `run_model.py`, `run_model2.py`, `run_model3.py`, `incidents/build_score_set.py`, `incidents/score_incidents.py` | Attach scores and labels to catalog entities |
| **Analyze** | `analyze.py`, `analyze2.py`, `analyze3.py`, `incidents/analyze_incidents.py`, `study_a_incidents.py`, `study_a_fixed.py`, `study_c_loss_scale.py`, `incidents/scenario_calibration.py`, `incidents/ale_calibration.py` | Compute metrics, studies, and calibrations on the dataset |
| **Plot** | `make_plots.py` … `make_plots5.py` | Generate visualizations of the dataset and results |
| **Configure** | `fix_configuration.py`, `check_unit_mapping.py` | Manage the scale/rule configuration used by scoring |
---

## Usage

This dataset can be used for:

- **Risk model validation** — compare predicted exploitation against known-exploited CVEs
- **Incident analysis** — study the characteristics of real-world cyber incidents
- **Scenario analysis** — examine breach frequencies and losses by sector and type
- **Loss modeling** — analyze breach loss distributions from registry data
- **Vulnerability research** — study EPSS time-series, exploit publication patterns,
  and CVE exploitation timelines
- **Exploitation-evidence joins** — enrich scored incidents per CVE with CISA
  SSVC decisions (`data/vulnrichment_ssvc.csv`: exploitation `none|poc|active` /
  automatable / technical impact / KEV-added date / SSVC update date) and treat
  a CVE's presence on Project Zero's in-the-wild 0-day list
  (`incidents/raw/gpz_0day_itw.csv`) as the 0-day signal

The pre-computed results in `results/` and the analysis in `REPORT.md` are one
example of what can be done with this data. The scripts are provided so you can
reproduce, extend, or adapt the dataset to your own purposes.

### Dependencies

Python 3.11+, `scikit-fuzzy`, `scipy`, `numpy`, `matplotlib`, `requests`.
Optional: `pdfplumber` (CSIS PDF fallback in `incidents/fetch_csis.py`).

### Reproducibility

All PRNG seeds are fixed (seed 42 / 7). Bootstraps use 2,000 iterations.

## License & Attribution

This dataset aggregates data from multiple public sources. Each source retains
its own license and attribution requirements. **You must comply with the terms
of each source when using or redistributing this dataset.**

### Public Domain (US Government)

| Source | License | Attribution |
|---|---|---|
| **CISA KEV** | US Government work — public domain (17 U.S.C. § 105) | No attribution required |
| **CISA Vulnrichment** | US Government work — public domain | No attribution required |
| **HHS OCR Breach Portal** | US Government work — public domain | No attribution required |
| **SEC EDGAR** | US Government work — public domain | No attribution required |
| **NVD (via FKIE-CAD mirror)** | NVD Terms of Use — public service | "This product uses the NVD API but is not endorsed or certified by the NVD" |

### Open Licenses (Copyleft)

| Source | License | Attribution |
|---|---|---|
| **VCDB (VERIS)** | **CC BY-SA 4.0** | Attribute to Verizon Risk Team; share-alike required |
| **Wikipedia** | **CC BY-SA 4.0** | Attribute to Wikipedia contributors; share-alike required |
| **ransomwatch** | **Unlicense** | No attribution required |

### Open Licenses (Attribution Only)

| Source | License | Attribution |
|---|---|---|
| **SansTrace Observatoire** | **CC BY 4.0** | Attribute to SansTrace (sanstrace.fr); rows also credit Have I Been Pwned / CNIL per their `attribution` column |
| **UK ICO incident trends** | **Open Government Licence v3** | "Contains public sector information licensed under the Open Government Licence v3.0"; committed CSV is anonymized ICO data retained under this notice |

### Non-Commercial Licenses

| Source | License | Attribution |
|---|---|---|
| **Privacy Rights Clearinghouse** | **CC BY-NC-SA 4.0** | Attribute to Privacy Rights Clearinghouse; non-commercial use only; share-alike required |
| **GDPR Enforcement Tracker** | **CC BY-NC-SA 4.0** | Attribute to CMS; non-commercial use only; share-alike required |

### Restricted Sources (Extraction Scripts Only)

The following sources prohibit redistribution of their data. The extraction
scripts are provided so you can download the data yourself for your own use:

| Source | Terms | Notes |
|---|---|---|
| **ransomware.live** | All rights reserved; commercial use prohibited without permission | Data not included in this dataset; fetched via the official public API ([API docs](https://www.ransomware.live/apidocs), base `https://api.ransomware.live/v2`, no auth, 1 request/minute rate limit, HTTP 429 beyond it) with `incidents/fetch_rwl_api.py`; monthly files land in gitignored `incidents/raw/rwl_victims_<YYYY>-<MM>.json`, bucketed by attack date, which is the incident date used |
| **Sophos State of Ransomware 2024** | © Sophos Ltd. All rights reserved | Cited constants only ($2.73M mean recovery cost, 59% victimization rate); no bulk data |
| **Exploit-DB** | Terms of Service apply | Data not included; use `build_features2.py` to fetch |
| **CSIS Significant Cyber Incidents** | © CSIS; all rights reserved | Data not included; `incidents/fetch_csis.py` reads the PDF list CSIS publishes (needs `pdfplumber`; known snapshots are listed in the script and the newest entry date is reported, since a new PDF only appears every year or two - pass `--pdf-url` for a newer one). The live page is behind a Cloudflare challenge that rejects scripts; save it from a browser and pass `--html FILE` to merge entries newer than the PDF. Output in gitignored `incidents/raw/csis_incidents.json` |
| **GPZ 0-day "In the Wild"** | © Project Zero / Google; no explicit license on the sheet | Data not included; use `incidents/fetch_gpz_0day.py` (CSV export of the public sheet's "All" tab - the per-year tabs are subsets of it); output in gitignored `incidents/raw/gpz_0day_itw.csv` |
| **Iowa / California AG registries** | State public records; no explicit reuse license | Fetched as public records with `incidents/fetch_state_ag.py` (Iowa yearly listing pages, every `<article>`; California paginated list, ~110 pages); output in gitignored `incidents/raw/{iowa_ag,ca_ag}_breaches.json`. Texas AG registry excluded (Salesforce portal, no machine-readable export); Maine AG portal offline since June 2026 |

### This Project

**Scripts and code** in this repository (all `.py`, `.sh`, and other script files)
are licensed under the **GNU General Public License v3.0** (GPL-3.0), as
provided in the top-level `LICENSE` file.

**Dataset files** (CSV, JSON, text files containing incident data, results, and
other compiled data) remain subject to the licenses of their original sources
as described in the tables above. The compilation may be used under the terms
of the respective source licenses; no additional restriction is asserted over
the data itself.

This is a **security incident corpus** — a curated, validated collection of
publicly available IT security incident data. It is **not** a software product
and is provided for research and analysis purposes only.

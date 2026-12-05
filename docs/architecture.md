# Architecture

## Project structure

```
src/supply_chain/
  cli.py              CLI entry point (click)
  scanner.py          Scan orchestrator
  scoring.py          Risk scoring engine
  reporter.py         HTML report generator with inline SVG charts
  demo.py             Synthetic data for demo mode
  analyzers/
    typosquat.py      Edit distance + keyboard proximity detection
    maintainer.py     Ownership transfer and new account signals
    abandonment.py    Release freshness and issue ratio checks
    vulnerability.py  CVE database lookup
    license.py        SPDX classification and compatibility
    metadata.py       Package metadata quality signals
  parsers/
    requirements.py   requirements.txt, Pipfile, pyproject.toml
    package_json.py   package.json, package-lock.json
    dockerfile.py     Dockerfile dependency extraction
```

## Module responsibilities

### scanner.py

Orchestrates the scan workflow:

1. Detects and parses dependency files using the appropriate parser
2. Runs each analyzer against every parsed package
3. Collects findings and passes to `scoring.py` for risk aggregation
4. Generates the HTML report via `reporter.py`

### analyzers/

Each analyzer implements a common interface and returns a list of findings:

**typosquat.py** -- Maintains a built-in list of 500+ popular packages. Computes Levenshtein distance and keyboard proximity score for each dependency. Flags packages within edit distance 1-2 or with common separator confusion patterns.

**maintainer.py** -- Checks for signals of maintainer compromise: recent ownership transfers, new account as sole maintainer, single maintainer with no organization backing.

**abandonment.py** -- Evaluates package freshness: last release date, open issue ratio, archived repository status, commit activity in the last 12 months.

**vulnerability.py** -- Checks packages against known CVE databases (OSV format). Reports affected versions with fix recommendations. In demo mode, uses synthetic vulnerability data.

**license.py** -- Classifies licenses using SPDX identifiers. Checks for copyleft compatibility with permissive projects, flags restrictive or missing licenses.

**metadata.py** -- Analyzes package metadata quality: missing description, no repository URL, low download counts, install-time hooks, single published version.

### parsers/

Each parser reads a specific dependency file format and returns a normalized list of package names and versions:

- **requirements.py** -- Handles `requirements.txt`, `Pipfile`, and `pyproject.toml`
- **package_json.py** -- Handles `package.json` and `package-lock.json`
- **dockerfile.py** -- Extracts `pip install` and `npm install` commands from Dockerfiles

### scoring.py

Aggregates findings into per-package risk scores (0-10) and overall project risk.

### reporter.py

Generates self-contained HTML with inline SVG pie charts and bar charts.

## Data flow

```
Dependency File
       |
       v
  parsers/*.py  -->  Package List
       |
       v
  analyzers/*.py  -->  Findings
       |
       v
  scoring.py  -->  Risk Scores
       |
       v
  reporter.py  -->  HTML Report
```

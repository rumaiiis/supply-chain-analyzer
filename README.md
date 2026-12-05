# Supply Chain Analyzer

[![CI](https://github.com/rumaiiis/supply-chain-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/supply-chain-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![Docker](https://img.shields.io/badge/docker-ready-blue?style=flat-square)](https://hub.docker.com/r/rumaiiis/supply-chain-analyzer)
[![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/supply-chain-analyzer)
[![CodeQL](https://github.com/rumaiiis/supply-chain-analyzer/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/supply-chain-analyzer/actions/workflows/codeql.yml)

Scan Python and npm dependencies for supply chain security risks. Detects typosquatting, maintainer compromise signals, abandoned packages, known vulnerabilities, and license incompatibilities -- all from the command line with scored HTML reports.

<p align="center">
  <img src="assets/demo.svg" alt="Demo" width="800" />
</p>

## Why this exists

Supply chain attacks target the packages your code depends on. A single typosquatted package name, a hijacked maintainer account, or an abandoned library with unpatched CVEs can compromise your entire build pipeline. This tool checks your dependency files against multiple risk categories and produces a prioritized report so you can act on the highest risks first.

## Key features

- **Typosquatting detection** -- Levenshtein distance + keyboard proximity checks against 500+ popular PyPI and npm packages
- **Maintainer risk analysis** -- ownership transfer detection, new account signals, single-maintainer warnings
- **Abandonment checks** -- last release date, open issue ratio, archived repos, commit activity
- **Vulnerability scanning** -- known CVE lookup with severity ratings and fix version recommendations
- **License compliance** -- copyleft vs permissive compatibility, restrictive license detection, SPDX normalization
- **Metadata analysis** -- missing descriptions, no repo URL, low downloads, install hooks, single-version packages
- **Multi-format parsing** -- requirements.txt, Pipfile, pyproject.toml, package.json, package-lock.json, Dockerfile
- **Scored HTML reports** -- risk matrix, severity distribution pie chart, category breakdown, per-package findings
- **Demo mode** -- 20 synthetic packages with realistic findings for testing and demos

## Risk categories

| Category | What it checks | Severity range |
|----------|---------------|----------------|
| Typosquatting | Edit distance from popular packages, separator confusion | Critical - Medium |
| Maintainer | Ownership transfers, new accounts, single maintainer | High - Low |
| Abandonment | Stale releases, archived repos, unresolved issues | High - Medium |
| Vulnerability | Known CVEs with affected versions and fix guidance | Critical - Low |
| License | Copyleft compatibility, restrictive terms, missing license | High - Low |
| Metadata | Missing docs, low downloads, install hooks, single version | High - Low |

## Quick start

### Install

```bash
git clone https://github.com/rumaiiis/supply-chain-analyzer.git
cd supply-chain-analyzer
pip install -e .
```

### Scan a dependency file

```bash
# Scan requirements.txt
supply-chain scan --file requirements.txt -o report.html

# Scan a whole project directory
supply-chain scan --dir ./my-project -o report.html

# Quick single package check
supply-chain check requests
supply-chain check lodash --ecosystem npm
```

### Demo mode

```bash
# Generate a demo report with 20 synthetic packages
supply-chain demo -o demo_report.html
```

### Sample output

```
$ supply-chain demo -o demo_report.html

[*] Supply Chain Analyzer v1.0.0
[*] Generating demo scan with synthetic data...
[*] Demo scan: 20 packages, 35 findings

Risk Summary:
  Total packages:  20
  Critical:        4
  High:            5
  Medium:          6
  Low:             3
  Clean:           2
  Total findings:  35

Top risks:
  shady-crypto-lib (0.1.0) - score 10.0 [critical]
    - Package uses install-time hooks
    - No homepage or repository URL
  suspicious-data-tool (0.0.1) - score 10.0 [critical]
    - Recent ownership transfer detected
    - No homepage or repository URL
  reqeusts (2.28.0) - score 10.0 [critical]
    - Possible typosquat of 'requests'
  pillow (9.5.0) - score 10.0 [critical]
    - CVE-2024-ZZZZ: Heap buffer overflow in TIFF decoder

[+] HTML report saved: demo_report.html
```

## Architecture

```
supply-chain-analyzer/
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

## Docker

```bash
docker build -t supply-chain-analyzer .
docker run --rm -v $(pwd)/output:/app/output supply-chain-analyzer
docker run --rm supply-chain-analyzer check flask
```

## Tests

```bash
# Run full test suite (35+ tests)
make test

# Run with coverage
make coverage

# Lint
make lint
```

## Related projects

- [container-security-scanner](https://github.com/rumaiiis/container-security-scanner) -- Dockerfile and K8s security scanning
- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rule testing
- [yara-forge](https://github.com/rumaiiis/yara-forge) -- YARA rule development for malware detection

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

# Supply Chain Analyzer

Scan Python and npm dependencies for supply chain security risks. Detects typosquatting, maintainer compromise signals, abandoned packages, known vulnerabilities, and license incompatibilities.

## Overview

Supply chain attacks target the packages your code depends on. A typosquatted package name, a hijacked maintainer account, or an abandoned library with unpatched CVEs can compromise your build pipeline. This tool checks dependency files against multiple risk categories and produces a prioritized report.

## Risk categories

| Category | What it checks | Severity range |
|----------|---------------|----------------|
| Typosquatting | Edit distance from popular packages, separator confusion | Critical - Medium |
| Maintainer | Ownership transfers, new accounts, single maintainer | High - Low |
| Abandonment | Stale releases, archived repos, unresolved issues | High - Medium |
| Vulnerability | Known CVEs with affected versions and fix guidance | Critical - Low |
| License | Copyleft compatibility, restrictive terms, missing license | High - Low |
| Metadata | Missing docs, low downloads, install hooks, single version | High - Low |

## Supported formats

- `requirements.txt` -- Python pip
- `Pipfile` -- Python Pipenv
- `pyproject.toml` -- Python PEP 621
- `package.json` -- npm
- `package-lock.json` -- npm lockfile
- `Dockerfile` -- dependency extraction from RUN commands

## Typosquatting detection

The scanner maintains a built-in list of 500+ popular PyPI and npm packages. For every dependency, it calculates:

- **Levenshtein distance** -- packages within edit distance 1-2 of a popular package
- **Keyboard proximity** -- transposed characters near each other on a QWERTY layout
- **Separator confusion** -- underscores vs hyphens vs dots (e.g., `python-dateutil` vs `python_dateutil`)

## Quick links

- [Getting Started](getting-started.md) -- Installation, demo scan, first real scan
- [CLI Reference](cli-reference.md) -- All commands and flags
- [Architecture](architecture.md) -- Project structure and analyzers
- [Configuration](configuration.md) -- Customization and ecosystem support

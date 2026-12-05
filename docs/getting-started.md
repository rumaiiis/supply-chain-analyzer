# Getting Started

## Prerequisites

- Python 3.10 or later
- pip package manager

## Installation

```bash
git clone https://github.com/rumaiiis/supply-chain-analyzer.git
cd supply-chain-analyzer
pip install -e .
```

## Demo scan

Demo mode uses synthetic package data to demonstrate the full scan workflow:

```bash
supply-chain demo -o demo_report.html
```

This generates findings for 20 synthetic packages including typosquats, abandoned packages, and known vulnerabilities.

## Scan a dependency file

```bash
# Scan requirements.txt
supply-chain scan --file requirements.txt -o report.html

# Scan package.json
supply-chain scan --file package.json -o report.html

# Scan a whole project directory (auto-detects dependency files)
supply-chain scan --dir ./my-project -o report.html
```

## Quick single-package check

Check a specific package without scanning a full dependency file:

```bash
# Check a PyPI package
supply-chain check requests

# Check an npm package
supply-chain check lodash --ecosystem npm
```

## Understanding the report

The HTML report includes:

1. **Risk summary** -- Total packages, findings by severity, overall risk score
2. **Risk matrix** -- Severity distribution pie chart
3. **Category breakdown** -- Findings grouped by risk type (typosquatting, maintainer, etc.)
4. **Per-package findings** -- Detailed findings with evidence and recommendations
5. **Top risks** -- Highest-severity packages listed first

## Docker

```bash
docker build -t supply-chain-analyzer .

# Demo
docker run --rm -v $(pwd)/output:/app/output supply-chain-analyzer

# Scan a file
docker run --rm -v $(pwd):/data -v $(pwd)/output:/app/output \
  supply-chain-analyzer scan --file /data/requirements.txt -o /app/output/report.html
```

## Next steps

- [CLI Reference](cli-reference.md) -- All commands and options
- [Architecture](architecture.md) -- How the analyzers work
- [Configuration](configuration.md) -- Ecosystem support and customization

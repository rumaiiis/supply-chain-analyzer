# CLI Reference

All commands use the `supply-chain` entry point.

## Commands

### `scan`

Scan a dependency file or project directory for supply chain risks.

```bash
supply-chain scan [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--file` | Path to a dependency file | None |
| `--dir` | Path to a project directory (auto-detects files) | None |
| `-o`, `--output` | Output HTML report path | `report.html` |
| `--format` | Output format (`html` or `json`) | `html` |

One of `--file` or `--dir` is required.

**Examples:**

```bash
# Scan a specific file
supply-chain scan --file requirements.txt -o report.html

# Scan a project directory
supply-chain scan --dir ./my-project -o report.html

# JSON output
supply-chain scan --file requirements.txt --format json -o report.json
```

### `demo`

Generate a demo report with 20 synthetic packages and realistic findings.

```bash
supply-chain demo [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-o`, `--output` | Output HTML report path | `demo_report.html` |

### `check`

Quick check a single package by name.

```bash
supply-chain check PACKAGE_NAME [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--ecosystem` | Package ecosystem (`pypi` or `npm`) | `pypi` |

**Examples:**

```bash
supply-chain check requests
supply-chain check lodash --ecosystem npm
```

## Supported file formats

| File | Ecosystem | Parser |
|------|-----------|--------|
| `requirements.txt` | Python | requirements.py |
| `Pipfile` | Python | requirements.py |
| `pyproject.toml` | Python | requirements.py |
| `package.json` | npm | package_json.py |
| `package-lock.json` | npm | package_json.py |
| `Dockerfile` | Mixed | dockerfile.py |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan completed |
| 1 | Error (file not found, parse error, etc.) |

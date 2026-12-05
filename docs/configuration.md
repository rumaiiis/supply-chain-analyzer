# Configuration

## Typosquatting database

The scanner ships with a built-in list of 500+ popular packages for each ecosystem. These are used as reference points for typosquatting detection.

### Detection thresholds

- **Edit distance 1** -- Strong typosquat signal (severity: Critical)
- **Edit distance 2** -- Possible typosquat (severity: High)
- **Separator confusion** -- Underscores/hyphens/dots interchanged (severity: Medium)

### Adding custom reference packages

To add organization-specific packages to the reference list, create a `custom_packages.txt` file:

```text
# One package per line
my-internal-package
our-shared-lib
company-auth-sdk
```

## Vulnerability data

In production mode, the scanner checks packages against the OSV (Open Source Vulnerabilities) database. In demo mode, synthetic vulnerability data is used.

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SCA_OUTPUT_DIR` | Default directory for report output | Current directory |
| `SCA_LOG_LEVEL` | Logging verbosity | `INFO` |
| `SCA_TIMEOUT` | HTTP request timeout for package registry lookups | 10s |

## Docker usage

Mount your project directory for scanning:

```bash
docker run --rm \
  -v $(pwd):/data:ro \
  -v $(pwd)/output:/app/output \
  supply-chain-analyzer scan \
    --file /data/requirements.txt \
    -o /app/output/report.html
```

## Risk scoring

Each finding gets a severity-based score:

| Severity | Score contribution |
|----------|-------------------|
| Critical | 10.0 |
| High | 7.5 |
| Medium | 5.0 |
| Low | 2.5 |

Per-package risk is the maximum finding score. Overall project risk is the average of the top 5 package scores.

## License classification

Licenses are classified into tiers:

| Tier | Examples | Risk |
|------|----------|------|
| Permissive | MIT, BSD, Apache 2.0 | None |
| Weak copyleft | LGPL, MPL | Low |
| Strong copyleft | GPL, AGPL | Medium-High |
| Restrictive | SSPL, BSL | High |
| Missing | No license declared | High |

Compatibility is checked against the project's own license when detectable.

# seclife – Secrets Lifecycle Auditor
test
**seclife** is a command-line tool that inventories, analyzes, and reports on
secrets across AWS and GitHub. It helps security and platform teams answer:

- *What secrets exist and where?*
- *Are any secrets stale, unrotated, over-permissioned, or unused?*
- *Which secrets are referenced in CI/CD workflows?*

seclife never reads secret *values*. It only collects metadata (names, ARNs,
tags, timestamps, policies) to build a lifecycle picture.

---

## Features

| Capability | Description |
|---|---|
| **AWS Scanner** | Inventories Secrets Manager and SSM Parameter Store (SecureString) across regions |
| **GitHub Scanner** | Inventories org, repo, and environment Actions secrets via REST API |
| **CloudTrail Collector** | Best-effort usage signals from `GetSecretValue` / `GetParameter` events |
| **Workflow Scanner** | Static analysis of `.github/workflows/*.yml` for `secrets.NAME` references |
| **Analysis Engine** | Pluggable rules with confidence scoring (0–100) and reasoning strings |
| **Built-in Rules** | Rotation disabled, org secrets visible to all, missing tags, zombie candidates |
| **Reporting** | Markdown and JSON reports with severity summary tables |
| **Doctor Mode** | One-command scan → analyze → report pipeline with exit codes for CI |

---

## Installation

### With pip (from source)

```bash
pip install .
```

### With Poetry (recommended for development)

```bash
poetry install
```

### Verify

```bash
seclife --version
seclife version
```

---

## Authentication Setup

### AWS

seclife uses standard boto3 credential resolution. Any of the following work:

```bash
# Named profile
export AWS_PROFILE=my-profile

# Environment variables
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
export AWS_DEFAULT_REGION=eu-west-1

# Or pass --profile to CLI
seclife scan aws --profile my-profile --regions eu-west-1
```

seclife requires **read-only metadata permissions**. It never calls
`GetSecretValue` or `GetParameter` (with `WithDecryption`). See
[docs/aws_permissions.md](docs/aws_permissions.md) for the minimal IAM policy.

### GitHub

Set a personal access token or GitHub App token:

```bash
export GITHUB_TOKEN=ghp_...
```

The token needs `repo` scope (for private repos) and `admin:org` → `read:org`
(for org-level secrets). See [docs/github_permissions.md](docs/github_permissions.md)
for details.

---

## Quickstart

### 1. Scan

Discover secrets and write an inventory file:

```bash
# AWS – all Secrets Manager + SSM SecureString in two regions
seclife scan aws --regions eu-west-1,us-east-1 --out inventory.json

# AWS – with CloudTrail usage signals
seclife scan aws --regions eu-west-1 --cloudtrail --out inventory.json

# GitHub – all repos in an org
seclife scan github --org acme --out gh_inventory.json

# GitHub – specific repos + workflow scanning
seclife scan github --org acme --repos api,webapp --workflow-scan --out gh_inventory.json
```

### 2. Analyze

Run the rules engine against one or more inventory files:

```bash
seclife analyze --in inventory.json --in gh_inventory.json --out findings.json
```

### 3. Report

Generate a human-readable report:

```bash
# Markdown (default)
seclife report --in findings.json --format md --out report.md

# JSON
seclife report --in findings.json --format json --out report.json

# Fail CI if any HIGH or CRITICAL findings exist
seclife report --in findings.json --threshold high
echo $?  # 0 = clean, 1 = findings above threshold, 2 = error
```

### 4. Doctor (all-in-one)

Scan, analyze, and report in a single command:

```bash
# AWS doctor
seclife doctor aws --regions eu-west-1 --format md --threshold high --out report.md

# GitHub doctor
seclife doctor github --org acme --format md --threshold high --out report.md
```

---

## Usage Examples

### Inventory JSON (excerpt)

```json
[
  {
    "schemaVersion": "1.0.0",
    "name": "prod/db-password",
    "location": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-password",
    "secret_type": "other",
    "provider": "aws",
    "region": "eu-west-1",
    "tags": {"env": "prod", "owner": "platform"},
    "aws_metadata": {
      "arn": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-password",
      "service": "secretsmanager",
      "rotation_enabled": false
    }
  }
]
```

### Markdown Report (excerpt)

```
## Summary

| Severity | Count |
|----------|-------|
| Critical | 0     |
| High     | 2     |
| Medium   | 1     |
| Low      | 1     |
| **Total**| **4** |

## Findings

### 1. AWS secret with rotation disabled and older than threshold [High]

**Rule:** `AWS_ROTATION_DISABLED_OLD`
**Secret:** `prod/db-password`
**Confidence:** 62/100

AWS secret 'prod/db-password' has rotation disabled and is 120 days old

**Reasoning:** Secret is 120 days old with rotation disabled (threshold: 90 days)
```

See [examples/sample_output.md](examples/sample_output.md) for a full sample report.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No findings at or above the severity threshold |
| `1` | One or more findings at or above the severity threshold |
| `2` | Runtime error (bad input, missing credentials, etc.) |

---

## AWS Permissions

seclife requires **read-only** access. It never fetches secret values.

```
secretsmanager:ListSecrets
secretsmanager:GetResourcePolicy    (optional, with --include-policy)
ssm:DescribeParameters
ssm:ListTagsForResource
sts:GetCallerIdentity
cloudtrail:LookupEvents             (optional, with --cloudtrail)
```

See [docs/aws_permissions.md](docs/aws_permissions.md) for a copy-pasteable
IAM policy document.

## GitHub Token Permissions

| Scope | Purpose |
|-------|---------|
| `repo` | Access private repo secrets and environments |
| `admin:org` → `read:org` | List org-level Actions secrets |

Fine-grained tokens: grant **Actions secrets: Read** on target repos and
**Organization secrets: Read** at the org level.

See [docs/github_permissions.md](docs/github_permissions.md) for full guidance.

---

## Built-in Rules

| Rule ID | Severity | Description |
|---------|----------|-------------|
| `AWS_ROTATION_DISABLED_OLD` | High | AWS secret older than N days with rotation disabled |
| `GH_ORG_SECRET_VISIBLE_ALL` | High | GitHub org secret with `visibility=all` |
| `MISSING_TAGS` | Medium | AWS secret missing required tags (default: `env`, `owner`) |
| `ZOMBIE_CANDIDATE` | Low | Secret with no activity beyond the staleness threshold |

All rules produce a **confidence score** (0–100) and a human-readable
**reasoning** string explaining the finding.

---

## Limitations

- **No secret values are ever read.** seclife operates on metadata only.
- **CloudTrail coverage** depends on trail configuration and event retention
  (default 90-day lookback). Events may be incomplete.
- **GitHub workflow scanning** is static regex-based (`secrets.NAME`).
  It does not resolve dynamic references or reusable workflows in other repos.
- **Pagination limits**: GitHub API rate limits apply (seclife retries with
  backoff but may be slow on very large orgs).
- **Pydantic v1** is used for compatibility with Python 3.8+.
  Migration to v2 is planned for a future release.

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `GITHUB_TOKEN environment variable is not set` | Export `GITHUB_TOKEN` before running GitHub commands |
| `Could not determine AWS account ID` | Check AWS credentials and permissions (needs `sts:GetCallerIdentity`) |
| `CloudTrail lookup failed` | Ensure the IAM role has `cloudtrail:LookupEvents` and a trail exists |
| Rate limit errors on GitHub | seclife retries automatically; reduce `--repos` scope or wait |
| `ValidationError` on inventory JSON | Run `seclife validate inventory.json` to pinpoint the issue |

---

## Contributing

Contributions are welcome. Please follow the existing code style and ensure all
checks pass before submitting a PR.

### Development Setup

```bash
# Clone and install
git clone https://github.com/your-org/seclife.git
cd seclife
poetry install

# Run all checks
poetry run black --check .
poetry run isort --check-only .
poetry run flake8 seclife tests
poetry run mypy seclife
poetry run pytest -v
```

### Code Style

- **Formatter**: [black](https://github.com/psf/black) (line length 88)
- **Import sorter**: [isort](https://pycqa.github.io/isort/) (profile: black)
- **Linter**: [flake8](https://flake8.pycqa.org/)
- **Type checker**: [mypy](https://mypy-lang.org/) (strict on `seclife/`)
- **Tests**: [pytest](https://docs.pytest.org/) with [moto](https://github.com/getmoto/moto)
  for AWS mocks and [responses](https://github.com/getsentry/responses) for HTTP mocks

### Project Structure

```
seclife/
  __init__.py              # Version
  models.py                # Pydantic v1 domain models
  cli.py                   # Click CLI (scan, analyze, report, doctor)
  scanner_aws.py           # AWS Secrets Manager + SSM scanner
  scanner_github.py        # GitHub Actions secrets scanner
  collector_cloudtrail.py  # CloudTrail usage signal collector
  collector_github_workflows.py  # Workflow file secret reference scanner
  rules.py                 # Rule base class + 4 built-in rules
  engine.py                # Analysis engine (runs rules, sorts findings)
  report.py                # Markdown + JSON report generators
tests/
  test_models.py
  test_cli.py
  test_scanner_aws.py
  test_scanner_github.py
  test_collector_cloudtrail.py
  test_collector_github_workflows.py
  test_engine.py
  test_report.py
```

---

## License

MIT

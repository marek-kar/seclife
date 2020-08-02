# seclife Sample Output

This document shows example output from a typical seclife workflow.

## 1. Scan Output (inventory.json excerpt)

```json
[
  {
    "schemaVersion": "1.0.0",
    "name": "prod/db-password",
    "location": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-password",
    "secret_type": "other",
    "provider": "aws",
    "region": "eu-west-1",
    "tags": {
      "env": "prod",
      "owner": "platform"
    },
    "created_at": "2020-01-15T10:30:00",
    "last_changed_at": "2020-01-15T10:30:00",
    "aws_metadata": {
      "schemaVersion": "1.0.0",
      "arn": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-password",
      "service": "secretsmanager",
      "kms_key_id": null,
      "rotation_enabled": false,
      "resource_policy": null
    }
  },
  {
    "schemaVersion": "1.0.0",
    "name": "NPM_TOKEN",
    "location": "github://acme/secrets/NPM_TOKEN",
    "secret_type": "other",
    "provider": "github",
    "github_metadata": {
      "schemaVersion": "1.0.0",
      "org": "acme",
      "repo": null,
      "environment": null,
      "secret_name": "NPM_TOKEN",
      "visibility": "all",
      "selected_repos_count": null,
      "updated_at": "2020-03-01T12:00:00+00:00"
    }
  },
  {
    "schemaVersion": "1.0.0",
    "name": "staging/api-key",
    "location": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:staging/api-key",
    "secret_type": "other",
    "provider": "aws",
    "region": "eu-west-1",
    "tags": {},
    "created_at": "2023-06-01T08:00:00",
    "last_changed_at": "2023-06-01T08:00:00",
    "aws_metadata": {
      "schemaVersion": "1.0.0",
      "arn": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:staging/api-key",
      "service": "secretsmanager",
      "kms_key_id": null,
      "rotation_enabled": false,
      "resource_policy": null
    }
  }
]
```

## 2. Analyze Output (findings.json excerpt)

```json
[
  {
    "schemaVersion": "1.0.0",
    "rule_id": "AWS_ROTATION_DISABLED_OLD",
    "title": "AWS secret with rotation disabled and older than threshold",
    "description": "AWS secret 'staging/api-key' has rotation disabled and is 396 days old",
    "severity": "high",
    "confidence": 89,
    "reasoning": "Secret is 396 days old with rotation disabled (threshold: 90 days)",
    "secret_name": "staging/api-key",
    "secret_location": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:staging/api-key",
    "evidence": [
      {
        "schemaVersion": "1.0.0",
        "source": "AWS_ROTATION_DISABLED_OLD",
        "detail": "created_at=2023-06-01T08:00:00, rotation_enabled=False"
      }
    ],
    "recommendations": [
      {
        "schemaVersion": "1.0.0",
        "title": "Enable rotation",
        "description": "Enable automatic rotation for 'staging/api-key'",
        "priority": "high"
      }
    ]
  },
  {
    "schemaVersion": "1.0.0",
    "rule_id": "GH_ORG_SECRET_VISIBLE_ALL",
    "title": "GitHub org secret visible to all repositories",
    "description": "Org secret 'NPM_TOKEN' in 'acme' is visible to all repos",
    "severity": "high",
    "confidence": 95,
    "reasoning": "Org-level secret has visibility='all', exposing it to every repository",
    "secret_name": "NPM_TOKEN",
    "secret_location": "github://acme/secrets/NPM_TOKEN"
  }
]
```

## 3. Markdown Report

```markdown
# seclife Report

**seclife** v0.1.0 — Secrets Lifecycle Auditor

## Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 3 |
| Medium | 1 |
| Low | 1 |
| **Total** | **5** |

## Findings

### 1. GitHub org secret visible to all repositories [High]

**Rule:** `GH_ORG_SECRET_VISIBLE_ALL`

**Secret:** `NPM_TOKEN`

**Confidence:** 95/100

Org secret 'NPM_TOKEN' in 'acme' is visible to all repos

**Reasoning:** Org-level secret has visibility='all', exposing it to every repository

#### Evidence

- **GH_ORG_SECRET_VISIBLE_ALL:** org=acme, visibility=all

#### Recommendations

- **Restrict visibility:** Change visibility to 'selected' or 'private' for 'NPM_TOKEN'

---

### 2. AWS secret with rotation disabled and older than threshold [High]

**Rule:** `AWS_ROTATION_DISABLED_OLD`

**Secret:** `staging/api-key`

**Confidence:** 89/100

AWS secret 'staging/api-key' has rotation disabled and is 396 days old

**Reasoning:** Secret is 396 days old with rotation disabled (threshold: 90 days)

#### Evidence

- **AWS_ROTATION_DISABLED_OLD:** created_at=2023-06-01T08:00:00, rotation_enabled=False

#### Recommendations

- **Enable rotation:** Enable automatic rotation for 'staging/api-key'

---

### 3. AWS secret with rotation disabled and older than threshold [High]

**Rule:** `AWS_ROTATION_DISABLED_OLD`

**Secret:** `prod/db-password`

**Confidence:** 62/100

AWS secret 'prod/db-password' has rotation disabled and is 167 days old

**Reasoning:** Secret is 167 days old with rotation disabled (threshold: 90 days)

#### Evidence

- **AWS_ROTATION_DISABLED_OLD:** created_at=2020-01-15T10:30:00, rotation_enabled=False

#### Recommendations

- **Enable rotation:** Enable automatic rotation for 'prod/db-password'

---

### 4. AWS secret missing required tags [Medium]

**Rule:** `MISSING_TAGS`

**Secret:** `staging/api-key`

**Confidence:** 90/100

AWS secret 'staging/api-key' is missing tags: env, owner

**Reasoning:** Missing 2 of 2 required tags: env, owner

#### Evidence

- **MISSING_TAGS:** present_tags=[], missing=['env', 'owner']

#### Recommendations

- **Add required tags:** Add missing tags (env, owner) to 'staging/api-key'

---

### 5. Secret appears unused (zombie candidate) [Low]

**Rule:** `ZOMBIE_CANDIDATE`

**Secret:** `staging/api-key`

**Confidence:** 69/100

Secret 'staging/api-key' has had no activity for 396 days

**Reasoning:** no activity for 396 days; threshold: 180 days

#### Evidence

- **ZOMBIE_CANDIDATE:** last_activity=2023-06-01T08:00:00, stale_days=396, last_accessed=None, referenced_in_workflows=False

#### Recommendations

- **Review or revoke:** Investigate if 'staging/api-key' is still needed and revoke if unused

---
```

## 4. JSON Report

```json
{
  "version": "0.1.0",
  "total": 5,
  "counts": {
    "Critical": 0,
    "High": 3,
    "Medium": 1,
    "Low": 1
  },
  "findings": [
    {"rule_id": "GH_ORG_SECRET_VISIBLE_ALL", "severity": "high", "confidence": 95, "...": "..."},
    {"rule_id": "AWS_ROTATION_DISABLED_OLD", "severity": "high", "confidence": 89, "...": "..."},
    {"rule_id": "AWS_ROTATION_DISABLED_OLD", "severity": "high", "confidence": 62, "...": "..."},
    {"rule_id": "MISSING_TAGS", "severity": "medium", "confidence": 90, "...": "..."},
    {"rule_id": "ZOMBIE_CANDIDATE", "severity": "low", "confidence": 69, "...": "..."}
  ]
}
```

## 5. Exit Codes

```bash
$ seclife report --in findings.json --threshold high
# Outputs report to stdout
$ echo $?
1    # Findings above threshold exist

$ seclife report --in findings.json --threshold critical
# Outputs report to stdout
$ echo $?
0    # No critical findings

$ seclife report --in /nonexistent.json
Error reading /nonexistent.json: ...
$ echo $?
2    # Runtime error
```

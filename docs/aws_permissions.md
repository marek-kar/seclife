# AWS IAM Permissions for seclife

seclife requires **read-only metadata access**. It never reads secret values.

## Minimal IAM Policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SeclifeSecretsManagerReadOnly",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:ListSecrets",
        "secretsmanager:DescribeSecret"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SeclifeSSMReadOnly",
      "Effect": "Allow",
      "Action": [
        "ssm:DescribeParameters",
        "ssm:ListTagsForResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SeclifeSTS",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

## Optional: Resource Policies

If you use `--include-policy`, add:

```json
{
  "Sid": "SeclifeResourcePolicy",
  "Effect": "Allow",
  "Action": [
    "secretsmanager:GetResourcePolicy"
  ],
  "Resource": "*"
}
```

## Optional: CloudTrail Usage Signals

If you use `--cloudtrail`, add:

```json
{
  "Sid": "SeclifeCloudTrail",
  "Effect": "Allow",
  "Action": [
    "cloudtrail:LookupEvents"
  ],
  "Resource": "*"
}
```

## Actions NOT Required

seclife does **not** need any of the following:

| Action | Reason |
|--------|--------|
| `secretsmanager:GetSecretValue` | seclife never reads secret values |
| `ssm:GetParameter` | seclife never reads parameter values |
| `ssm:GetParametersByPath` | seclife uses `DescribeParameters` only |
| `kms:Decrypt` | No decryption is performed |

## Scoping by Region or Resource

To restrict seclife to specific regions or resources, use the `Condition` or
`Resource` fields in the IAM policy:

```json
{
  "Sid": "SeclifeSecretsManagerScoped",
  "Effect": "Allow",
  "Action": [
    "secretsmanager:ListSecrets"
  ],
  "Resource": "*",
  "Condition": {
    "StringEquals": {
      "aws:RequestedRegion": ["eu-west-1", "us-east-1"]
    }
  }
}
```

## Multi-Account Setup

For scanning across multiple AWS accounts, use cross-account IAM roles with
`sts:AssumeRole` and pass the appropriate `--profile` for each account.
seclife resolves credentials through the standard boto3 credential chain.

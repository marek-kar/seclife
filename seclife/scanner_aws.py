import logging
from typing import List, Optional

import boto3
from botocore.exceptions import ClientError

from seclife.models import AwsMetadata, InventoryItem, SecretType

logger = logging.getLogger(__name__)


def _build_session(profile: Optional[str] = None) -> boto3.Session:
    return boto3.Session(profile_name=profile)


def _get_account_id(session: boto3.Session) -> str:
    sts = session.client("sts")
    return str(sts.get_caller_identity()["Account"])


def _scan_secrets_manager(
    session: boto3.Session,
    region: str,
    include_policy: bool,
) -> List[InventoryItem]:
    client = session.client("secretsmanager", region_name=region)
    items: List[InventoryItem] = []
    paginator = client.get_paginator("list_secrets")

    for page in paginator.paginate():
        for secret in page.get("SecretList", []):
            arn = secret["ARN"]

            resource_policy: Optional[str] = None
            if include_policy:
                try:
                    resp = client.get_resource_policy(SecretId=arn)
                    resource_policy = resp.get("ResourcePolicy")
                except ClientError:
                    logger.debug("Could not fetch resource policy for %s", arn)

            tags = {t["Key"]: t["Value"] for t in secret.get("Tags", [])}

            item = InventoryItem(
                name=secret.get("Name", ""),
                location=arn,
                secret_type=SecretType.OTHER,
                provider="aws",
                region=region,
                description=secret.get("Description"),
                tags=tags,
                last_changed_at=secret.get("LastChangedDate"),
                created_at=secret.get("CreatedDate"),
                aws_metadata=AwsMetadata(
                    arn=arn,
                    service="secretsmanager",
                    kms_key_id=secret.get("KmsKeyId"),
                    rotation_enabled=secret.get("RotationEnabled", False),
                    resource_policy=resource_policy,
                ),
            )
            items.append(item)

    return items


def _scan_ssm_parameters(
    session: boto3.Session,
    region: str,
    account_id: str,
) -> List[InventoryItem]:
    client = session.client("ssm", region_name=region)
    items: List[InventoryItem] = []
    paginator = client.get_paginator("describe_parameters")
    filters = [{"Key": "Type", "Values": ["SecureString"]}]

    for page in paginator.paginate(ParameterFilters=filters):
        for param in page.get("Parameters", []):
            param_name = param["Name"]
            separator = "" if param_name.startswith("/") else "/"
            arn = "arn:aws:ssm:{}:{}:parameter{}{}".format(
                region, account_id, separator, param_name
            )

            tags: dict = {}
            try:
                tags_resp = client.list_tags_for_resource(
                    ResourceType="Parameter",
                    ResourceId=param_name,
                )
                tags = {t["Key"]: t["Value"] for t in tags_resp.get("TagList", [])}
            except ClientError:
                logger.debug("Could not fetch tags for parameter %s", param_name)

            item = InventoryItem(
                name=param_name,
                location=arn,
                secret_type=SecretType.OTHER,
                provider="aws",
                region=region,
                description=param.get("Description"),
                tags=tags,
                last_changed_at=param.get("LastModifiedDate"),
                aws_metadata=AwsMetadata(
                    arn=arn,
                    service="ssm",
                    kms_key_id=param.get("KeyId"),
                    rotation_enabled=False,
                ),
            )
            items.append(item)

    return items


def scan_aws(
    profile: Optional[str] = None,
    regions: Optional[List[str]] = None,
    include_policy: bool = False,
) -> List[InventoryItem]:
    session = _build_session(profile)

    if not regions:
        regions = [session.region_name or "us-east-1"]

    try:
        account_id = _get_account_id(session)
    except Exception:
        account_id = "unknown"
        logger.warning("Could not determine AWS account ID")

    items: List[InventoryItem] = []

    for region in regions:
        try:
            items.extend(_scan_secrets_manager(session, region, include_policy))
        except Exception as exc:
            logger.warning("SecretsManager scan failed in %s: %s", region, exc)

        try:
            items.extend(_scan_ssm_parameters(session, region, account_id))
        except Exception as exc:
            logger.warning("SSM scan failed in %s: %s", region, exc)

    return items

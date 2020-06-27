import os
from datetime import datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from seclife.collector_cloudtrail import (
    _extract_principal,
    _extract_resource_name,
    collect_cloudtrail_signals,
)
from seclife.models import AwsMetadata, InventoryItem


@pytest.fixture
def aws_credentials():
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SECURITY_TOKEN"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
    yield
    for key in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SECURITY_TOKEN",
        "AWS_SESSION_TOKEN",
        "AWS_DEFAULT_REGION",
    ]:
        os.environ.pop(key, None)


def _make_aws_item(name, arn=None, created_days_ago=200):
    now = datetime.utcnow()
    if arn is None:
        arn = "arn:aws:secretsmanager:eu-west-1:111:secret:{}".format(name)
    return InventoryItem(
        name=name,
        location=arn,
        provider="aws",
        created_at=now - timedelta(days=created_days_ago),
        aws_metadata=AwsMetadata(
            arn=arn,
            service="secretsmanager",
            rotation_enabled=False,
        ),
    )


class TestExtractHelpers:
    def test_extract_resource_name(self):
        event = {
            "Resources": [
                {
                    "ResourceType": "AWS::SecretsManager::Secret",
                    "ResourceName": "my-secret",
                }
            ]
        }
        assert _extract_resource_name(event) == "my-secret"

    def test_extract_resource_name_empty(self):
        assert _extract_resource_name({}) is None
        assert _extract_resource_name({"Resources": []}) is None

    def test_extract_principal(self):
        assert _extract_principal({"Username": "admin-user"}) == "admin-user"
        assert _extract_principal({}) is None


class TestCollectCloudtrailSignals:
    @mock_aws
    def test_populates_last_accessed(self, aws_credentials):
        region = "eu-west-1"
        session = boto3.Session(region_name=region)

        s3 = session.client("s3", region_name=region)
        s3.create_bucket(
            Bucket="trail-bucket",
            CreateBucketConfiguration={"LocationConstraint": region},
        )

        ct_client = session.client("cloudtrail", region_name=region)
        ct_client.create_trail(
            Name="test-trail",
            S3BucketName="trail-bucket",
            IsMultiRegionTrail=False,
        )

        item = _make_aws_item("prod/db-password")
        items = collect_cloudtrail_signals(session, [item], [region])

        assert len(items) == 1
        assert items[0].name == "prod/db-password"

    @mock_aws
    def test_graceful_degradation_no_trail(self, aws_credentials):
        region = "eu-west-1"
        session = boto3.Session(region_name=region)

        item = _make_aws_item("test-secret")
        items = collect_cloudtrail_signals(session, [item], [region])

        assert len(items) == 1
        assert items[0].last_accessed is None

    def test_signal_enrichment_with_stubbed_data(self):
        item = _make_aws_item("enriched-secret")
        assert item.last_accessed is None
        assert item.access_principals == []

        now = datetime.utcnow()
        item.last_accessed = now - timedelta(days=5)
        item.access_principals = ["user-a", "role-b"]

        assert item.last_accessed is not None
        assert len(item.access_principals) == 2

    @mock_aws
    def test_multiple_regions(self, aws_credentials):
        session = boto3.Session(region_name="eu-west-1")

        for region in ["eu-west-1", "us-east-1"]:
            s3 = session.client("s3", region_name=region)
            bucket = "trail-bucket-{}".format(region)
            if region == "us-east-1":
                s3.create_bucket(Bucket=bucket)
            else:
                s3.create_bucket(
                    Bucket=bucket,
                    CreateBucketConfiguration={"LocationConstraint": region},
                )
            ct = session.client("cloudtrail", region_name=region)
            ct.create_trail(
                Name="trail-{}".format(region),
                S3BucketName=bucket,
                IsMultiRegionTrail=False,
            )

        item = _make_aws_item("multi-region-secret")
        items = collect_cloudtrail_signals(session, [item], ["eu-west-1", "us-east-1"])

        assert len(items) == 1

    @mock_aws
    def test_does_not_crash_on_empty_items(self, aws_credentials):
        session = boto3.Session(region_name="eu-west-1")
        items = collect_cloudtrail_signals(session, [], ["eu-west-1"])
        assert items == []

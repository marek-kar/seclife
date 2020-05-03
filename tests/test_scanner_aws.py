import json
import os

import boto3
import pytest
from click.testing import CliRunner
from moto import mock_aws

from seclife.cli import main
from seclife.scanner_aws import _scan_secrets_manager, _scan_ssm_parameters, scan_aws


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


@mock_aws
def _create_secrets(region: str = "eu-west-1") -> None:
    client = boto3.client("secretsmanager", region_name=region)
    client.create_secret(
        Name="prod/db-password",
        SecretString="hunter2",
        Description="Production database password",
        Tags=[
            {"Key": "env", "Value": "prod"},
            {"Key": "team", "Value": "platform"},
        ],
    )
    client.create_secret(
        Name="prod/api-key",
        SecretString="ak-12345",
    )


@mock_aws
def _create_ssm_params(region: str = "eu-west-1") -> None:
    client = boto3.client("ssm", region_name=region)
    client.put_parameter(
        Name="/prod/db-connection-string",
        Value="postgresql://secret",
        Type="SecureString",
        Description="DB connection string",
        Tags=[
            {"Key": "env", "Value": "prod"},
        ],
    )
    client.put_parameter(
        Name="/prod/plain-param",
        Value="not-a-secret",
        Type="String",
    )
    client.put_parameter(
        Name="/prod/another-secure",
        Value="topsecret",
        Type="SecureString",
    )


class TestScanSecretsManager:
    @mock_aws
    def test_finds_all_secrets(self, aws_credentials):
        region = "eu-west-1"
        client = boto3.client("secretsmanager", region_name=region)
        client.create_secret(Name="secret-a", SecretString="val-a")
        client.create_secret(Name="secret-b", SecretString="val-b")

        session = boto3.Session(region_name=region)
        items = _scan_secrets_manager(session, region, include_policy=False)

        assert len(items) == 2
        names = {i.name for i in items}
        assert names == {"secret-a", "secret-b"}

    @mock_aws
    def test_collects_metadata(self, aws_credentials):
        region = "eu-west-1"
        client = boto3.client("secretsmanager", region_name=region)
        client.create_secret(
            Name="my-secret",
            SecretString="value",
            Description="A test secret",
            Tags=[{"Key": "env", "Value": "test"}],
        )

        session = boto3.Session(region_name=region)
        items = _scan_secrets_manager(session, region, include_policy=False)

        assert len(items) == 1
        item = items[0]
        assert item.provider == "aws"
        assert item.region == region
        assert item.description == "A test secret"
        assert item.tags == {"env": "test"}
        assert item.aws_metadata is not None
        assert item.aws_metadata.service == "secretsmanager"
        assert item.aws_metadata.arn.startswith("arn:aws:secretsmanager:")

    @mock_aws
    def test_include_policy(self, aws_credentials):
        region = "eu-west-1"
        client = boto3.client("secretsmanager", region_name=region)
        client.create_secret(Name="policy-secret", SecretString="val")

        session = boto3.Session(region_name=region)
        items = _scan_secrets_manager(session, region, include_policy=True)

        assert len(items) == 1
        assert items[0].aws_metadata is not None


class TestScanSsmParameters:
    @mock_aws
    def test_finds_only_secure_strings(self, aws_credentials):
        region = "eu-west-1"
        client = boto3.client("ssm", region_name=region)
        client.put_parameter(Name="/secure-one", Value="s1", Type="SecureString")
        client.put_parameter(Name="/plain-one", Value="p1", Type="String")
        client.put_parameter(Name="/secure-two", Value="s2", Type="SecureString")

        session = boto3.Session(region_name=region)
        items = _scan_ssm_parameters(session, region, account_id="123456789012")

        assert len(items) == 2
        names = {i.name for i in items}
        assert names == {"/secure-one", "/secure-two"}

    @mock_aws
    def test_collects_metadata(self, aws_credentials):
        region = "us-east-1"
        client = boto3.client("ssm", region_name=region)
        client.put_parameter(
            Name="/app/db-pass",
            Value="secret",
            Type="SecureString",
            Description="Database password",
            Tags=[{"Key": "team", "Value": "backend"}],
        )

        session = boto3.Session(region_name=region)
        items = _scan_ssm_parameters(session, region, account_id="111222333444")

        assert len(items) == 1
        item = items[0]
        assert item.provider == "aws"
        assert item.region == region
        assert item.description == "Database password"
        assert item.tags == {"team": "backend"}
        assert item.aws_metadata is not None
        assert item.aws_metadata.service == "ssm"
        assert "111222333444" in item.aws_metadata.arn
        assert item.aws_metadata.rotation_enabled is False


class TestScanAws:
    @mock_aws
    def test_multi_region(self, aws_credentials):
        for region in ["eu-west-1", "us-east-1"]:
            client = boto3.client("secretsmanager", region_name=region)
            client.create_secret(Name=f"secret-{region}", SecretString="val")

        items = scan_aws(regions=["eu-west-1", "us-east-1"])

        assert len(items) >= 2
        regions_found = {i.region for i in items}
        assert "eu-west-1" in regions_found
        assert "us-east-1" in regions_found

    @mock_aws
    def test_empty_account(self, aws_credentials):
        items = scan_aws(regions=["eu-west-1"])
        assert items == []

    @mock_aws
    def test_mixed_services(self, aws_credentials):
        region = "eu-west-1"
        sm = boto3.client("secretsmanager", region_name=region)
        sm.create_secret(Name="sm-secret", SecretString="val")

        ssm = boto3.client("ssm", region_name=region)
        ssm.put_parameter(Name="/app/secure-param", Value="val", Type="SecureString")

        items = scan_aws(regions=[region])

        assert len(items) == 2
        services = {i.aws_metadata.service for i in items if i.aws_metadata}
        assert services == {"secretsmanager", "ssm"}


class TestScanAwsCli:
    @mock_aws
    def test_scan_aws_stdout(self, aws_credentials):
        region = "eu-west-1"
        client = boto3.client("secretsmanager", region_name=region)
        client.create_secret(Name="cli-secret", SecretString="val")

        runner = CliRunner()
        result = runner.invoke(main, ["scan", "aws", "--regions", region])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)
        assert len(data) >= 1
        assert data[0]["name"] == "cli-secret"

    @mock_aws
    def test_scan_aws_to_file(self, aws_credentials, tmp_path):
        region = "eu-west-1"
        client = boto3.client("secretsmanager", region_name=region)
        client.create_secret(Name="file-secret", SecretString="val")

        outfile = str(tmp_path / "inventory.json")
        runner = CliRunner()
        result = runner.invoke(
            main, ["scan", "aws", "--regions", region, "--out", outfile]
        )

        assert result.exit_code == 0
        assert "1 item(s)" in result.output

        with open(outfile) as fh:
            data = json.load(fh)
        assert len(data) == 1
        assert data[0]["provider"] == "aws"

    @mock_aws
    def test_scan_aws_include_policy(self, aws_credentials):
        region = "eu-west-1"
        client = boto3.client("secretsmanager", region_name=region)
        client.create_secret(Name="policy-secret", SecretString="val")

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["scan", "aws", "--regions", region, "--include-policy"],
        )

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) >= 1

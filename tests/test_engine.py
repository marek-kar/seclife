import json
from datetime import datetime, timedelta
from typing import List

import pytest
from click.testing import CliRunner

from seclife.cli import main
from seclife.engine import analyze
from seclife.models import AwsMetadata, GitHubMetadata, InventoryItem, Severity
from seclife.rules import (
    AWSRotationDisabledAndOld,
    GitHubOrgSecretVisibleToAll,
    MissingTags,
    Rule,
    ZombieCandidate,
)

NOW = datetime(2024, 7, 1, 12, 0, 0)


@pytest.fixture
def old_aws_no_rotation() -> InventoryItem:
    return InventoryItem(
        name="prod/db-password",
        location="arn:aws:secretsmanager:eu-west-1:111:secret:prod/db-password",
        provider="aws",
        created_at=NOW - timedelta(days=120),
        tags={"env": "prod"},
        aws_metadata=AwsMetadata(
            arn="arn:aws:secretsmanager:eu-west-1:111:secret:prod/db-password",
            service="secretsmanager",
            rotation_enabled=False,
        ),
    )


@pytest.fixture
def young_aws_no_rotation() -> InventoryItem:
    return InventoryItem(
        name="staging/api-key",
        location="arn:aws:secretsmanager:eu-west-1:111:secret:staging/api-key",
        provider="aws",
        created_at=NOW - timedelta(days=30),
        tags={"env": "staging", "owner": "team-a"},
        aws_metadata=AwsMetadata(
            arn="arn:aws:secretsmanager:eu-west-1:111:secret:staging/api-key",
            service="secretsmanager",
            rotation_enabled=False,
        ),
    )


@pytest.fixture
def aws_with_rotation() -> InventoryItem:
    return InventoryItem(
        name="prod/rotated-key",
        location="arn:aws:secretsmanager:eu-west-1:111:secret:prod/rotated-key",
        provider="aws",
        created_at=NOW - timedelta(days=200),
        tags={"env": "prod", "owner": "platform"},
        aws_metadata=AwsMetadata(
            arn="arn:aws:secretsmanager:eu-west-1:111:secret:prod/rotated-key",
            service="secretsmanager",
            rotation_enabled=True,
        ),
    )


@pytest.fixture
def gh_org_secret_all() -> InventoryItem:
    return InventoryItem(
        name="NPM_TOKEN",
        location="github://acme/secrets/NPM_TOKEN",
        provider="github",
        github_metadata=GitHubMetadata(
            org="acme",
            secret_name="NPM_TOKEN",
            visibility="all",
        ),
    )


@pytest.fixture
def gh_org_secret_selected() -> InventoryItem:
    return InventoryItem(
        name="DEPLOY_KEY",
        location="github://acme/secrets/DEPLOY_KEY",
        provider="github",
        github_metadata=GitHubMetadata(
            org="acme",
            secret_name="DEPLOY_KEY",
            visibility="selected",
            selected_repos_count=2,
        ),
    )


@pytest.fixture
def aws_missing_tags() -> InventoryItem:
    return InventoryItem(
        name="dev/no-tags",
        location="arn:aws:secretsmanager:eu-west-1:111:secret:dev/no-tags",
        provider="aws",
        created_at=NOW - timedelta(days=10),
        tags={},
        aws_metadata=AwsMetadata(
            arn="arn:aws:secretsmanager:eu-west-1:111:secret:dev/no-tags",
            service="secretsmanager",
            rotation_enabled=True,
        ),
    )


@pytest.fixture
def zombie_secret() -> InventoryItem:
    return InventoryItem(
        name="legacy/old-token",
        location="arn:aws:ssm:eu-west-1:111:parameter/legacy/old-token",
        provider="aws",
        created_at=NOW - timedelta(days=400),
        last_changed_at=NOW - timedelta(days=300),
        tags={"env": "legacy", "owner": "nobody"},
        aws_metadata=AwsMetadata(
            arn="arn:aws:ssm:eu-west-1:111:parameter/legacy/old-token",
            service="ssm",
            rotation_enabled=False,
        ),
    )


class TestAWSRotationDisabledAndOld:
    def test_flags_old_unrotated(self, old_aws_no_rotation):
        rule = AWSRotationDisabledAndOld(max_age_days=90, now=NOW)
        findings = rule.evaluate([old_aws_no_rotation])

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "AWS_ROTATION_DISABLED_OLD"
        assert f.severity == Severity.HIGH
        assert f.confidence >= 50
        assert f.reasoning is not None
        assert "120" in f.reasoning
        assert f.secret_name == "prod/db-password"

    def test_ignores_young_secret(self, young_aws_no_rotation):
        rule = AWSRotationDisabledAndOld(max_age_days=90, now=NOW)
        findings = rule.evaluate([young_aws_no_rotation])
        assert findings == []

    def test_ignores_rotated_secret(self, aws_with_rotation):
        rule = AWSRotationDisabledAndOld(max_age_days=90, now=NOW)
        findings = rule.evaluate([aws_with_rotation])
        assert findings == []

    def test_confidence_increases_with_age(self):
        items = []
        for age in [100, 200, 400]:
            items.append(
                InventoryItem(
                    name="secret-{}d".format(age),
                    location="arn:test:{}".format(age),
                    provider="aws",
                    created_at=NOW - timedelta(days=age),
                    aws_metadata=AwsMetadata(
                        arn="arn:test:{}".format(age),
                        service="secretsmanager",
                        rotation_enabled=False,
                    ),
                )
            )
        rule = AWSRotationDisabledAndOld(max_age_days=90, now=NOW)
        findings = rule.evaluate(items)
        assert len(findings) == 3
        confidences = [f.confidence for f in findings]
        assert confidences == sorted(confidences)


class TestGitHubOrgSecretVisibleToAll:
    def test_flags_all_visibility(self, gh_org_secret_all):
        rule = GitHubOrgSecretVisibleToAll()
        findings = rule.evaluate([gh_org_secret_all])

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "GH_ORG_SECRET_VISIBLE_ALL"
        assert f.severity == Severity.HIGH
        assert f.confidence == 95
        assert f.secret_name == "NPM_TOKEN"

    def test_ignores_selected_visibility(self, gh_org_secret_selected):
        rule = GitHubOrgSecretVisibleToAll()
        findings = rule.evaluate([gh_org_secret_selected])
        assert findings == []

    def test_ignores_repo_level_secret(self):
        item = InventoryItem(
            name="REPO_SECRET",
            location="github://acme/webapp/secrets/REPO_SECRET",
            provider="github",
            github_metadata=GitHubMetadata(
                org="acme",
                repo="webapp",
                secret_name="REPO_SECRET",
                visibility="all",
            ),
        )
        rule = GitHubOrgSecretVisibleToAll()
        findings = rule.evaluate([item])
        assert findings == []


class TestMissingTags:
    def test_flags_missing_tags(self, aws_missing_tags):
        rule = MissingTags(required_tags={"env", "owner"})
        findings = rule.evaluate([aws_missing_tags])

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "MISSING_TAGS"
        assert "env" in f.description
        assert "owner" in f.description
        assert f.confidence >= 60

    def test_ignores_fully_tagged(self, young_aws_no_rotation):
        rule = MissingTags(required_tags={"env", "owner"})
        findings = rule.evaluate([young_aws_no_rotation])
        assert findings == []

    def test_partial_tags(self, old_aws_no_rotation):
        rule = MissingTags(required_tags={"env", "owner", "team"})
        findings = rule.evaluate([old_aws_no_rotation])
        assert len(findings) == 1
        assert "owner" in findings[0].description
        assert "team" in findings[0].description

    def test_ignores_non_aws(self, gh_org_secret_all):
        rule = MissingTags()
        findings = rule.evaluate([gh_org_secret_all])
        assert findings == []


class TestZombieCandidate:
    def test_flags_stale_secret(self, zombie_secret):
        rule = ZombieCandidate(stale_days=180, now=NOW)
        findings = rule.evaluate([zombie_secret])

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "ZOMBIE_CANDIDATE"
        assert f.severity == Severity.LOW
        assert f.confidence >= 30
        assert "300" in f.reasoning

    def test_ignores_active_secret(self, young_aws_no_rotation):
        rule = ZombieCandidate(stale_days=180, now=NOW)
        findings = rule.evaluate([young_aws_no_rotation])
        assert findings == []

    def test_uses_created_at_if_no_last_changed(self):
        item = InventoryItem(
            name="old-created",
            location="arn:test:old",
            provider="aws",
            created_at=NOW - timedelta(days=365),
            last_changed_at=None,
        )
        rule = ZombieCandidate(stale_days=180, now=NOW)
        findings = rule.evaluate([item])
        assert len(findings) == 1


class TestAnalyzeEngine:
    def test_deterministic_ordering(
        self,
        old_aws_no_rotation,
        gh_org_secret_all,
        aws_missing_tags,
        zombie_secret,
    ):
        items = [
            zombie_secret,
            aws_missing_tags,
            gh_org_secret_all,
            old_aws_no_rotation,
        ]
        rules: List[Rule] = [
            AWSRotationDisabledAndOld(max_age_days=90, now=NOW),
            GitHubOrgSecretVisibleToAll(),
            MissingTags(required_tags={"env", "owner"}),
            ZombieCandidate(stale_days=180, now=NOW),
        ]
        findings = analyze(items, rules=rules)

        assert len(findings) >= 4

        severities = [f.severity.value for f in findings]
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        mapped = [sev_order[s] for s in severities]
        assert mapped == sorted(mapped)

        findings_again = analyze(items, rules=rules)
        assert [f.rule_id for f in findings] == [f.rule_id for f in findings_again]
        assert [f.secret_name for f in findings] == [
            f.secret_name for f in findings_again
        ]

    def test_empty_inventory(self):
        findings = analyze([], rules=[AWSRotationDisabledAndOld(now=NOW)])
        assert findings == []

    def test_no_matching_rules(self, gh_org_secret_selected):
        rules: List[Rule] = [AWSRotationDisabledAndOld(now=NOW)]
        findings = analyze([gh_org_secret_selected], rules=rules)
        assert findings == []


class TestAnalyzeCli:
    def test_analyze_stdout(self, tmp_path, old_aws_no_rotation, gh_org_secret_all):
        inv1 = tmp_path / "inv1.json"
        inv1.write_text(
            json.dumps(
                [json.loads(old_aws_no_rotation.json(by_alias=True))], default=str
            )
        )
        inv2 = tmp_path / "inv2.json"
        inv2.write_text(
            json.dumps([json.loads(gh_org_secret_all.json(by_alias=True))], default=str)
        )

        runner = CliRunner()
        result = runner.invoke(main, ["analyze", "--in", str(inv1), "--in", str(inv2)])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)
        assert len(data) >= 2

    def test_analyze_to_file(self, tmp_path, aws_missing_tags):
        inv = tmp_path / "inv.json"
        inv.write_text(
            json.dumps([json.loads(aws_missing_tags.json(by_alias=True))], default=str)
        )
        outfile = str(tmp_path / "findings.json")

        runner = CliRunner()
        result = runner.invoke(main, ["analyze", "--in", str(inv), "--out", outfile])

        assert result.exit_code == 0
        assert "finding(s)" in result.output

        with open(outfile) as fh:
            data = json.load(fh)
        assert isinstance(data, list)
        assert len(data) >= 1
        assert data[0]["rule_id"] == "MISSING_TAGS"

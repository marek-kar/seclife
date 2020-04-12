"""Tests for seclife.models."""

from datetime import datetime

import pytest

from seclife.models import (
    SCHEMA_VERSION,
    Evidence,
    Finding,
    InventoryItem,
    Recommendation,
    SecretType,
    Severity,
)


class TestEvidence:
    def test_minimal(self) -> None:
        ev = Evidence(source="git-log", detail="Found in commit abc123")
        assert ev.schema_version == SCHEMA_VERSION
        assert ev.source == "git-log"
        assert isinstance(ev.collected_at, datetime)

    def test_missing_required_fields(self) -> None:
        with pytest.raises(Exception):
            Evidence()  # type: ignore[call-arg]


class TestRecommendation:
    def test_defaults(self) -> None:
        rec = Recommendation(title="Rotate key", description="Rotate the API key.")
        assert rec.priority == Severity.MEDIUM
        assert rec.schema_version == SCHEMA_VERSION

    def test_custom_priority(self) -> None:
        rec = Recommendation(
            title="Revoke token",
            description="Immediately revoke the leaked token.",
            priority=Severity.CRITICAL,
        )
        assert rec.priority == Severity.CRITICAL


class TestFinding:
    def test_minimal(self) -> None:
        f = Finding(title="Leaked API key", description="Key found in public repo.")
        assert f.severity == Severity.MEDIUM
        assert f.evidence == []
        assert f.recommendations == []

    def test_with_nested(self) -> None:
        ev = Evidence(source="scanner", detail="Matched pattern")
        rec = Recommendation(title="Rotate", description="Rotate immediately.")
        f = Finding(
            title="Exposed secret",
            description="Secret in plain text.",
            severity=Severity.HIGH,
            evidence=[ev],
            recommendations=[rec],
        )
        assert len(f.evidence) == 1
        assert len(f.recommendations) == 1


class TestInventoryItem:
    def test_minimal(self) -> None:
        item = InventoryItem(name="db-password", location="vault://prod/db")
        assert item.secret_type == SecretType.OTHER
        assert item.owner is None
        assert item.findings == []
        assert item.schema_version == SCHEMA_VERSION

    def test_full(self) -> None:
        now = datetime.utcnow()
        item = InventoryItem(
            name="api-key",
            secret_type=SecretType.API_KEY,
            location="aws-secrets-manager",
            owner="platform-team",
            created_at=now,
            expires_at=now,
            findings=[Finding(title="Old key", description="Key older than 90 days.")],
        )
        assert item.secret_type == SecretType.API_KEY
        assert item.owner == "platform-team"
        assert len(item.findings) == 1

    def test_missing_required(self) -> None:
        with pytest.raises(Exception):
            InventoryItem()  # type: ignore[call-arg]

    def test_schema_version_alias(self) -> None:
        raw = {
            "schemaVersion": "2.0.0",
            "name": "test",
            "location": "/tmp",
        }
        item = InventoryItem(**raw)
        assert item.schema_version == "2.0.0"

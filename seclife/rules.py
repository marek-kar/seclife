import abc
from datetime import datetime, timedelta
from typing import List, Optional, Set

from seclife.models import Evidence, Finding, InventoryItem, Recommendation, Severity


class Rule(abc.ABC):
    rule_id: str
    title: str
    severity: Severity

    @abc.abstractmethod
    def evaluate(self, items: List[InventoryItem]) -> List[Finding]: ...


class AWSRotationDisabledAndOld(Rule):
    rule_id = "AWS_ROTATION_DISABLED_OLD"
    title = "AWS secret with rotation disabled and older than threshold"
    severity = Severity.HIGH

    def __init__(self, max_age_days: int = 90, now: Optional[datetime] = None) -> None:
        self._max_age_days = max_age_days
        self._now = now or datetime.utcnow()

    def evaluate(self, items: List[InventoryItem]) -> List[Finding]:
        findings: List[Finding] = []
        threshold = self._now - timedelta(days=self._max_age_days)

        for item in items:
            if item.provider != "aws" or item.aws_metadata is None:
                continue
            if item.aws_metadata.rotation_enabled:
                continue

            created = item.created_at
            if created is None:
                continue
            if created.replace(tzinfo=None) > threshold.replace(tzinfo=None):
                continue

            age_days = (self._now - created.replace(tzinfo=None)).days
            confidence = min(90, 50 + age_days // 10)
            reasoning = (
                "Secret is {} days old with rotation disabled "
                "(threshold: {} days)".format(age_days, self._max_age_days)
            )

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        "AWS secret '{}' has rotation disabled"
                        " and is {} days old".format(item.name, age_days)
                    ),
                    severity=self.severity,
                    confidence=confidence,
                    reasoning=reasoning,
                    secret_name=item.name,
                    secret_location=item.location,
                    evidence=[
                        Evidence(
                            source=self.rule_id,
                            detail="created_at={}, rotation_enabled=False".format(
                                created.isoformat()
                            ),
                        )
                    ],
                    recommendations=[
                        Recommendation(
                            title="Enable rotation",
                            description="Enable automatic rotation for '{}'".format(
                                item.name
                            ),
                            priority=self.severity,
                        )
                    ],
                )
            )

        return findings


class GitHubOrgSecretVisibleToAll(Rule):
    rule_id = "GH_ORG_SECRET_VISIBLE_ALL"
    title = "GitHub org secret visible to all repositories"
    severity = Severity.HIGH

    def evaluate(self, items: List[InventoryItem]) -> List[Finding]:
        findings: List[Finding] = []

        for item in items:
            if item.provider != "github" or item.github_metadata is None:
                continue
            meta = item.github_metadata
            if meta.repo is not None:
                continue
            if meta.visibility != "all":
                continue

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        "Org secret '{}' in '{}' is visible"
                        " to all repos".format(meta.secret_name, meta.org)
                    ),
                    severity=self.severity,
                    confidence=95,
                    reasoning=(
                        "Org-level secret has visibility='all',"
                        " exposing it to every repository"
                    ),
                    secret_name=item.name,
                    secret_location=item.location,
                    evidence=[
                        Evidence(
                            source=self.rule_id,
                            detail="org={}, visibility=all".format(meta.org),
                        )
                    ],
                    recommendations=[
                        Recommendation(
                            title="Restrict visibility",
                            description=(
                                "Change visibility to 'selected'"
                                " or 'private' for '{}'".format(meta.secret_name)
                            ),
                            priority=self.severity,
                        )
                    ],
                )
            )

        return findings


class MissingTags(Rule):
    rule_id = "MISSING_TAGS"
    title = "AWS secret missing required tags"
    severity = Severity.MEDIUM

    def __init__(self, required_tags: Optional[Set[str]] = None) -> None:
        self._required_tags = required_tags or {"env", "owner"}

    def evaluate(self, items: List[InventoryItem]) -> List[Finding]:
        findings: List[Finding] = []

        for item in items:
            if item.provider != "aws":
                continue

            present = set(item.tags.keys())
            missing = self._required_tags - present
            if not missing:
                continue

            total_required = len(self._required_tags)
            missing_count = len(missing)
            confidence = min(95, 60 + (missing_count * 30 // total_required))
            reasoning = "Missing {} of {} required tags: {}".format(
                missing_count, total_required, ", ".join(sorted(missing))
            )

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="AWS secret '{}' is missing tags: {}".format(
                        item.name, ", ".join(sorted(missing))
                    ),
                    severity=self.severity,
                    confidence=confidence,
                    reasoning=reasoning,
                    secret_name=item.name,
                    secret_location=item.location,
                    evidence=[
                        Evidence(
                            source=self.rule_id,
                            detail="present_tags={}, missing={}".format(
                                sorted(present), sorted(missing)
                            ),
                        )
                    ],
                    recommendations=[
                        Recommendation(
                            title="Add required tags",
                            description="Add missing tags ({}) to '{}'".format(
                                ", ".join(sorted(missing)), item.name
                            ),
                            priority=self.severity,
                        )
                    ],
                )
            )

        return findings


class ZombieCandidate(Rule):
    rule_id = "ZOMBIE_CANDIDATE"
    title = "Secret appears unused (zombie candidate)"
    severity = Severity.LOW

    def __init__(self, stale_days: int = 180, now: Optional[datetime] = None) -> None:
        self._stale_days = stale_days
        self._now = now or datetime.utcnow()

    def evaluate(self, items: List[InventoryItem]) -> List[Finding]:
        findings: List[Finding] = []
        threshold = self._now - timedelta(days=self._stale_days)
        naive_now = self._now.replace(tzinfo=None)
        naive_threshold = threshold.replace(tzinfo=None)

        for item in items:
            if item.last_accessed is not None:
                naive_accessed = item.last_accessed.replace(tzinfo=None)
                if naive_accessed > naive_threshold:
                    continue

            last_activity = item.last_changed_at or item.created_at
            if last_activity is None:
                continue

            naive_activity = last_activity.replace(tzinfo=None)
            if naive_activity > naive_threshold:
                continue

            stale_days = (naive_now - naive_activity).days
            confidence = min(70, 30 + stale_days // 10)

            signals: List[str] = []
            signals.append("no activity for {} days".format(stale_days))

            if item.last_accessed is not None:
                accessed_ago = (
                    naive_now - item.last_accessed.replace(tzinfo=None)
                ).days
                signals.append("last accessed {} days ago".format(accessed_ago))
                confidence = min(confidence + 10, 90)

            if item.referenced_in_workflows:
                confidence = max(confidence - 20, 10)
                signals.append(
                    "referenced in workflows: {}".format(
                        ", ".join(item.workflow_files[:5])
                    )
                )

            reasoning = "{}; threshold: {} days".format(
                "; ".join(signals), self._stale_days
            )

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        "Secret '{}' has had no activity"
                        " for {} days".format(item.name, stale_days)
                    ),
                    severity=self.severity,
                    confidence=confidence,
                    reasoning=reasoning,
                    secret_name=item.name,
                    secret_location=item.location,
                    evidence=[
                        Evidence(
                            source=self.rule_id,
                            detail=(
                                "last_activity={},"
                                " stale_days={},"
                                " last_accessed={},"
                                " referenced_in_workflows={}".format(
                                    last_activity.isoformat(),
                                    stale_days,
                                    item.last_accessed,
                                    item.referenced_in_workflows,
                                )
                            ),
                        )
                    ],
                    recommendations=[
                        Recommendation(
                            title="Review or revoke",
                            description=(
                                "Investigate if '{}' is still"
                                " needed and revoke if"
                                " unused".format(item.name)
                            ),
                            priority=Severity.MEDIUM,
                        )
                    ],
                )
            )

        return findings


DEFAULT_RULES: List[Rule] = [
    AWSRotationDisabledAndOld(),
    GitHubOrgSecretVisibleToAll(),
    MissingTags(),
    ZombieCandidate(),
]

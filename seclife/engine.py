import logging
from typing import List, Optional

from seclife.models import Finding, InventoryItem
from seclife.rules import DEFAULT_RULES, Rule

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def analyze(
    items: List[InventoryItem],
    rules: Optional[List[Rule]] = None,
) -> List[Finding]:
    active_rules = rules if rules is not None else DEFAULT_RULES
    findings: List[Finding] = []

    for rule in active_rules:
        try:
            results = rule.evaluate(items)
            findings.extend(results)
        except Exception as exc:
            logger.warning("Rule %s failed: %s", rule.rule_id, exc)

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity.value, 99),
            -(f.confidence),
            f.rule_id or "",
            f.secret_name or "",
        )
    )

    return findings

import json
from collections import Counter
from typing import List

from seclife import __version__
from seclife.models import Finding, Severity

SEVERITY_LABEL = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def _severity_counts(findings: List[Finding]) -> Counter:
    counts: Counter = Counter()
    for f in findings:
        counts[f.severity] += 1
    return counts


def generate_markdown(findings: List[Finding]) -> str:
    lines: List[str] = []
    lines.append("# seclife Report")
    lines.append("")
    lines.append("**seclife** v{} — Secrets Lifecycle Auditor".format(__version__))
    lines.append("")

    counts = _severity_counts(findings)
    total = len(findings)

    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in SEVERITY_ORDER:
        label = SEVERITY_LABEL[sev]
        count = counts.get(sev, 0)
        lines.append("| {} | {} |".format(label, count))
    lines.append("| **Total** | **{}** |".format(total))
    lines.append("")

    if not findings:
        lines.append("No findings to report.")
        lines.append("")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")

    for idx, f in enumerate(findings, 1):
        sev_label = SEVERITY_LABEL.get(f.severity, f.severity.value)
        lines.append("### {}. {} [{}]".format(idx, f.title, sev_label))
        lines.append("")
        if f.rule_id:
            lines.append("**Rule:** `{}`".format(f.rule_id))
            lines.append("")
        if f.secret_name:
            lines.append("**Secret:** `{}`".format(f.secret_name))
            lines.append("")
        lines.append("**Confidence:** {}/100".format(f.confidence))
        lines.append("")
        lines.append(f.description)
        lines.append("")

        if f.reasoning:
            lines.append("**Reasoning:** {}".format(f.reasoning))
            lines.append("")

        if f.evidence:
            lines.append("#### Evidence")
            lines.append("")
            for ev in f.evidence:
                lines.append("- **{}:** {}".format(ev.source, ev.detail))
            lines.append("")

        if f.recommendations:
            lines.append("#### Recommendations")
            lines.append("")
            for rec in f.recommendations:
                lines.append("- **{}:** {}".format(rec.title, rec.description))
            lines.append("")

        lines.append("---")
        lines.append("")

    return "\n".join(lines)


def generate_json(findings: List[Finding]) -> str:
    payload = [json.loads(f.json(by_alias=True)) for f in findings]
    report = {
        "version": __version__,
        "total": len(findings),
        "counts": {
            SEVERITY_LABEL[sev]: _severity_counts(findings).get(sev, 0)
            for sev in SEVERITY_ORDER
        },
        "findings": payload,
    }
    return json.dumps(report, indent=2, default=str)


def findings_above_threshold(findings: List[Finding], threshold: str) -> List[Finding]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    threshold_rank = order.get(threshold.lower(), 3)
    return [f for f in findings if order.get(f.severity.value, 99) <= threshold_rank]

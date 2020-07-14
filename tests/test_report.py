import json

from click.testing import CliRunner

from seclife.cli import main
from seclife.models import Evidence, Finding, Recommendation, Severity
from seclife.report import findings_above_threshold, generate_json, generate_markdown


def _make_finding(
    rule_id="TEST_RULE",
    title="Test finding",
    description="A test finding description.",
    severity=Severity.HIGH,
    confidence=80,
    reasoning="Test reasoning",
    secret_name="my-secret",
    secret_location="arn:test:my-secret",
    evidence_detail="test evidence detail",
    rec_title="Fix it",
    rec_desc="Do the fix.",
):
    return Finding(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        reasoning=reasoning,
        secret_name=secret_name,
        secret_location=secret_location,
        evidence=[
            Evidence(source=rule_id, detail=evidence_detail),
        ],
        recommendations=[
            Recommendation(
                title=rec_title,
                description=rec_desc,
                priority=severity,
            ),
        ],
    )


class TestGenerateMarkdown:
    def test_empty_findings(self):
        md = generate_markdown([])
        assert "# seclife Report" in md
        assert "No findings to report." in md
        assert "| **Total** | **0** |" in md

    def test_golden_single_finding(self):
        f = _make_finding()
        md = generate_markdown([f])

        expected_lines = [
            "# seclife Report",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            "| Critical | 0 |",
            "| High | 1 |",
            "| Medium | 0 |",
            "| Low | 0 |",
            "| **Total** | **1** |",
            "",
            "## Findings",
            "",
            "### 1. Test finding [High]",
            "",
            "**Rule:** `TEST_RULE`",
            "",
            "**Secret:** `my-secret`",
            "",
            "**Confidence:** 80/100",
            "",
            "A test finding description.",
            "",
            "**Reasoning:** Test reasoning",
            "",
            "#### Evidence",
            "",
            "- **TEST_RULE:** test evidence detail",
            "",
            "#### Recommendations",
            "",
            "- **Fix it:** Do the fix.",
            "",
            "---",
        ]

        for line in expected_lines:
            assert line in md, "Missing line: {!r}".format(line)

    def test_golden_multiple_findings(self):
        findings = [
            _make_finding(
                rule_id="RULE_A",
                title="Critical issue",
                severity=Severity.CRITICAL,
                confidence=95,
                secret_name="crit-secret",
            ),
            _make_finding(
                rule_id="RULE_B",
                title="Medium issue",
                severity=Severity.MEDIUM,
                confidence=60,
                secret_name="med-secret",
            ),
        ]
        md = generate_markdown(findings)

        assert "| Critical | 1 |" in md
        assert "| Medium | 1 |" in md
        assert "| **Total** | **2** |" in md
        assert "### 1. Critical issue [Critical]" in md
        assert "### 2. Medium issue [Medium]" in md

    def test_severity_counts_correct(self):
        findings = [
            _make_finding(severity=Severity.HIGH),
            _make_finding(severity=Severity.HIGH, secret_name="other"),
            _make_finding(severity=Severity.LOW, secret_name="low-s"),
        ]
        md = generate_markdown(findings)
        assert "| High | 2 |" in md
        assert "| Low | 1 |" in md
        assert "| **Total** | **3** |" in md

    def test_no_evidence_or_recommendations(self):
        f = Finding(
            rule_id="BARE",
            title="Bare finding",
            description="No extras.",
            severity=Severity.LOW,
            confidence=30,
        )
        md = generate_markdown([f])
        assert "#### Evidence" not in md
        assert "#### Recommendations" not in md
        assert "Bare finding" in md

    def test_markdown_structure_stable(self):
        f = _make_finding()
        md1 = generate_markdown([f])
        md2 = generate_markdown([f])
        assert md1 == md2


class TestGenerateJson:
    def test_json_structure(self):
        f = _make_finding()
        raw = generate_json([f])
        data = json.loads(raw)

        assert "version" in data
        assert data["total"] == 1
        assert data["counts"]["High"] == 1
        assert data["counts"]["Low"] == 0
        assert len(data["findings"]) == 1
        assert data["findings"][0]["rule_id"] == "TEST_RULE"

    def test_empty_json(self):
        raw = generate_json([])
        data = json.loads(raw)
        assert data["total"] == 0
        assert all(v == 0 for v in data["counts"].values())


class TestFindingsAboveThreshold:
    def test_threshold_high(self):
        findings = [
            _make_finding(severity=Severity.CRITICAL),
            _make_finding(severity=Severity.HIGH),
            _make_finding(severity=Severity.MEDIUM),
            _make_finding(severity=Severity.LOW),
        ]
        above = findings_above_threshold(findings, "high")
        assert len(above) == 2
        sevs = {f.severity for f in above}
        assert sevs == {Severity.CRITICAL, Severity.HIGH}

    def test_threshold_critical(self):
        findings = [
            _make_finding(severity=Severity.HIGH),
            _make_finding(severity=Severity.MEDIUM),
        ]
        above = findings_above_threshold(findings, "critical")
        assert above == []

    def test_threshold_low_includes_all(self):
        findings = [
            _make_finding(severity=Severity.CRITICAL),
            _make_finding(severity=Severity.LOW),
        ]
        above = findings_above_threshold(findings, "low")
        assert len(above) == 2


class TestReportCli:
    def test_report_md_stdout(self, tmp_path):
        f = _make_finding()
        findings_file = tmp_path / "findings.json"
        findings_file.write_text(
            json.dumps([json.loads(f.json(by_alias=True))], default=str)
        )

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["report", "--in", str(findings_file), "--format", "md"],
        )

        assert "# seclife Report" in result.output
        assert "Test finding" in result.output
        assert result.exit_code == 1

    def test_report_json_stdout(self, tmp_path):
        f = _make_finding()
        findings_file = tmp_path / "findings.json"
        findings_file.write_text(
            json.dumps([json.loads(f.json(by_alias=True))], default=str)
        )

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["report", "--in", str(findings_file), "--format", "json"],
        )

        data = json.loads(result.output)
        assert data["total"] == 1
        assert result.exit_code == 1

    def test_report_to_file(self, tmp_path):
        f = _make_finding()
        findings_file = tmp_path / "findings.json"
        findings_file.write_text(
            json.dumps([json.loads(f.json(by_alias=True))], default=str)
        )
        out_file = str(tmp_path / "report.md")

        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "report",
                "--in",
                str(findings_file),
                "--format",
                "md",
                "--out",
                out_file,
            ],
        )

        assert "Wrote report to" in result.output
        with open(out_file) as fh:
            content = fh.read()
        assert "# seclife Report" in content
        assert result.exit_code == 1

    def test_exit_0_no_findings(self, tmp_path):
        findings_file = tmp_path / "findings.json"
        findings_file.write_text("[]")

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["report", "--in", str(findings_file), "--format", "md"],
        )

        assert result.exit_code == 0

    def test_exit_0_below_threshold(self, tmp_path):
        f = _make_finding(severity=Severity.LOW)
        findings_file = tmp_path / "findings.json"
        findings_file.write_text(
            json.dumps([json.loads(f.json(by_alias=True))], default=str)
        )

        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "report",
                "--in",
                str(findings_file),
                "--format",
                "md",
                "--threshold",
                "high",
            ],
        )

        assert result.exit_code == 0

    def test_exit_1_above_threshold(self, tmp_path):
        f = _make_finding(severity=Severity.CRITICAL)
        findings_file = tmp_path / "findings.json"
        findings_file.write_text(
            json.dumps([json.loads(f.json(by_alias=True))], default=str)
        )

        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "report",
                "--in",
                str(findings_file),
                "--format",
                "md",
                "--threshold",
                "critical",
            ],
        )

        assert result.exit_code == 1

    def test_exit_2_bad_input(self, tmp_path):
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("not json at all")

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["report", "--in", str(bad_file), "--format", "md"],
        )

        assert result.exit_code == 2


class TestDoctorGroup:
    def test_doctor_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--help"])
        assert result.exit_code == 0
        assert "aws" in result.output
        assert "github" in result.output

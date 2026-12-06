"""Tests for scanner output formatters."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from rich.console import Console

from envdrift.scanner.base import (
    AggregatedScanResult,
    FindingSeverity,
    ScanFinding,
    ScanResult,
)
from envdrift.scanner.output import (
    format_json,
    format_rich,
    format_sarif,
    format_sarif_error,
)


def _interactive_console(width: int) -> Console:
    """Build a fixed-width interactive Console independent of host terminal state."""
    return Console(record=True, force_terminal=True, width=width, _environ={})


class TestJsonOutput:
    """Tests for JSON output formatter."""

    @pytest.fixture
    def sample_result(self) -> AggregatedScanResult:
        """Create a sample result for testing."""
        findings = [
            ScanFinding(
                file_path=Path(".env"),
                rule_id="unencrypted-env-file",
                rule_description="Unencrypted .env File",
                description="File is not encrypted",
                severity=FindingSeverity.HIGH,
                scanner="native",
            ),
            ScanFinding(
                file_path=Path("config.py"),
                line_number=10,
                rule_id="aws-access-key-id",
                rule_description="AWS Access Key ID",
                description="AWS key detected",
                severity=FindingSeverity.CRITICAL,
                secret_preview="AKIA****MPLE",
                scanner="native",
            ),
        ]
        return AggregatedScanResult(
            results=[
                ScanResult(
                    scanner_name="native",
                    findings=findings,
                    files_scanned=5,
                    duration_ms=100,
                )
            ],
            total_findings=2,
            unique_findings=findings,
            scanners_used=["native"],
            total_duration_ms=100,
        )

    def test_json_output_is_valid_json(self, sample_result: AggregatedScanResult):
        """Test that output is valid JSON."""
        output = format_json(sample_result)
        data = json.loads(output)  # Should not raise

        assert isinstance(data, dict)

    def test_json_has_findings(self, sample_result: AggregatedScanResult):
        """Test that JSON contains findings."""
        output = format_json(sample_result)
        data = json.loads(output)

        assert "findings" in data
        assert len(data["findings"]) == 2

    def test_json_has_summary(self, sample_result: AggregatedScanResult):
        """Test that JSON contains summary."""
        output = format_json(sample_result)
        data = json.loads(output)

        assert "summary" in data
        assert data["summary"]["total"] == 2
        assert data["summary"]["unique"] == 2
        assert "by_severity" in data["summary"]

    def test_json_severity_counts(self, sample_result: AggregatedScanResult):
        """Test severity counts in JSON output."""
        output = format_json(sample_result)
        data = json.loads(output)

        by_severity = data["summary"]["by_severity"]
        assert by_severity["critical"] == 1
        assert by_severity["high"] == 1
        assert by_severity["medium"] == 0

    def test_json_total_matches_reported_findings_and_preserves_raw_count(
        self, sample_result: AggregatedScanResult
    ):
        """Filtered/deduplicated JSON totals agree with findings and severities."""
        sample_result.total_findings = 7

        data = json.loads(format_json(sample_result))

        assert data["summary"]["total"] == len(data["findings"]) == 2
        assert sum(data["summary"]["by_severity"].values()) == 2
        assert data["summary"]["total_raw"] == 7

    def test_json_has_exit_code(self, sample_result: AggregatedScanResult):
        """Test that JSON contains exit code."""
        output = format_json(sample_result)
        data = json.loads(output)

        assert "exit_code" in data
        assert data["exit_code"] == 1  # CRITICAL finding

    def test_json_has_blocking_findings_flag(self, sample_result: AggregatedScanResult):
        """Test that JSON contains blocking findings flag."""
        output = format_json(sample_result)
        data = json.loads(output)

        assert "has_blocking_findings" in data
        assert data["has_blocking_findings"] is True

    def test_json_empty_result(self):
        """Test JSON output for empty results."""
        result = AggregatedScanResult(
            results=[],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native"],
            total_duration_ms=50,
        )
        output = format_json(result)
        data = json.loads(output)

        assert data["findings"] == []
        assert data["exit_code"] == 0
        assert data["has_blocking_findings"] is False

    def test_json_includes_scanner_results(self):
        """JSON output includes per-scanner results and errors."""
        result = AggregatedScanResult(
            results=[
                ScanResult(
                    scanner_name="native",
                    findings=[],
                    files_scanned=3,
                    duration_ms=10,
                ),
                ScanResult(
                    scanner_name="gitleaks",
                    findings=[],
                    files_scanned=0,
                    duration_ms=5,
                    error="boom",
                ),
            ],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native", "gitleaks"],
            total_duration_ms=15,
        )
        data = json.loads(format_json(result))

        assert "scanner_results" in data
        assert len(data["scanner_results"]) == 2
        assert data["scanner_results"][1]["error"] == "boom"

    def test_json_skip_record_distinguishable_from_clean_and_failed(self):
        """A skipped default scanner is neither "ran clean" nor "failed" (#641)."""
        result = AggregatedScanResult(
            results=[
                ScanResult(scanner_name="native", files_scanned=3, duration_ms=10),
                ScanResult(
                    scanner_name="gitleaks",
                    skip_reason="gitleaks is not installed and auto-install is disabled",
                ),
            ],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native"],
            total_duration_ms=15,
        )
        data = json.loads(format_json(result))

        native, gitleaks = data["scanner_results"]
        assert native == {
            "name": "native",
            "files_scanned": 3,
            "duration_ms": 10,
            "error": None,
            "skipped": False,
            "skip_reason": None,
            "warnings": [],
        }
        assert gitleaks["skipped"] is True
        assert gitleaks["error"] is None
        assert "not installed" in gitleaks["skip_reason"]
        # A skip is not a failure: the run stays a clean exit 0.
        assert data["exit_code"] == 0
        assert data["has_blocking_findings"] is False


class TestSarifOutput:
    """Tests for SARIF output formatter."""

    @pytest.fixture
    def sample_result(self) -> AggregatedScanResult:
        """Create a sample result for testing."""
        findings = [
            ScanFinding(
                file_path=Path(".env"),
                rule_id="unencrypted-env-file",
                rule_description="Unencrypted .env File",
                description="File is not encrypted",
                severity=FindingSeverity.HIGH,
                scanner="native",
            ),
            ScanFinding(
                file_path=Path("config.py"),
                line_number=10,
                column_number=5,
                rule_id="aws-access-key-id",
                rule_description="AWS Access Key ID",
                description="AWS key detected",
                severity=FindingSeverity.CRITICAL,
                secret_preview="AKIA****MPLE",
                scanner="native",
            ),
        ]
        return AggregatedScanResult(
            results=[
                ScanResult(
                    scanner_name="native",
                    findings=findings,
                    files_scanned=5,
                    duration_ms=100,
                )
            ],
            total_findings=2,
            unique_findings=findings,
            scanners_used=["native"],
            total_duration_ms=100,
        )

    def test_sarif_is_valid_json(self, sample_result: AggregatedScanResult):
        """Test that SARIF output is valid JSON."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        assert isinstance(data, dict)

    def test_sarif_schema_version(self, sample_result: AggregatedScanResult):
        """Test SARIF schema and version."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
        assert data["version"] == "2.1.0"

    def test_sarif_has_runs(self, sample_result: AggregatedScanResult):
        """Test that SARIF has runs array."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        assert "runs" in data
        assert len(data["runs"]) == 1

    def test_sarif_tool_info(self, sample_result: AggregatedScanResult):
        """Test SARIF tool information."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        tool = data["runs"][0]["tool"]["driver"]
        assert tool["name"] == "envdrift guard"
        assert "rules" in tool

    def test_sarif_rules(self, sample_result: AggregatedScanResult):
        """Test SARIF rules array."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 2

        rule_ids = {r["id"] for r in rules}
        assert "unencrypted-env-file" in rule_ids
        assert "aws-access-key-id" in rule_ids

    def test_sarif_results(self, sample_result: AggregatedScanResult):
        """Test SARIF results array."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        results = data["runs"][0]["results"]
        assert len(results) == 2

    def test_sarif_result_structure(self, sample_result: AggregatedScanResult):
        """Test SARIF result structure."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        result = data["runs"][0]["results"][0]
        assert "ruleId" in result
        assert "level" in result
        assert "message" in result
        assert "locations" in result

    def test_sarif_location_structure(self, sample_result: AggregatedScanResult):
        """Test SARIF location structure."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        # Find result with line number
        result = next(r for r in data["runs"][0]["results"] if r["ruleId"] == "aws-access-key-id")
        location = result["locations"][0]["physicalLocation"]

        assert "artifactLocation" in location
        assert location["artifactLocation"]["uri"] == "config.py"
        assert location["region"]["startLine"] == 10
        assert location["region"]["startColumn"] == 5

    def test_sarif_severity_mapping(self, sample_result: AggregatedScanResult):
        """Test SARIF severity level mapping."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        results = data["runs"][0]["results"]

        # Find critical result
        critical_result = next(r for r in results if r["ruleId"] == "aws-access-key-id")
        assert critical_result["level"] == "error"

        # Find high result
        high_result = next(r for r in results if r["ruleId"] == "unencrypted-env-file")
        assert high_result["level"] == "error"

    def test_sarif_fingerprints(self, sample_result: AggregatedScanResult):
        """Test SARIF fingerprints for deduplication."""
        output = format_sarif(sample_result)
        data = json.loads(output)

        result = data["runs"][0]["results"][0]
        assert "fingerprints" in result
        assert "primary" in result["fingerprints"]

    def test_sarif_empty_result(self):
        """Test SARIF output for empty results."""
        result = AggregatedScanResult(
            results=[],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native"],
            total_duration_ms=50,
        )
        output = format_sarif(result)
        data = json.loads(output)

        assert data["runs"][0]["results"] == []
        assert data["runs"][0]["tool"]["driver"]["rules"] == []

    def test_sarif_error_is_valid_schema(self):
        """format_sarif_error emits a schema-valid failed-invocation SARIF doc."""
        output = format_sarif_error("Could not load config: boom")
        data = json.loads(output)

        assert data["version"] == "2.1.0"
        assert data["runs"][0]["results"] == []
        invocation = data["runs"][0]["invocations"][0]
        assert invocation["executionSuccessful"] is False
        notification = invocation["toolConfigurationNotifications"][0]
        assert notification["level"] == "error"
        assert notification["message"]["text"] == "Could not load config: boom"

    def test_sarif_error_message_not_double_escaped(self):
        """The literal message is preserved verbatim (no ANSI / Rich markup)."""
        output = format_sarif_error("Path not found: a/b.env")
        data = json.loads(output)

        text = data["runs"][0]["invocations"][0]["toolConfigurationNotifications"][0]["message"][
            "text"
        ]
        assert text == "Path not found: a/b.env"
        assert "\x1b[" not in output


class TestRichOutput:
    """Tests for Rich output formatting."""

    def test_format_rich_no_findings(self):
        """No findings prints a success panel."""
        result = AggregatedScanResult(
            results=[],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native"],
            total_duration_ms=10,
        )
        console = Console(record=True, force_terminal=True)
        format_rich(result, console)
        output = console.export_text()

        assert "No secrets or policy violations detected" in output
        assert "Scanners:" in output

    def test_format_rich_with_findings(self):
        """Findings print a summary and remediation hint."""
        findings = [
            ScanFinding(
                file_path=Path(".env"),
                rule_id="unencrypted-env-file",
                rule_description="Unencrypted .env File",
                description="File is not encrypted",
                severity=FindingSeverity.HIGH,
                scanner="native",
            )
        ]
        result = AggregatedScanResult(
            results=[ScanResult(scanner_name="native", findings=findings)],
            total_findings=1,
            unique_findings=findings,
            scanners_used=["native"],
            total_duration_ms=10,
        )
        console = Console(record=True, force_terminal=True, width=120)
        format_rich(result, console)
        output = console.export_text()

        assert "Findings Summary" in output
        assert "Remediation" in output

    # A long, realistic description: a revert to overflow="fold" would wrap its
    # tail onto extra lines (the regression this PR fixes), so the truncation
    # assertion below would catch it.
    _LONG_DESCRIPTION = (
        "Potential AWS Access Key ID detected; rotate this credential immediately "
        "and remove it from version control history"
    )

    @classmethod
    def _aws_finding_result(cls) -> AggregatedScanResult:
        findings = [
            ScanFinding(
                file_path=Path(".env"),
                rule_id="aws-access-key-id",
                rule_description="AWS key",
                description=cls._LONG_DESCRIPTION,
                severity=FindingSeverity.CRITICAL,
                scanner="native",
                secret_preview="AKIA1234",
            )
        ]
        return AggregatedScanResult(
            results=[ScanResult(scanner_name="native", findings=findings)],
            total_findings=1,
            unique_findings=findings,
            scanners_used=["native"],
            total_duration_ms=1,
        )

    def test_format_rich_narrow_terminal_keeps_severity_drops_secondary(self):
        """Interactive narrow terminal: keep Sev/Location/Description (one line
        each, ellipsized) and drop the Rule/Preview columns.
        """
        console = _interactive_console(80)
        format_rich(self._aws_finding_result(), console)
        out = console.export_text()

        assert "CRIT" in out  # severity column rendered (not collapsed to width 0)
        # Description on ONE line, ellipsized — its head shows, the tail is
        # truncated away (a fold-revert would wrap the tail onto a second line).
        assert "Potential AWS Access Key ID detected" in out
        assert "…" in out
        assert "version control history" not in out
        assert "aws-access-key-id" not in out  # Rule column dropped at narrow width
        assert "AKIA1234" not in out  # Preview column dropped at narrow width

    def test_format_rich_non_interactive_keeps_all_columns(self):
        """Narrow CI/piped output stacks fields without dropping any data."""
        console = Console(record=True, force_terminal=False, no_color=True, width=80)
        format_rich(self._aws_finding_result(), console)
        out = console.export_text()

        assert "aws-access-key-id" in out  # Rule kept for CI triage
        assert "AKIA1234" in out  # Preview kept

    def test_format_rich_very_narrow_non_interactive_is_readable(self):
        """A 40-column redirected log uses complete stacked records, not stripes."""
        console = Console(record=True, force_terminal=False, no_color=True, width=40)
        format_rich(self._aws_finding_result(), console)
        out = console.export_text()
        normalized = " ".join(out.split())

        assert "CRIT" in out
        assert "Rule:" in out
        assert "aws-access-key-id" in out
        assert "Description:" in out
        assert "version control history" in normalized
        assert "Preview:" in out
        assert "AKIA1234" in out

    def test_format_rich_shows_history_commit(self):
        """Human output identifies the commit that contains a historical leak."""
        result = self._aws_finding_result()
        result.unique_findings[0] = replace(
            result.unique_findings[0], commit_sha="abcdef1234567890"
        )
        console = Console(record=True, force_terminal=False, no_color=True, width=80)

        format_rich(result, console)

        assert "abcdef12 @ .env" in console.export_text()

    def test_format_rich_wide_terminal_shows_all_columns(self):
        """Wide terminal shows the Rule and Preview columns too."""
        console = _interactive_console(140)
        format_rich(self._aws_finding_result(), console)
        out = console.export_text()

        assert "CRIT" in out
        assert "aws-access-key-id" in out  # Rule column present
        assert "AKIA1234" in out  # Preview column present

    def test_build_findings_table_column_count(self):
        """Interactive narrow drops to 3 columns; interactive wide keeps 5;
        narrow non-interactive logs stack one complete record per finding."""
        from envdrift.scanner.output import _build_findings_table, _log_records

        r = self._aws_finding_result()
        narrow = _build_findings_table(r, interactive=True, wide=False)
        wide = _build_findings_table(r, interactive=True, wide=True)
        wide_ci = _build_findings_table(r, interactive=False, wide=True)
        assert len(narrow.columns) == 3
        assert len(wide.columns) == 5
        assert len(wide_ci.columns) == 5
        (record,) = _log_records(r)
        assert record.plain.splitlines()[1:] == [
            "Rule: aws-access-key-id",
            f"Description: {self._LONG_DESCRIPTION}",
            "Preview: AKIA1234",
        ]

    # A file outside the cwd is shown by its absolute path (#855): longer than
    # the Location column, so the table must keep its end, not its start.
    _OUTSIDE = Path("/very/long/absolute/checkout/of/the/repository") / "config" / "settings.txt"

    @classmethod
    def _outside_cwd_result(cls, commit_sha: str | None = None) -> AggregatedScanResult:
        result = cls._aws_finding_result()
        result.unique_findings[0] = replace(
            result.unique_findings[0],
            file_path=cls._OUTSIDE,
            line_number=3,
            column_number=14,
            commit_sha=commit_sha,
        )
        return result

    @pytest.mark.parametrize(
        "console",
        [
            pytest.param(lambda: _interactive_console(80), id="interactive-narrow"),
            pytest.param(lambda: _interactive_console(140), id="interactive-wide"),
            pytest.param(
                lambda: Console(record=True, force_terminal=False, no_color=True, width=140),
                id="ci-wide",
            ),
        ],
    )
    def test_long_location_keeps_its_file_name_and_line(self, console):
        """Rich cut the location at its end, so a long path lost its file and line."""
        console = console()
        format_rich(self._outside_cwd_result(), console)
        out = console.export_text()

        assert "settings.txt:3:14" in out
        assert "…" in out
        assert "/very/long/absolute" not in out  # the start gives way

    def test_long_history_location_keeps_its_commit(self):
        console = _interactive_console(140)
        format_rich(self._outside_cwd_result(commit_sha="abcdef1234567890"), console)
        out = console.export_text()

        assert "abcdef12 @ …" in out
        assert "settings.txt:3:14" in out

    @pytest.mark.parametrize("width", [40, 4])
    def test_short_location_is_shown_whole(self, width: int):
        from envdrift.scanner.output import _LocationCell

        console = Console(record=True, width=width, _environ={})
        console.print(_LocationCell(self._aws_finding_result().unique_findings[0]))

        assert console.export_text().strip() == ".env"

    @pytest.mark.parametrize(
        ("text", "width", "kept"),
        [
            ("config/settings.txt", 40, "config/settings.txt"),
            ("abcdef", 4, "…def"),
            ("abcdef", 1, "…"),
            ("abcdef", 0, ""),
            # Wide characters take two cells each.
            ("路径/文件.txt", 10, "…/文件.txt"),
            ("路径/文件.txt", 9, "…文件.txt"),
        ],
    )
    def test_keep_tail(self, text: str, width: int, kept: str):
        from rich.cells import cell_len

        from envdrift.scanner.output import _keep_tail

        assert _keep_tail(text, width) == kept
        assert cell_len(_keep_tail(text, width)) <= max(width, 0)

    def test_format_rich_threshold_99_is_narrow(self):
        """Width 99 (one below the threshold) drops the secondary Preview column."""
        console = _interactive_console(99)
        format_rich(self._aws_finding_result(), console)
        assert "AKIA1234" not in console.export_text()

    def test_format_rich_threshold_100_is_wide(self):
        """Width 100 (exactly the threshold) shows the secondary Preview column."""
        console = _interactive_console(100)
        format_rich(self._aws_finding_result(), console)
        assert "AKIA1234" in console.export_text()

    def test_format_rich_shows_scanner_errors(self):
        """Scanner errors render a dedicated panel."""
        result = AggregatedScanResult(
            results=[
                ScanResult(
                    scanner_name="native", findings=[], files_scanned=0, duration_ms=5, error="boom"
                )
            ],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native"],
            total_duration_ms=5,
        )
        console = Console(record=True, force_terminal=True, width=120)
        format_rich(result, console)
        output = console.export_text()

        assert "Scanner Errors" in output
        assert "native" in output
        assert "boom" in output
        assert "Files with findings" in output

    def test_format_rich_shows_skipped_scanners_without_failing_the_run(self):
        """A skipped default scanner renders its own panel, run stays clean (#641)."""
        result = AggregatedScanResult(
            results=[
                ScanResult(scanner_name="native", files_scanned=1, duration_ms=5),
                ScanResult(
                    scanner_name="gitleaks",
                    skip_reason="gitleaks is not installed and auto-install is disabled",
                ),
            ],
            total_findings=0,
            unique_findings=[],
            scanners_used=["native"],
            total_duration_ms=5,
        )
        console = Console(record=True, force_terminal=True, width=120)
        format_rich(result, console)
        output = " ".join(console.export_text().split())

        assert "Scanners Skipped" in output
        assert "gitleaks" in output
        assert "not installed" in output
        # The skip must not masquerade as a failure or block the clean verdict.
        assert "Scanner Errors" not in output
        assert "No secrets or policy violations detected" in output
        assert result.exit_code == 0


def _aggregate(findings: list[ScanFinding]) -> AggregatedScanResult:
    """Wrap findings in a single-scanner AggregatedScanResult."""
    return AggregatedScanResult(
        results=[ScanResult(scanner_name="native", findings=findings)],
        total_findings=len(findings),
        unique_findings=findings,
        scanners_used=["native"],
        total_duration_ms=1,
    )


class TestSarifPortability:
    """Regression tests for #489 — portable SARIF for Code Scanning uploads.

    Three defects: absolute filesystem URIs under ``SRCROOT`` (alerts cannot
    map to repo files), colliding fingerprints for two distinct same-line
    secrets (Code Scanning merges them), and placeholder driver metadata.
    """

    @staticmethod
    def _secret_finding(column: int, secret_hash: str, preview: str) -> ScanFinding:
        """A same-file/line/rule finding distinguished only by column + hash."""
        return ScanFinding(
            file_path=Path("configs/.env"),
            line_number=1,
            column_number=column,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.CRITICAL,
            scanner="native",
            secret_preview=preview,
            secret_hash=secret_hash,
        )

    def test_two_distinct_secrets_same_line_get_distinct_fingerprints(self):
        """Two distinct secrets on one line must not share fingerprints.primary."""
        findings = [
            self._secret_finding(5, "a" * 64, "AKIA************MPLE"),
            self._secret_finding(26, "b" * 64, "AKIA************EXMP"),
        ]
        data = json.loads(format_sarif(_aggregate(findings)))

        primaries = [r["fingerprints"]["primary"] for r in data["runs"][0]["results"]]
        assert len(primaries) == 2
        assert primaries[0] != primaries[1]

    def test_partial_fingerprints_distinct_and_hash_based(self):
        """partialFingerprints must derive from the stable content hash, so two
        distinct secrets whose redacted previews collide stay distinct."""
        preview = "AKIA************SAME"  # redaction can collapse distinct secrets
        findings = [
            self._secret_finding(5, "a" * 64, preview),
            self._secret_finding(26, "b" * 64, preview),
        ]
        data = json.loads(format_sarif(_aggregate(findings)))

        partials = [r["partialFingerprints"] for r in data["runs"][0]["results"]]
        assert partials[0] != partials[1]

    def test_fingerprint_includes_rule_id_but_never_raw_secret_text(self):
        """The fingerprint carries the rule id and a content hash — never the
        matched text or the redacted preview."""
        finding = self._secret_finding(5, "c" * 64, "AKIA************MPLE")
        data = json.loads(format_sarif(_aggregate([finding])))

        result = data["runs"][0]["results"][0]
        primary = result["fingerprints"]["primary"]
        assert "aws-access-key-id" in primary
        assert "AKIA" not in primary
        assert "AKIA" not in json.dumps(result["fingerprints"])
        assert "AKIA" not in json.dumps(result.get("partialFingerprints", {}))

    def test_secret_preview_preserved_as_result_property(self):
        """The human-readable redacted preview survives, but as a property —
        not as a fingerprint that drives alert deduplication."""
        finding = self._secret_finding(5, "d" * 64, "AKIA************MPLE")
        data = json.loads(format_sarif(_aggregate([finding])))

        result = data["runs"][0]["results"][0]
        assert result["properties"]["secretPreview"] == "AKIA************MPLE"

    def test_finding_without_secret_hash_disambiguated_by_column(self):
        """Scanners that report no secret_hash still get column-distinct
        fingerprints for two same-line findings."""
        findings = [
            self._secret_finding(5, "", "AKIA************MPLE"),
            self._secret_finding(26, "", "AKIA************EXMP"),
        ]
        data = json.loads(format_sarif(_aggregate(findings)))

        primaries = [r["fingerprints"]["primary"] for r in data["runs"][0]["results"]]
        assert primaries[0] != primaries[1]

    def test_driver_metadata_is_real_package_metadata(self):
        """driver.version/informationUri must be the real package metadata."""
        import envdrift

        finding = self._secret_finding(5, "e" * 64, "AKIA************MPLE")
        data = json.loads(format_sarif(_aggregate([finding])))

        driver = data["runs"][0]["tool"]["driver"]
        assert driver["version"] == envdrift.__version__
        assert driver["version"] != "0.1.0"
        assert driver["informationUri"] == "https://github.com/jainal09/envdrift"

    def test_error_document_driver_metadata_is_real(self):
        """The error path emits the same real driver metadata."""
        import envdrift

        data = json.loads(format_sarif_error("Could not load config: boom"))

        driver = data["runs"][0]["tool"]["driver"]
        assert driver["version"] == envdrift.__version__
        assert driver["informationUri"] == "https://github.com/jainal09/envdrift"
        assert "your-org" not in driver["informationUri"]

    def test_absolute_path_under_srcroot_becomes_relative_uri(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """An absolute finding path under the source root must emit a relative
        URI with ``uriBaseId: SRCROOT`` and declare the base in
        ``originalUriBaseIds`` under the exact same key (SARIF 2.1.0 §3.4.4 /
        §3.14.14 — resolution is by exact string lookup)."""
        monkeypatch.chdir(tmp_path)
        finding = ScanFinding(
            file_path=tmp_path / "configs" / ".env",
            line_number=1,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.CRITICAL,
            scanner="native",
        )
        data = json.loads(format_sarif(_aggregate([finding])))

        run = data["runs"][0]
        location = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        assert location["uri"] == "configs/.env"
        assert location["uriBaseId"] == "SRCROOT"
        # Regression (#533 review): the uriBaseId must be resolvable by exact
        # key lookup in originalUriBaseIds — "%SRCROOT%" vs "SRCROOT" drift
        # left the base undeclared for strict consumers.
        assert location["uriBaseId"] in run["originalUriBaseIds"]
        srcroot_uri = run["originalUriBaseIds"]["SRCROOT"]["uri"]
        assert srcroot_uri == tmp_path.resolve().as_uri() + "/"

    def test_relative_finding_path_resolves_against_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """A cwd-relative finding path is absolutized before relativizing, so
        the emitted URI is stable and source-root-relative."""
        monkeypatch.chdir(tmp_path)
        finding = ScanFinding(
            file_path=Path("configs/.env"),
            line_number=1,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.CRITICAL,
            scanner="native",
        )
        data = json.loads(format_sarif(_aggregate([finding])))

        location = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "configs/.env"

    def test_absolute_path_outside_srcroot_falls_back_to_file_uri(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """A path outside the source root cannot be relativized: emit an
        absolute ``file://`` URI and no ``uriBaseId`` (a base id on an absolute
        URI is contradictory and Code Scanning drops the alert)."""
        inside = tmp_path / "inside"
        inside.mkdir()
        monkeypatch.chdir(inside)
        outside_file = tmp_path / "outside" / ".env"
        finding = ScanFinding(
            file_path=outside_file,
            line_number=1,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.CRITICAL,
            scanner="native",
        )
        data = json.loads(format_sarif(_aggregate([finding])))

        location = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        artifact = location["artifactLocation"]
        assert artifact["uri"] == outside_file.resolve().as_uri()
        assert "uriBaseId" not in artifact

    def test_windows_paths_emit_forward_slash_uris(self):
        """SARIF URIs must use forward slashes on Windows too (§3.4.4)."""
        from pathlib import PureWindowsPath

        from envdrift.scanner.output import _sarif_artifact_location

        location = _sarif_artifact_location(
            PureWindowsPath(r"C:\repo\configs\.env"), PureWindowsPath(r"C:\repo")
        )
        assert location == {"uri": "configs/.env", "uriBaseId": "SRCROOT"}

    # PurePath.as_uri() is deprecated on 3.14+ (use Path.as_uri()); production
    # always passes a concrete Path — only this Windows-shape test drives the
    # fallback with a PureWindowsPath, which cannot be a concrete Path on CI.
    @pytest.mark.filterwarnings("ignore:pathlib.PurePath.as_uri:DeprecationWarning")
    def test_windows_path_outside_srcroot_is_absolute_file_uri(self):
        """A Windows path outside the source root falls back to a file:// URI."""
        from pathlib import PureWindowsPath

        from envdrift.scanner.output import _sarif_artifact_location

        location = _sarif_artifact_location(
            PureWindowsPath(r"D:\elsewhere\.env"), PureWindowsPath(r"C:\repo")
        )
        assert location["uri"] == "file:///D:/elsewhere/.env"
        assert "uriBaseId" not in location

    def test_path_with_space_and_hash_is_percent_encoded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """A repo path with a space or ``#`` must be RFC 3986 percent-encoded
        (SARIF 2.1.0 §3.4.3) — a raw space is an invalid URI-reference and a
        raw ``#`` truncates the path at the fragment when parsed."""
        monkeypatch.chdir(tmp_path)
        finding = ScanFinding(
            file_path=tmp_path / "My Project#1" / ".env",
            line_number=1,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.CRITICAL,
            scanner="native",
        )
        data = json.loads(format_sarif(_aggregate([finding])))

        location = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "My%20Project%231/.env"

    def test_non_ascii_path_is_percent_encoded_as_utf8(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Non-ASCII path segments are percent-encoded as UTF-8 octets,
        matching the encoding ``Path.as_uri()`` uses on the fallback branch."""
        monkeypatch.chdir(tmp_path)
        finding = ScanFinding(
            file_path=tmp_path / "sécrets" / ".env",
            line_number=1,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.CRITICAL,
            scanner="native",
        )
        data = json.loads(format_sarif(_aggregate([finding])))

        location = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "s%C3%A9crets/.env"

    def test_unreserved_path_is_not_over_encoded(self):
        """A plain path must pass through unchanged — encoding is applied only
        where RFC 3986 requires it, keeping existing fingerprints stable."""
        from pathlib import PurePosixPath

        from envdrift.scanner.output import _sarif_artifact_location

        location = _sarif_artifact_location(
            PurePosixPath("/repo/configs/.env"), PurePosixPath("/repo")
        )
        assert location == {"uri": "configs/.env", "uriBaseId": "SRCROOT"}


def _git_repo_with_finding(repo: Path) -> ScanFinding:
    """``git init`` ``repo`` and return a finding for ``repo/x.txt``."""
    import subprocess  # nosec B404

    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True)  # nosec B603 B607
    return ScanFinding(
        file_path=repo / "x.txt",
        line_number=1,
        rule_id="github-pat",
        rule_description="GitHub token",
        description="GitHub token",
        severity=FindingSeverity.CRITICAL,
        scanner="native",
        secret_hash="0123abcd",
    )


class TestSarifSourceRoot:
    """``SRCROOT`` does not depend on the order findings are reported in.

    It was the repository of the first finding, so a scan of two repositories
    flipped its root, every URI and every fingerprint when finding paths
    changed form or order (#855 changed both).
    """

    @staticmethod
    def _srcroot(findings: list[ScanFinding]) -> str:
        data = json.loads(format_sarif(_aggregate(findings)))
        return data["runs"][0]["originalUriBaseIds"]["SRCROOT"]["uri"]

    @pytest.mark.parametrize(
        ("cwd", "winner"),
        [("work", "a"), ("z/repo", "z")],
        ids=["first-by-path", "cwd-repository-with-a-finding"],
    )
    def test_the_root_does_not_depend_on_the_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd: str, winner: str
    ):
        monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
        first = _git_repo_with_finding(tmp_path / "a" / "repo")
        second = _git_repo_with_finding(tmp_path / "z" / "repo")
        (tmp_path / "work").mkdir()
        monkeypatch.chdir(tmp_path / cwd)

        expected = (tmp_path / winner / "repo").resolve().as_uri() + "/"
        assert self._srcroot([first, second]) == expected
        assert self._srcroot([second, first]) == expected

    def test_the_cwd_repository_without_a_finding_gives_way(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """``guard --sarif /path/to/repo`` run from another checkout (#489)."""
        monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
        scanned = _git_repo_with_finding(tmp_path / "scanned")
        _git_repo_with_finding(tmp_path / "own")
        monkeypatch.chdir(tmp_path / "own")

        assert self._srcroot([scanned]) == (tmp_path / "scanned").resolve().as_uri() + "/"

    def test_the_cwd_repository_when_no_finding_is_in_a_repository(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
        _git_repo_with_finding(tmp_path / "own")
        (tmp_path / "plain").mkdir()
        outside = replace(
            _git_repo_with_finding(tmp_path / "x"), file_path=tmp_path / "plain" / "y"
        )
        monkeypatch.chdir(tmp_path / "own")

        assert self._srcroot([outside]) == (tmp_path / "own").resolve().as_uri() + "/"


def _validate_against_sarif_schema(document: dict) -> None:
    """Validate a SARIF document against the official 2.1.0 JSON schema."""
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = Path(__file__).parents[1] / "fixtures" / "sarif-schema-2.1.0.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=document, schema=schema)


class TestSarifSchemaConformance:
    """The emitted documents must validate against the official SARIF 2.1.0
    schema (oasis-tcs/sarif-spec), vendored at tests/fixtures/."""

    def test_full_document_validates_against_official_schema(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """A run with findings (hash, preview, encoded URI), a failed scanner
        notification and a declared SRCROOT base must be schema-valid."""
        monkeypatch.chdir(tmp_path)
        findings = [
            ScanFinding(
                file_path=tmp_path / "My Project" / ".env",
                line_number=1,
                column_number=5,
                rule_id="aws-access-key-id",
                rule_description="AWS Access Key ID",
                description="AWS key detected",
                severity=FindingSeverity.CRITICAL,
                scanner="native",
                secret_preview="AKIA************MPLE",
                secret_hash="a" * 64,
            ),
            ScanFinding(
                file_path=Path("configs/.env"),
                line_number=2,
                rule_id="unencrypted-env-file",
                rule_description="Unencrypted .env File",
                description="File is not encrypted",
                severity=FindingSeverity.HIGH,
                scanner="native",
            ),
        ]
        result = AggregatedScanResult(
            results=[
                ScanResult(scanner_name="native", findings=findings),
                ScanResult(scanner_name="gitleaks", error="binary exploded"),
            ],
            total_findings=len(findings),
            unique_findings=findings,
            scanners_used=["native", "gitleaks"],
            total_duration_ms=1,
        )

        _validate_against_sarif_schema(json.loads(format_sarif(result, exit_code=1)))

    def test_error_document_validates_against_official_schema(self):
        """The error-path document must be schema-valid too."""
        _validate_against_sarif_schema(json.loads(format_sarif_error("Could not load config")))

    def test_empty_error_scan_incomplete_document_validates_against_schema(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Merge-seam battle test (#489 SARIF x #478 exit-truthfulness).

        A scanner that failed with an EMPTY error string flips
        ``executionSuccessful`` to false via the ``not r.success`` contract and
        must still emit a ``toolExecutionNotifications`` entry (#478) — while a
        finding carries a SRCROOT-relative, percent-encoded artifact URI (#489).
        Both live in the same ``format_sarif`` document; validate the whole
        thing against the official 2.1.0 schema so the empty-text notification
        can never produce a malformed message on the scan-incomplete (exit 5)
        path.
        """
        monkeypatch.chdir(tmp_path)
        finding = ScanFinding(
            file_path=tmp_path / "sub dir" / ".env",
            line_number=1,
            column_number=5,
            rule_id="aws-access-key-id",
            rule_description="AWS Access Key ID",
            description="AWS key detected",
            severity=FindingSeverity.LOW,
            scanner="native",
        )
        result = AggregatedScanResult(
            results=[
                ScanResult(scanner_name="native", findings=[finding]),
                # Empty-string error: the #478 edge the truthiness filter dropped.
                ScanResult(scanner_name="talisman", error=""),
            ],
            total_findings=1,
            unique_findings=[finding],
            scanners_used=["native", "talisman"],
            total_duration_ms=1,
        )

        document = json.loads(format_sarif(result, exit_code=5))
        _validate_against_sarif_schema(document)

        invocation = document["runs"][0]["invocations"][0]
        assert invocation["exitCode"] == 5
        assert invocation["executionSuccessful"] is False
        notifications = invocation["toolExecutionNotifications"]
        assert any(n["message"]["text"].startswith("talisman:") for n in notifications), (
            "an empty-error scan failure must still emit a schema-valid notification"
        )
        # #489 delta is intact on the same document: SRCROOT-relative, encoded URI.
        location = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "sub%20dir/.env"
        assert location["artifactLocation"]["uriBaseId"] == "SRCROOT"


# A gitleaks/Infisical stderr line as zerolog writes it to a pipe: colored.
_ANSI_ERROR = "\x1b[90m12:00AM\x1b[0m \x1b[31mFTL\x1b[0m stat proj: no such file or directory"


def _errored_result(error: str) -> AggregatedScanResult:
    return AggregatedScanResult(
        results=[ScanResult(scanner_name="trivy", duration_ms=5, error=error)],
        total_findings=0,
        unique_findings=[],
        scanners_used=["trivy"],
        total_duration_ms=5,
    )


class TestScannerErrorsAreAnsiClean:
    """Every backend's error reaches machine output escape-free (#843).

    Stripping happens at the output boundary, so backends that copy a binary's
    raw stderr (trivy, talisman, trufflehog, kingfisher, ...) are covered too.
    """

    def test_json_scanner_error_has_no_escapes(self):
        data = json.loads(format_json(_errored_result(_ANSI_ERROR)))
        error = data["scanner_results"][0]["error"]
        assert "\x1b" not in error
        assert "FTL stat proj: no such file or directory" in error

    def test_json_keeps_null_and_empty_errors_distinct(self):
        """``error`` null means success; an empty-string error is still a failure (#478)."""
        clean = AggregatedScanResult(
            results=[ScanResult(scanner_name="trivy", duration_ms=5)],
            total_findings=0,
            unique_findings=[],
            scanners_used=["trivy"],
            total_duration_ms=5,
        )
        assert json.loads(format_json(clean))["scanner_results"][0]["error"] is None
        empty = json.loads(format_json(_errored_result("")))
        assert empty["scanner_results"][0]["error"] == ""

    def test_sarif_notification_has_no_escapes(self):
        sarif = json.loads(format_sarif(_errored_result(_ANSI_ERROR)))
        (note,) = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        assert "\x1b" not in note["message"]["text"]
        assert note["message"]["text"].endswith("FTL stat proj: no such file or directory")


# A warning as the detect-secrets version check words it: both versions, the consequence and the fix.
_VERSION_WARNING = (
    "The installed version is 1.4.0, but envdrift grades findings against version 1.5.0. "
    "Another version can rename or add detectors, so severities may be inaccurate. "
    "Install the pinned version: pip install detect-secrets==1.5.0"
)


def _warned_result(*warnings: str, error: str | None = None) -> AggregatedScanResult:
    """A run whose detect-secrets scan succeeded (or failed, with ``error``) and warned."""
    return AggregatedScanResult(
        results=[
            ScanResult(scanner_name="native", files_scanned=3, duration_ms=10),
            ScanResult(
                scanner_name="detect-secrets",
                files_scanned=2,
                duration_ms=20,
                error=error,
                warnings=list(warnings),
            ),
        ],
        total_findings=0,
        unique_findings=[],
        scanners_used=["native", "detect-secrets"],
        total_duration_ms=30,
    )


def _flat(console: Console) -> str:
    """The recorded output with panel borders removed and whitespace collapsed."""
    return " ".join(re.sub(r"[│╭╮╰╯─]", " ", console.export_text()).split())


class TestScannerWarnings:
    """A non-fatal scanner warning reaches human, JSON and SARIF output, never the verdict."""

    def test_scan_result_has_no_warnings_by_default(self):
        assert ScanResult(scanner_name="native").warnings == []

    def test_each_result_gets_its_own_warning_list(self):
        first, second = ScanResult(scanner_name="a"), ScanResult(scanner_name="b")
        first.warnings.append("only on a")
        assert second.warnings == []

    def test_json_carries_the_warning_per_scanner(self):
        data = json.loads(format_json(_warned_result(_VERSION_WARNING)))

        native, detect_secrets = data["scanner_results"]
        assert native["warnings"] == []
        assert detect_secrets["warnings"] == [_VERSION_WARNING]
        assert "1.4.0" in detect_secrets["warnings"][0]
        assert "1.5.0" in detect_secrets["warnings"][0]
        assert "pip install detect-secrets==1.5.0" in detect_secrets["warnings"][0]

    def test_json_warning_does_not_change_the_verdict(self):
        """The scan completed, so a warning is not a failure: exit 0, nothing blocking."""
        result = _warned_result(_VERSION_WARNING)
        data = json.loads(format_json(result))

        assert data["exit_code"] == 0
        assert data["has_blocking_findings"] is False
        assert result.exit_code == 0
        assert result.has_errors is False

    def test_json_warning_has_no_escapes(self):
        data = json.loads(format_json(_warned_result("\x1b[31mred\x1b[0m warning")))
        assert data["scanner_results"][1]["warnings"] == ["red warning"]

    def test_sarif_carries_the_warning_as_a_warning_notification(self):
        document = json.loads(format_sarif(_warned_result(_VERSION_WARNING)))

        invocation = document["runs"][0]["invocations"][0]
        assert invocation["executionSuccessful"] is True
        assert invocation["exitCode"] == 0
        assert invocation["toolExecutionNotifications"] == [
            {"level": "warning", "message": {"text": f"detect-secrets: {_VERSION_WARNING}"}}
        ]

    def test_sarif_lists_errors_before_warnings(self):
        result = _warned_result(_VERSION_WARNING, error="boom")

        invocation = json.loads(format_sarif(result))["runs"][0]["invocations"][0]

        assert invocation["executionSuccessful"] is False
        assert [n["level"] for n in invocation["toolExecutionNotifications"]] == [
            "error",
            "warning",
        ]

    def test_sarif_warning_has_no_escapes_and_validates_against_the_schema(self):
        document = json.loads(format_sarif(_warned_result("\x1b[31mred\x1b[0m warning")))

        (note,) = document["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        assert note["message"]["text"] == "detect-secrets: red warning"
        _validate_against_sarif_schema(document)

    def test_sarif_without_warnings_has_no_notifications(self):
        invocation = json.loads(format_sarif(_warned_result()))["runs"][0]["invocations"][0]
        assert invocation["toolExecutionNotifications"] == []

    def test_rich_shows_the_warning_and_keeps_the_clean_verdict(self):
        console = Console(record=True, force_terminal=True, width=120)

        format_rich(_warned_result(_VERSION_WARNING), console)
        output = _flat(console)

        assert "Scanner Warnings" in output
        assert "detect-secrets" in output
        assert "1.4.0" in output
        assert "1.5.0" in output
        assert "severities may be inaccurate" in output
        assert "pip install detect-secrets==1.5.0" in output
        # A warning is not an error: no failure panel, and the run still reads as clean.
        assert "Scanner Errors" not in output
        assert "No secrets or policy violations detected" in output

    def test_rich_keeps_brackets_in_a_warning_literal(self):
        """A warning is text, not Rich markup: ``[red]`` must not be swallowed as a tag."""
        console = Console(record=True, force_terminal=True, width=120)

        format_rich(_warned_result("install detect-secrets[all] [red] now"), console)

        assert "detect-secrets[all] [red] now" in _flat(console)

    def test_rich_without_warnings_has_no_warning_panel(self):
        console = Console(record=True, force_terminal=True, width=120)

        format_rich(_warned_result(), console)

        assert "Scanner Warnings" not in console.export_text()


def test_files_with_findings_counts_one_file_reported_in_two_forms(tmp_path, monkeypatch):
    """Native resolves a directory target while gitleaks keeps it cwd-relative, so
    one file arrives as an absolute and a relative path; it is still one file."""
    monkeypatch.chdir(tmp_path)
    rel = Path("proj/sub/app.env")
    (tmp_path / rel).parent.mkdir(parents=True)
    (tmp_path / rel).write_text("x\n")

    def finding(path: Path, rule: str) -> ScanFinding:
        return ScanFinding(
            file_path=path,
            rule_id=rule,
            rule_description=rule,
            description=rule,
            severity=FindingSeverity.HIGH,
            scanner=rule.split("-")[0],
            line_number=1,
        )

    findings = [finding(tmp_path / rel, "native-github-pat"), finding(rel, "gitleaks-github-pat")]
    result = AggregatedScanResult(
        results=[ScanResult(scanner_name="native", findings=findings, duration_ms=5)],
        total_findings=2,
        unique_findings=findings,
        scanners_used=["native", "gitleaks"],
        total_duration_ms=5,
    )
    console = Console(record=True, width=400)
    format_rich(result, console)
    output = " ".join(console.export_text().split())

    assert "Files with findings: 1 |" in output

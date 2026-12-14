"""Unit tests for Kingfisher scanner integration."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from envdrift.scanner.base import FindingSeverity
from envdrift.scanner.kingfisher import (
    KingfisherInstallError,
    KingfisherScanner,
    _map_severity,
)


class TestMapSeverity:
    """Tests for severity mapping function."""

    def test_bcrypt_is_critical(self):
        """bcrypt password hashes should be CRITICAL."""
        assert (
            _map_severity("kingfisher.bcrypt.1", "Password Hash (bcrypt)")
            == FindingSeverity.CRITICAL
        )

    def test_sha512crypt_is_critical(self):
        """sha512crypt hashes should be CRITICAL."""
        assert (
            _map_severity("kingfisher.shadow.1", "Password Hash (sha512crypt)")
            == FindingSeverity.CRITICAL
        )

    def test_netrc_is_critical(self):
        """netrc credentials should be CRITICAL."""
        assert _map_severity("kingfisher.netrc.1", "netrc Credentials") == FindingSeverity.CRITICAL

    def test_github_token_is_critical(self):
        """GitHub tokens are CRITICAL, as in the native scanner (#850)."""
        assert _map_severity("kingfisher.github.1", "GitHub Token") == FindingSeverity.CRITICAL

    def test_slack_token_is_critical(self):
        """Slack tokens are CRITICAL, as in the native scanner (#850)."""
        assert _map_severity("kingfisher.slack.1", "Slack Token") == FindingSeverity.CRITICAL

    @pytest.mark.parametrize(
        ("rule_id", "rule_name"),
        [
            ("kingfisher.aws.1", "AWS Access Key ID"),
            ("kingfisher.azure.1", "Azure Storage Account Key"),
            ("kingfisher.gcp.1", "GCP API Key"),
            ("kingfisher.stripe.1", "Stripe API Key"),
            ("kingfisher.sendgrid.1", "SendGrid API Key"),
            ("kingfisher.mailchimp.1", "Mailchimp API Key"),
            ("kingfisher.npm.1", "npm Access Token"),
            ("kingfisher.privatekey.1", "Private Key"),
        ],
    )
    def test_provider_credentials_are_critical(self, rule_id: str, rule_name: str):
        """The credential classes the native scanner grades CRITICAL are CRITICAL here (#850)."""
        assert _map_severity(rule_id, rule_name) == FindingSeverity.CRITICAL

    def test_twilio_is_high(self):
        """Twilio rules match SIDs, identifiers whose secret is another value."""
        assert _map_severity("kingfisher.twilio.1", "Twilio API Key") == FindingSeverity.HIGH

    def test_api_key_pattern_is_high(self):
        """Rules containing api_key/api-key pattern should be HIGH."""
        assert _map_severity("kingfisher.api-key.1", "Generic API Key") == FindingSeverity.HIGH
        assert _map_severity("kingfisher.api_key.1", "Generic API_KEY") == FindingSeverity.HIGH

    def test_password_is_high(self):
        """Password patterns should be HIGH."""
        assert _map_severity("kingfisher.weak.1", "Weak Password Pattern") == FindingSeverity.HIGH

    def test_unknown_is_high(self):
        """A rule no class lists is HIGH, as in every other scanner (fail closed).

        It was MEDIUM, which graded an unlisted credential detector below the generic rules.
        """
        assert _map_severity("kingfisher.unknown.1", "Unknown Rule") == FindingSeverity.HIGH

    def test_betterleaks_rules_are_graded_like_gitleaks_and_infisical(self):
        """Kingfisher's main catalog is betterleaks', graded by the table the others share."""
        assert _map_severity("betterleaks.aws-access-token", "") == FindingSeverity.CRITICAL
        assert _map_severity("betterleaks.gitlab-pat", "") == FindingSeverity.CRITICAL
        assert _map_severity("betterleaks.openai-api-key", "") == FindingSeverity.CRITICAL
        assert _map_severity("betterleaks.generic-api-key", "") == FindingSeverity.HIGH
        assert _map_severity("betterleaks.azure-client-id", "") == FindingSeverity.HIGH

    def test_a_stripe_test_key_is_graded_below_a_live_key(self):
        live = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH"
        test = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH"
        rule = "betterleaks.stripe-access-token"
        assert _map_severity(rule, "", live) == FindingSeverity.CRITICAL
        assert _map_severity(rule, "", test) == FindingSeverity.HIGH

    @pytest.mark.parametrize(
        ("rule_id", "rule_name"),
        [
            ("kingfisher.stripe.1", "Stripe Secret Key"),
            ("veles.stripe_secret_key", "Stripe API key"),
        ],
    )
    def test_a_rule_graded_by_its_name_downgrades_a_stripe_test_key_too(
        self, rule_id: str, rule_name: str
    ):
        """Only a ``betterleaks.`` rule was checked for the test-mode key, so these stayed CRITICAL."""
        live = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH"
        test = "rk_test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH"
        assert _map_severity(rule_id, rule_name, live) == FindingSeverity.CRITICAL
        assert _map_severity(rule_id, rule_name, test) == FindingSeverity.HIGH
        # Kingfisher does not always report the matched value: that is not a test key.
        assert _map_severity(rule_id, rule_name) == FindingSeverity.CRITICAL

    def test_an_aws_rule_is_critical_though_its_name_also_says_api_key(self):
        """A rule named for AWS is an AWS credential, whatever else its name says.

        ``AWS API Key`` was HIGH when the generic ``api-key`` keyword was the only one that
        matched it. AWS is a CRITICAL class in every other scanner (#850), so it is CRITICAL here.
        """
        assert _map_severity("kingfisher.api-key.1", "AWS API Key") == FindingSeverity.CRITICAL


class TestKingfisherScanner:
    """Tests for KingfisherScanner class."""

    def test_scanner_name(self):
        """Scanner should have correct name."""
        scanner = KingfisherScanner(auto_install=False)
        assert scanner.name == "kingfisher"

    def test_scanner_description(self):
        """The description is true of Kingfisher 2.x, which finds no password hash (#928)."""
        scanner = KingfisherScanner(auto_install=False)
        assert "Betterleaks" in scanner.description
        assert "password" not in scanner.description.lower()

    def test_default_options(self):
        """Default options should be set for maximum detection."""
        scanner = KingfisherScanner()
        assert scanner._auto_install is True
        assert scanner._validate_secrets is True
        assert scanner._confidence == "low"
        assert scanner._scan_binary_files is True
        assert scanner._extract_archives is True

    def test_custom_options(self):
        """Custom options should be respected."""
        scanner = KingfisherScanner(
            auto_install=False,
            validate_secrets=False,
            confidence="high",
            scan_binary_files=False,
            extract_archives=False,
            min_entropy=3.5,
            max_file_size_mb=100,
        )
        assert scanner._auto_install is False
        assert scanner._validate_secrets is False
        assert scanner._confidence == "high"
        assert scanner._scan_binary_files is False
        assert scanner._extract_archives is False
        assert scanner._min_entropy == 3.5
        assert scanner._max_file_size_mb == 100

    @patch("shutil.which")
    def test_is_installed_true(self, mock_which):
        """is_installed returns True when binary is found."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        scanner = KingfisherScanner(auto_install=False)
        assert scanner.is_installed() is True

    @patch("shutil.which")
    def test_is_installed_false(self, mock_which):
        """is_installed returns False when binary not found."""
        mock_which.return_value = None
        scanner = KingfisherScanner(auto_install=False)
        assert scanner.is_installed() is False

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_get_version(self, mock_run, mock_which):
        """get_version returns correct version string."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="kingfisher 1.73.0\n",
        )
        scanner = KingfisherScanner(auto_install=False)
        assert scanner.get_version() == "1.73.0"

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_get_version_failure(self, mock_run, mock_which):
        """get_version returns None on error."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=1, stdout="")
        scanner = KingfisherScanner(auto_install=False)
        assert scanner.get_version() is None

    @patch("shutil.which")
    def test_scan_binary_not_found(self, mock_which):
        """Scan returns error when binary not found."""
        mock_which.return_value = None
        scanner = KingfisherScanner(auto_install=False)
        result = scanner.scan([Path()])
        assert result.error is not None
        assert "not found" in result.error.lower()

    @patch("shutil.which")
    @patch("subprocess.run")
    @patch("tempfile.NamedTemporaryFile")
    def test_scan_no_findings(self, mock_temp, mock_run, mock_which):
        """Scan returns empty results when no secrets found."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        # Mock temp file
        mock_temp_file = MagicMock()
        mock_temp_file.name = "/tmp/test_report.json"
        mock_temp.return_value.__enter__ = MagicMock(return_value=mock_temp_file)
        mock_temp.return_value.__exit__ = MagicMock(return_value=False)

        with patch.object(Path, "exists", return_value=False):
            scanner = KingfisherScanner(auto_install=False)
            result = scanner.scan([Path("/nonexistent")])
            assert result.error is None
            assert len(result.findings) == 0

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_scan_with_findings(self, mock_run, mock_which, tmp_path):
        """Scan correctly parses findings from Kingfisher output."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"

        # Create test directory
        test_file = tmp_path / "test.env"
        test_file.write_text("SECRET_KEY=abc123")

        # Kingfisher JSON output format
        kingfisher_output = {
            "findings": [
                {
                    "rule": {"name": "Generic API Key", "id": "kingfisher.generic.1"},
                    "finding": {
                        "snippet": "abc123",
                        "path": str(test_file),
                        "line": 1,
                        "column_start": 12,
                        "confidence": "medium",
                        "entropy": "3.5",
                        "validation": {"status": "Not Attempted"},
                    },
                }
            ]
        }

        # Create temp report file
        report_file = tmp_path / "report.json"
        report_file.write_text(json.dumps(kingfisher_output))

        mock_run.return_value = MagicMock(returncode=200, stdout="", stderr="")

        with patch("tempfile.NamedTemporaryFile") as mock_temp:
            mock_temp_instance = MagicMock()
            mock_temp_instance.name = str(report_file)
            mock_temp.return_value.__enter__ = MagicMock(return_value=mock_temp_instance)
            mock_temp.return_value.__exit__ = MagicMock(return_value=False)

            scanner = KingfisherScanner(auto_install=False, validate_secrets=False)
            result = scanner.scan([tmp_path])

            assert result.error is None
            assert len(result.findings) == 1
            assert result.findings[0].rule_id == "kingfisher-kingfisher.generic.1"
            assert result.findings[0].rule_description == "Generic API Key"
            # A rule that names no CRITICAL class is HIGH, the grade of a generic secret. It was
            # MEDIUM because "Generic API Key" has a space where the keyword has a hyphen.
            assert result.findings[0].severity == FindingSeverity.HIGH

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_scan_timeout(self, mock_run, mock_which):
        """Scan handles timeout gracefully."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="kingfisher", timeout=600)

        scanner = KingfisherScanner(auto_install=False)
        result = scanner.scan([Path()])

        assert result.error is not None
        assert "timed out" in result.error.lower()

    def test_parse_finding_with_bcrypt_hash(self):
        """Parse finding correctly identifies bcrypt as CRITICAL."""
        scanner = KingfisherScanner(auto_install=False)

        finding_data = {
            "rule": {"name": "Password Hash (bcrypt)", "id": "kingfisher.bcrypt.1"},
            "finding": {
                "snippet": "$2y$10$abcdefghijklmnop",
                "path": "/test/db/dump.sql",
                "line": 42,
                "column_start": 10,
                "confidence": "high",
                "entropy": "4.2",
                "validation": {"status": "Not Attempted"},
            },
        }

        result = scanner._parse_finding(finding_data, Path("/test"))

        assert result is not None
        assert result.severity == FindingSeverity.CRITICAL
        assert "bcrypt" in result.rule_description.lower()
        assert result.line_number == 42

    def test_parse_finding_reads_the_commit_of_a_history_finding(self, tmp_path):
        """A history finding names its commit, and keeps the path that commit held (#1047).

        The item is what Kingfisher 2.22 writes for a secret of an old commit: a path below
        the repository, and the commit under ``git_metadata``. The parser read no commit, so
        the engine judged the finding by today's file.
        """
        commit = "d5b583c9e69a5946c02c48816712eb1956e92733"
        finding_data = {
            "rule": {"name": "github-pat", "id": "betterleaks.github-pat"},
            "finding": {
                "snippet": "ghp_" + "R8mT2vXq9LbN4cYp7WdK" + "s3HfJ6zA1eUg5t0B",
                "confidence": "high",
                "entropy": "5.22",
                "validation": {"outcome": "not_attempted", "status": "Not Attempted"},
                "line": 1,
                "column_start": 16,
                "path": "svc/app.env",
                "git_metadata": {
                    "commit": {"id": commit, "date": "2026-12-14"},
                    "file": {"path": "svc/app.env"},
                },
            },
        }

        result = KingfisherScanner(auto_install=False)._parse_finding(finding_data, tmp_path)

        assert result is not None
        assert result.commit_sha == commit
        assert result.file_path == tmp_path / "svc" / "app.env"
        assert result.verified is False

    @pytest.mark.parametrize(
        "git_metadata", [None, {}, {"commit": None}, {"commit": {}}, {"commit": {"id": ""}}, "x"]
    )
    def test_parse_finding_names_no_commit_the_report_does_not_give(self, git_metadata):
        """A finding in today's files has no ``git_metadata``; nothing else is taken for one."""
        finding_data = {
            "rule": {"name": "github-pat", "id": "betterleaks.github-pat"},
            "finding": {"snippet": "x", "path": "/test/app.env", "line": 1},
        }
        if git_metadata is not None:
            finding_data["finding"]["git_metadata"] = git_metadata

        result = KingfisherScanner(auto_install=False)._parse_finding(finding_data, Path("/test"))

        assert result is not None
        assert result.commit_sha is None

    @pytest.mark.parametrize(
        ("validation", "verified"),
        [
            # What Kingfisher 2.22 writes for a credential its validation found live.
            ({"outcome": "verified_active", "status": "Active Credential"}, True),
            ({"outcome": "verified_active"}, True),
            ({"status": "Active Credential"}, True),
            ({"status": "valid"}, True),
            ({"outcome": "not_attempted", "status": "Not Attempted"}, False),
            ({"outcome": "verified_inactive", "status": "Inactive Credential"}, False),
            ({}, False),
        ],
    )
    def test_parse_finding_marks_a_credential_validated_as_live(self, validation, verified):
        """``Active Credential`` was not among the words read as verified, so it never was."""
        finding_data = {
            "rule": {"name": "github-pat", "id": "betterleaks.github-pat"},
            "finding": {"snippet": "x", "path": "/test/app.env", "validation": validation},
        }

        result = KingfisherScanner(auto_install=False)._parse_finding(finding_data, Path("/test"))

        assert result is not None
        assert result.verified is verified

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_scan_reports_the_findings_of_a_run_that_validated_one_as_live(
        self, mock_run, mock_which, tmp_path
    ):
        """Exit code 205 says a finding was validated as live: it was taken for an error.

        The scan then gave no finding at all, for the most serious outcome it has.
        """
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        report_file = tmp_path / "report.json"
        report_file.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "rule": {"name": "github-pat", "id": "betterleaks.github-pat"},
                            "finding": {
                                "snippet": "x",
                                "path": str(tmp_path / "app.env"),
                                "line": 1,
                                "validation": {
                                    "outcome": "verified_active",
                                    "status": "Active Credential",
                                },
                            },
                        }
                    ]
                }
            )
        )
        mock_run.return_value = MagicMock(returncode=205, stdout="", stderr="")

        with patch("tempfile.NamedTemporaryFile") as mock_temp:
            mock_temp_instance = MagicMock()
            mock_temp_instance.name = str(report_file)
            mock_temp.return_value.__enter__ = MagicMock(return_value=mock_temp_instance)
            mock_temp.return_value.__exit__ = MagicMock(return_value=False)

            result = KingfisherScanner(auto_install=False).scan([tmp_path])

        assert result.error is None
        assert [finding.verified for finding in result.findings] == [True]

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_a_scan_that_ends_early_still_names_the_paths_it_could_not_take(
        self, mock_run, mock_which, tmp_path
    ):
        """A path with no history to read was named only when every other scan finished.

        With one path outside a repository and Kingfisher failing on another, the first
        path's error was dropped, and the next run was needed to learn of it.
        """
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=2, stdout="", stderr="boom")
        no_history = "Cannot scan Git history for elsewhere: not inside a Git repository"

        with patch(
            "envdrift.scanner.kingfisher._scan_targets", return_value=([tmp_path], [no_history])
        ):
            result = KingfisherScanner(auto_install=False).scan(
                [tmp_path, Path("elsewhere")], include_git_history=True
            )

        assert result.error == f"Kingfisher error: boom; {no_history}"

    @pytest.mark.parametrize(
        ("secret", "snippet", "expected"),
        [
            # A report that carries the match only as its snippet: the test key is HIGH.
            (None, "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH", FindingSeverity.HIGH),
            (None, "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH", FindingSeverity.CRITICAL),
            # A snippet that is a line around the key is not the key: stay with CRITICAL.
            (
                None,
                "STRIPE=sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH",
                FindingSeverity.CRITICAL,
            ),
            # A secret field, when there is one, is what counts: it wins over the snippet.
            (
                "rk_test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH",
                "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH",
                FindingSeverity.HIGH,
            ),
            (
                "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH",
                "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "ABCDEFGH",
                FindingSeverity.CRITICAL,
            ),
        ],
    )
    def test_parse_finding_grades_a_stripe_test_key_by_what_the_report_carries(
        self, secret: str | None, snippet: str, expected: FindingSeverity
    ):
        scanner = KingfisherScanner(auto_install=False)
        finding: dict[str, object] = {
            "snippet": snippet,
            "path": "/test/app.env",
            "line": 3,
            "validation": {"status": "Not Attempted"},
        }
        if secret is not None:
            finding["secret"] = secret

        result = scanner._parse_finding(
            {
                "rule": {"name": "Stripe Secret Key", "id": "kingfisher.stripe.1"},
                "finding": finding,
            },
            Path("/test"),
        )

        assert result is not None
        assert result.severity == expected


class TestKingfisherInstallation:
    """Tests for Kingfisher installation functionality."""

    @patch("platform.system")
    @patch("shutil.which")
    def test_install_not_supported_on_windows(self, mock_which, mock_system):
        """Installation raises error on Windows."""
        mock_system.return_value = "Windows"
        mock_which.side_effect = [None, None]  # kingfisher not found, brew not found

        scanner = KingfisherScanner(auto_install=False)
        with pytest.raises(KingfisherInstallError):
            scanner._install_via_homebrew()

    @patch("platform.system")
    @patch("shutil.which")
    def test_install_fails_without_homebrew(self, mock_which, mock_system):
        """Installation raises error when Homebrew is not available."""
        mock_system.return_value = "Darwin"
        mock_which.return_value = None  # brew not found

        scanner = KingfisherScanner(auto_install=False)
        with pytest.raises(KingfisherInstallError, match="Homebrew not found"):
            scanner._install_via_homebrew()

    @patch("platform.system")
    @patch("shutil.which")
    @patch("subprocess.run")
    def test_install_via_homebrew_success(self, mock_run, mock_which, mock_system):
        """Successful Homebrew installation."""
        mock_system.return_value = "Darwin"
        mock_which.side_effect = [
            "/opt/homebrew/bin/brew",  # brew found
            "/opt/homebrew/bin/kingfisher",  # kingfisher found after install
        ]
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        scanner = KingfisherScanner(auto_install=False)
        result = scanner._install_via_homebrew()

        assert result == Path("/opt/homebrew/bin/kingfisher")

    @patch("platform.system")
    @patch("shutil.which")
    @patch("subprocess.run")
    def test_install_already_installed(self, mock_run, mock_which, mock_system):
        """Installation handles 'already installed' gracefully."""
        mock_system.return_value = "Darwin"
        mock_which.side_effect = [
            "/opt/homebrew/bin/brew",
            "/opt/homebrew/bin/kingfisher",
        ]
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="Warning: kingfisher 1.73.0 is already installed",
        )

        scanner = KingfisherScanner(auto_install=False)
        result = scanner._install_via_homebrew()

        assert result == Path("/opt/homebrew/bin/kingfisher")


class TestKingfisherCommandBuilding:
    """Tests for command-line argument building."""

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_command_includes_all_rules(self, mock_run, mock_which, tmp_path):
        """Command includes --rule all for maximum detection."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        # Create empty test path
        (tmp_path / "test.txt").write_text("test")

        scanner = KingfisherScanner(auto_install=False, validate_secrets=False)
        scanner.scan([tmp_path])

        # Check the command that was called
        call_args = mock_run.call_args[0][0]
        assert "--rule" in call_args
        assert "all" in call_args

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_command_includes_confidence_low(self, mock_run, mock_which, tmp_path):
        """Command includes --confidence low for maximum detection."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        (tmp_path / "test.txt").write_text("test")

        scanner = KingfisherScanner(auto_install=False, confidence="low")
        scanner.scan([tmp_path])

        call_args = mock_run.call_args[0][0]
        assert "--confidence" in call_args
        idx = call_args.index("--confidence")
        assert call_args[idx + 1] == "low"

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_command_includes_no_validate_when_disabled(self, mock_run, mock_which, tmp_path):
        """Command includes --no-validate when validation is disabled."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        (tmp_path / "test.txt").write_text("test")

        scanner = KingfisherScanner(auto_install=False, validate_secrets=False)
        scanner.scan([tmp_path])

        call_args = mock_run.call_args[0][0]
        assert "--no-validate" in call_args

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_command_includes_git_history_full_when_enabled(self, mock_run, mock_which, tmp_path):
        """Command includes --git-history full when history scanning is enabled."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        (tmp_path / "test.txt").write_text("test")

        scanner = KingfisherScanner(auto_install=False, validate_secrets=False)
        scanner.scan([tmp_path], include_git_history=True)

        call_args = mock_run.call_args[0][0]
        assert "--git-history" in call_args
        idx = call_args.index("--git-history")
        assert call_args[idx + 1] == "full"

    @pytest.mark.parametrize(("history", "excluded"), [(True, "**/.git/**"), (False, ".git")])
    @patch("shutil.which")
    @patch("subprocess.run")
    def test_a_history_scan_does_not_exclude_the_git_folder_itself(
        self, mock_run, mock_which, tmp_path, history, excluded
    ):
        """``--exclude .git`` keeps Kingfisher from the history it reads there (#1047).

        A history scan excludes the files in the folder, not the folder. Any other scan
        excludes the folder, as before.
        """
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        (tmp_path / "test.txt").write_text("test")

        scanner = KingfisherScanner(auto_install=False, validate_secrets=False)
        scanner.scan([tmp_path], include_git_history=history)

        call_args = mock_run.call_args[0][0]
        excludes = [call_args[at + 1] for at, arg in enumerate(call_args) if arg == "--exclude"]
        assert excluded in excludes
        assert {".git", "**/.git/**"} - set(excludes) == {".git", "**/.git/**"} - {excluded}

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_command_includes_entropy_threshold(self, mock_run, mock_which, tmp_path):
        """Command includes --min-entropy when threshold is set."""
        mock_which.return_value = "/opt/homebrew/bin/kingfisher"
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        (tmp_path / "test.txt").write_text("test")

        scanner = KingfisherScanner(auto_install=False, min_entropy=3.0)
        scanner.scan([tmp_path])

        call_args = mock_run.call_args[0][0]
        assert "--min-entropy" in call_args
        idx = call_args.index("--min-entropy")
        assert call_args[idx + 1] == "3.0"

"""Kingfisher scanner integration with Homebrew installation support.

Kingfisher is a high-performance secret scanner by MongoDB that features:
- Built-in detection rules from Betterleaks (Infisical's rule set) and Veles
- Active secret validation (checks if secrets are still valid)
- Archive extraction and binary file scanning
- Language-aware parsing using Tree-sitter
- Entropy-based detection

Kingfisher 2.x, unlike 1.x, has no rule for password hashes: the native scanner finds bcrypt
and sha512crypt hashes (#928).

This module provides:
- Automatic Homebrew installation on macOS and Linux
- JSON output parsing into ScanFinding objects
- Secret validation status tracking
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess  # nosec B404
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from envdrift.scanner.base import (
    FindingSeverity,
    ScanFinding,
    ScannerBackend,
    ScanResult,
    UnparsableReportError,
    exception_message,
    parsed_finding,
)
from envdrift.scanner.patterns import hash_secret, redact_secret
from envdrift.scanner.rule_severity import rule_severity
from envdrift.scanner.trufflehog import _scan_targets
from envdrift.utils.deadline import run_tool
from envdrift.utils.git import without_git_location

if TYPE_CHECKING:
    from collections.abc import Callable


class KingfisherNotFoundError(Exception):
    """Kingfisher binary not found."""


class KingfisherInstallError(Exception):
    """Failed to install Kingfisher."""


# Kingfisher reports no severity, so envdrift grades each finding by its rule. The grades
# follow the severity policy of the scanners that grade by credential class (see "Severity"
# in docs/cli/guard.md): a credential class gets the same severity here as from the native
# scanner, gitleaks and Infisical.
#
# Kingfisher's main catalog is betterleaks', the rule set of Infisical 0.43.136 and later.
# Those rules have the IDs ``betterleaks.<id>`` and are graded by the table gitleaks and
# Infisical share, so one credential gets one grade from all three. The other built-in rules
# (``veles.<id>``, Kingfisher's second rule source) and the rules of a custom rules file are
# graded by a keyword in their ID or name: a keyword of a CRITICAL class makes the rule
# CRITICAL, and any other rule is HIGH, the grade of a generic secret. Twilio is HIGH too:
# its rules match SIDs, which are identifiers whose secret is another value.
_BETTERLEAKS_PREFIX = "betterleaks."

CRITICAL_SEVERITY_RULES = {
    "privatekey",
    "private-key",
    "private_key",
    "github",
    "gitlab",
    "slack",
    "aws",
    "azure",
    "gcp",
    "ibm",
    "cloudant",
    "softlayer",
    "npm",
    "pypi",
    "vault",
    "stripe",
    "square",
    "mailchimp",
    "mailgun",
    "sendgrid",
    "openai",
    "anthropic",
    "heroku",
    "telegram",
    "discord",
    "facebook",
    "shopify",
    "digitalocean",
    "doppler",
    "postman",
    "linear",
    "supabase",
    "password-hash",
    "password_hash",
    "bcrypt",
    "sha512crypt",
    "shadow",
    "netrc",
}


def _map_severity(rule_id: str, rule_name: str, matched: str = "") -> FindingSeverity:
    """Map Kingfisher rule to severity level.

    Args:
        rule_id: The rule ID from Kingfisher.
        rule_name: The rule name from Kingfisher.
        matched: The matched value when Kingfisher reports it. A Stripe test key is graded
            below a live one by its value.

    Returns:
        Appropriate FindingSeverity.
    """
    rule = rule_id.lower()
    if rule.startswith(_BETTERLEAKS_PREFIX):
        return rule_severity(rule.removeprefix(_BETTERLEAKS_PREFIX), matched)

    combined = f"{rule} {rule_name}".lower()
    if any(keyword in combined for keyword in CRITICAL_SEVERITY_RULES):
        if "stripe" in combined:
            # A test-mode key cannot move money, so it is graded below a live one here too.
            return rule_severity("stripe-access-token", matched)
        return FindingSeverity.CRITICAL
    return FindingSeverity.HIGH


def _finding_path(finding: dict[str, Any], base_path: Path, *, in_history: bool = False) -> Path:
    """The file a finding is in; a relative path in the report is resolved against ``base_path``.

    A history finding keeps the path its commit held: a link made since is not followed, so
    the engine reads that path of the commit (#1014).
    """
    path_str = finding.get("path", "")
    if not path_str:
        return base_path
    file_path = Path(path_str)
    if file_path.is_absolute():
        return file_path
    if in_history:
        return Path(os.path.normpath((base_path / path_str).absolute()))
    return (base_path / path_str).resolve()


def _and(error: str, unscanned: list[str]) -> str:
    """``error`` with why each path of ``unscanned`` could not be scanned.

    A scan that ends early on one path still names the others it could not take, so one run
    says everything there is to fix.
    """
    return "; ".join([error, *unscanned])


def _commit_of(finding: dict[str, Any]) -> str | None:
    """The commit Kingfisher read a history finding from; None for a finding in today's files.

    The report names it at ``git_metadata.commit.id``. The parser read none of it, so the
    engine judged a secret of an old commit by today's file (#1047).
    """
    metadata = finding.get("git_metadata")
    commit = metadata.get("commit") if isinstance(metadata, dict) else None
    commit_id = commit.get("id") if isinstance(commit, dict) else None
    return commit_id if isinstance(commit_id, str) and commit_id else None


# What a report says of a credential that Kingfisher's validation found live: the ``outcome``
# of 2.x, and the ``status`` words of 2.x ("Active Credential") and of earlier reports.
_LIVE_OUTCOMES = frozenset({"verified_active"})
_LIVE_STATUSES = frozenset(
    {"active credential", "valid", "validated", "verified", "active", "successful", "passed"}
)


def _is_live(validation: dict[str, Any]) -> bool:
    """Whether the report's ``validation`` says the credential was checked and is live."""
    outcome = str(validation.get("outcome", "")).lower()
    return outcome in _LIVE_OUTCOMES or str(validation.get("status", "")).lower() in _LIVE_STATUSES


def _load_findings(report_path: Path) -> list[Any] | None:
    """The findings in a Kingfisher JSON report, or None when the report cannot be read.

    A missing or empty report holds no findings, and so does an object whose ``findings``
    is an empty list, null or absent. Anything else (a partly written file, a message where
    the report should be, a ``findings`` that is not a list, even a falsy one such as
    ``false`` or ``{}``) leaves the findings unknown, not absent, so it is not a clean scan
    (#874). Kingfisher writes UTF-8 whatever the platform's encoding is (#873).
    """
    if not report_path.exists() or report_path.stat().st_size == 0:
        return []
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(report, dict):
        return None
    findings = report.get("findings")
    if findings is None:
        return []
    return findings if isinstance(findings, list) else None


class KingfisherScanner(ScannerBackend):
    """Kingfisher scanner with automatic Homebrew installation.

    Kingfisher is MongoDB's secret scanner that excels at:
    - Active secret validation
    - High-performance scanning with Rust + Vectorscan
    - Language-aware parsing
    - Built-in Betterleaks and Veles detection rules

    Example:
        scanner = KingfisherScanner(auto_install=True)
        result = scanner.scan([Path(".")])
        for finding in result.findings:
            print(f"{finding.severity}: {finding.description}")
    """

    def __init__(
        self,
        auto_install: bool = True,
        validate_secrets: bool = True,
        confidence: str = "low",
        scan_binary_files: bool = True,
        extract_archives: bool = True,
        min_entropy: float | None = None,
        max_file_size_mb: int = 256,
        jobs: int | None = None,
    ) -> None:
        """Initialize the Kingfisher scanner with maximum detection options.

        Args:
            auto_install: Automatically install Kingfisher via Homebrew if not found.
            validate_secrets: Enable active secret validation (checks if secrets work).
            confidence: Minimum confidence level for reporting ('low', 'medium', 'high').
                       Use 'low' for maximum detection.
            scan_binary_files: Scan binary files for secrets.
            extract_archives: Extract and scan archive files (zip, tar, etc.).
            min_entropy: Override minimum entropy threshold. Lower = more findings.
            max_file_size_mb: Maximum file size to scan in MB.
            jobs: Limit parallel scanning threads (lower = more deterministic).
        """
        self._auto_install = auto_install
        self._validate_secrets = validate_secrets
        self._confidence = confidence
        self._scan_binary_files = scan_binary_files
        self._extract_archives = extract_archives
        self._min_entropy = min_entropy
        self._max_file_size_mb = max_file_size_mb
        self._jobs = jobs
        self._binary_path: Path | None = None

    # Scans git history when ``include_git_history`` is set (#476).
    supports_git_history = True

    @property
    def name(self) -> str:
        """Return scanner identifier."""
        return "kingfisher"

    @property
    def description(self) -> str:
        """Return scanner description."""
        return "Kingfisher secret scanner (Betterleaks and Veles rules, validation)"

    def is_installed(self) -> bool:
        """Check if Kingfisher is available."""
        try:
            self._find_binary()
            return True
        except KingfisherNotFoundError:
            return False

    def get_version(self) -> str | None:
        """Get installed Kingfisher version."""
        try:
            binary = self._find_binary()
            result = run_tool(
                [str(binary), "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            # Output format: "kingfisher 1.73.0"
            if result.returncode == 0:
                parts = result.stdout.strip().split()
                return parts[-1] if parts else None
            return None
        except Exception:
            return None

    def _find_binary(self) -> Path:
        """Find the Kingfisher binary, installing if necessary.

        Returns:
            Path to the Kingfisher binary.

        Raises:
            KingfisherNotFoundError: If binary cannot be found or installed.
        """
        if self._binary_path and self._binary_path.exists():
            return self._binary_path

        # Check system PATH
        system_path = shutil.which("kingfisher")
        if system_path:
            self._binary_path = Path(system_path)
            return self._binary_path

        # Auto-install if enabled
        if self._auto_install:
            try:
                installed_path = self._install_via_homebrew()
                if installed_path:
                    self._binary_path = installed_path
                    return self._binary_path
            except KingfisherInstallError:
                pass

        raise KingfisherNotFoundError("Kingfisher not found. Install with: brew install kingfisher")

    def _install_via_homebrew(self) -> Path | None:
        """Install Kingfisher via Homebrew.

        Returns:
            Path to installed binary or None if installation failed.

        Raises:
            KingfisherInstallError: If Homebrew is not available or installation fails.
        """
        if platform.system() not in ("Darwin", "Linux"):
            raise KingfisherInstallError("Homebrew installation only supported on macOS and Linux")

        # Check if Homebrew is available
        brew_path = shutil.which("brew")
        if not brew_path:
            raise KingfisherInstallError("Homebrew not found. Install from https://brew.sh")

        try:
            # Run brew install
            result = run_tool(
                [brew_path, "install", "kingfisher"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,  # 2 minute timeout
            )

            if result.returncode != 0:
                # Check if already installed (may be in stdout or stderr)
                combined_output = (result.stdout + result.stderr).lower()
                if "already installed" in combined_output:
                    pass  # Continue to find the binary
                else:
                    raise KingfisherInstallError(f"Homebrew install failed: {result.stderr}")

            # Find the installed binary
            kingfisher_path = shutil.which("kingfisher")
            if kingfisher_path:
                return Path(kingfisher_path)

            raise KingfisherInstallError("Installation succeeded but binary not found")

        except subprocess.TimeoutExpired as e:
            raise KingfisherInstallError("Installation timed out") from e
        except Exception as e:
            raise KingfisherInstallError(f"Installation failed: {e}") from e

    def install(
        self,
        progress_callback: Callable[[str], None] | None = None,
    ) -> Path | None:
        """Install Kingfisher binary via Homebrew.

        Args:
            progress_callback: Optional callback for progress updates.

        Returns:
            Path to the installed binary.
        """
        if progress_callback:
            progress_callback("Installing Kingfisher via Homebrew...")

        try:
            path = self._install_via_homebrew()
            if progress_callback and path:
                progress_callback(f"Installed Kingfisher to {path}")
            return path
        except KingfisherInstallError:
            return None

    def scan(
        self,
        paths: list[Path],
        include_git_history: bool = False,
    ) -> ScanResult:
        """Scan paths for secrets using Kingfisher.

        Args:
            paths: List of files or directories to scan.
            include_git_history: If True, scan git history as well.

        Returns:
            ScanResult containing all findings.
        """
        start_time = time.time()

        try:
            binary = self._find_binary()
        except KingfisherNotFoundError as e:
            return ScanResult(
                scanner_name=self.name,
                error=exception_message(e),
                duration_ms=int((time.time() - start_time) * 1000),
            )

        all_findings: list[ScanFinding] = []
        total_files = 0
        # Kingfisher reads the history only of a repository whose root it is given: for a
        # folder below the root it read none, and the scan passed for a clean history. So a
        # history scan runs on the repository of each path, once, as the other history
        # scanners do, and a path with no history to read is an error (#1047).
        targets, unscanned = _scan_targets(paths, include_git_history=include_git_history)

        for path in targets:
            if not path.exists():
                continue

            # Create temp file for JSON output
            report_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".json", delete=False
                ) as report_file:
                    report_path = Path(report_file.name)
            except OSError as e:
                return ScanResult(
                    scanner_name=self.name,
                    findings=all_findings,
                    error=_and(f"Failed to create temp file: {e}", unscanned),
                    duration_ms=int((time.time() - start_time) * 1000),
                )

            try:
                # Build command with maximum detection options
                args = [
                    str(binary),
                    "scan",
                    str(path),
                    "--format",
                    "json",
                    "-o",
                    str(report_path),
                    # Use ALL rules for maximum detection
                    "--rule",
                    "all",
                    # Let envdrift handle dedup deterministically
                    "--no-dedup",
                    # Set confidence level (default: low for max detection)
                    "--confidence",
                    self._confidence,
                    # Set max file size
                    "--max-file-size",
                    str(self._max_file_size_mb),
                    # Suppress progress output
                    "--quiet",
                    # Disable update checks for performance
                    "--no-update-check",
                ]

                if self._jobs:
                    args.extend(["--jobs", str(self._jobs)])

                args += [
                    # Exclude common non-secret directories for performance
                    "--exclude",
                    ".venv",
                    "--exclude",
                    "venv",
                    "--exclude",
                    "node_modules",
                    "--exclude",
                    "__pycache__",
                    "--exclude",
                    ".pytest_cache",
                    "--exclude",
                    "*.pyc",
                    "--exclude",
                    "dist",
                    "--exclude",
                    "build",
                    "--exclude",
                    ".tox",
                    "--exclude",
                    ".nox",
                    "--exclude",
                    "coverage",
                    "--exclude",
                    ".mypy_cache",
                    "--exclude",
                    ".ruff_cache",
                ]

                # Git history scanning. Kingfisher reads the history from the repository's
                # .git folder: with the folder itself excluded it read none, and a history
                # scan reported no history finding (#1047). The files in it stay unscanned.
                if include_git_history:
                    args.extend(["--git-history", "full", "--exclude", "**/.git/**"])
                else:
                    args.extend(["--git-history", "none", "--exclude", ".git"])

                # Secret validation
                if not self._validate_secrets:
                    args.append("--no-validate")

                # Binary file scanning
                if not self._scan_binary_files:
                    args.append("--no-binary")

                # Archive extraction
                if not self._extract_archives:
                    args.append("--no-extract-archives")

                # Custom entropy threshold
                if self._min_entropy is not None:
                    args.extend(["--min-entropy", str(self._min_entropy)])

                # Run scan
                # Note: Kingfisher uses exit code 200 for "findings detected", and 205 when
                # its validation found one of them live
                result = run_tool(
                    args,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=600,  # 10 minute timeout for thorough scanning
                    # Its git reads the scanned repository, not a git hook's (#915).
                    env=without_git_location(),
                )

                # Exit codes: 0 = no findings, 200 = findings detected, 205 = findings of
                # which validation found at least one live, others = error. 205 was taken
                # for an error, so a scan that found a live credential reported no finding.
                if result.returncode not in (0, 200, 205):
                    error_msg = (
                        result.stderr.strip() if result.stderr else f"Exit code {result.returncode}"
                    )
                    return ScanResult(
                        scanner_name=self.name,
                        findings=all_findings,
                        error=_and(f"Kingfisher error: {error_msg}", unscanned),
                        duration_ms=int((time.time() - start_time) * 1000),
                    )

                findings_list = _load_findings(report_path)
                if findings_list is None:
                    return ScanResult(
                        scanner_name=self.name,
                        findings=all_findings,
                        error=_and(
                            f"Kingfisher wrote a report for {path} that envdrift cannot parse",
                            unscanned,
                        ),
                        duration_ms=int((time.time() - start_time) * 1000),
                    )
                # Count unique files with findings
                files_with_findings = {
                    item.get("finding", {}).get("path")
                    for item in findings_list
                    if item.get("finding", {}).get("path")
                }
                total_files += len(files_with_findings)

                for item in findings_list:
                    all_findings.append(
                        parsed_finding(
                            self._parse_finding(item, path),
                            f"Kingfisher wrote a report for {path} that envdrift cannot parse",
                        )
                    )

            except subprocess.TimeoutExpired:
                return ScanResult(
                    scanner_name=self.name,
                    findings=all_findings,
                    error=_and(f"Scan timed out for {path}", unscanned),
                    duration_ms=int((time.time() - start_time) * 1000),
                )
            except Exception as e:
                return ScanResult(
                    scanner_name=self.name,
                    findings=all_findings,
                    # A report envdrift cannot parse is named as such, not as an exception.
                    error=_and(
                        str(e)
                        if isinstance(e, UnparsableReportError)
                        else f"{type(e).__name__}: {e}",
                        unscanned,
                    ),
                    duration_ms=int((time.time() - start_time) * 1000),
                )
            finally:
                # Clean up temp report file
                if report_path and report_path.exists():
                    report_path.unlink()

        return ScanResult(
            scanner_name=self.name,
            findings=all_findings,
            files_scanned=total_files,
            error="; ".join(unscanned) if unscanned else None,
            duration_ms=int((time.time() - start_time) * 1000),
        )

    def _parse_finding(self, item: dict[str, Any], base_path: Path) -> ScanFinding | None:
        """Parse a Kingfisher finding into our format.

        Args:
            item: Raw finding from Kingfisher JSON output.
            base_path: Base path for resolving relative paths.

        Returns:
            ScanFinding or None if parsing fails.
        """
        try:
            rule = item.get("rule", {})
            finding = item.get("finding", {})

            commit_sha = _commit_of(finding)
            file_path = _finding_path(finding, base_path, in_history=commit_sha is not None)

            # Get the secret snippet and redact it
            snippet = finding.get("snippet", "")
            redacted = redact_secret(snippet) if snippet else ""
            # Prefer raw secret fields if present for accurate deduplication
            raw_secret = finding.get("secret") or finding.get("match") or finding.get("value") or ""
            secret_hash = hash_secret(raw_secret) if raw_secret else ""

            # Get rule info
            rule_id = rule.get("id", "unknown")
            rule_name = rule.get("name", rule_id)

            # Map severity based on rule type. A report may carry the match only as the snippet,
            # and a Stripe test-key check anchored at the start of the value is safe on either.
            severity = _map_severity(rule_id, rule_name, str(raw_secret or snippet))

            # Get validation status - use allowlist for verified status
            is_verified = _is_live(finding.get("validation", {}))

            # Get confidence and entropy
            confidence = finding.get("confidence", "medium")
            entropy_str = finding.get("entropy")
            entropy = float(entropy_str) if entropy_str else None

            return ScanFinding(
                file_path=file_path,
                line_number=finding.get("line"),
                column_number=finding.get("column_start"),
                rule_id=f"kingfisher-{rule_id}",
                rule_description=rule_name,
                description=f"Secret detected: {rule_name} (confidence: {confidence})",
                severity=severity,
                secret_preview=redacted,
                secret_hash=secret_hash,
                commit_sha=commit_sha,
                entropy=entropy,
                verified=is_verified,
                scanner=self.name,
            )
        except Exception:
            return None

"""Talisman scanner integration with auto-installation.

Talisman is a pre-commit tool from ThoughtWorks that scans for secrets.
This module provides:
- Automatic binary download and installation
- Cross-platform support (macOS, Linux, Windows)
- JSON report parsing into ScanFinding objects
- Git history scanning support
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import stat
import subprocess  # nosec B404
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from envdrift.install_integrity import (
    DOWNLOAD_TIMEOUT_SECONDS,
    ChecksumVerificationError,
    download_file,
    verify_download,
)
from envdrift.scanner.base import (
    FindingSeverity,
    ScanFinding,
    ScannerBackend,
    ScanResult,
    exception_message,
    parsed_finding,
)
from envdrift.scanner.patterns import hash_secret, redact_secret
from envdrift.scanner.platform_utils import get_platform_info, get_venv_bin_dir
from envdrift.utils.deadline import run_tool
from envdrift.utils.git import get_git_root, has_git_head, without_git_location

if TYPE_CHECKING:
    from collections.abc import Callable


def _load_constants() -> dict:
    """Load constants from the package's constants.json."""
    constants_path = Path(__file__).parent.parent / "constants.json"
    with open(constants_path) as f:
        return json.load(f)


def _get_talisman_version() -> str:
    """Get the pinned talisman version from constants."""
    return _load_constants().get("talisman_version", "1.32.0")


def _get_talisman_download_urls() -> dict[str, str]:
    """Get download URL templates from constants."""
    return _load_constants().get("talisman_download_urls", {})


def _get_talisman_checksums_url() -> str:
    """Get the upstream checksums file URL template from constants."""
    return _load_constants().get("talisman_checksums_url", "")


# Severity mapping from talisman to our severity levels
SEVERITY_MAP: dict[str, FindingSeverity] = {
    "high": FindingSeverity.CRITICAL,
    "medium": FindingSeverity.HIGH,
    "low": FindingSeverity.MEDIUM,
}

# Talisman embeds the offending content inside the failure ``message`` rather
# than a dedicated field. Real 1.3x messages look like:
#   'Expected file to not contain base64 encoded texts such as: "<secret>"'
#   'Expected file to not contain base64 encoded texts such as: <secret>...'
#   'Potential secret pattern : <key> = "<secret>"'
# These markers anchor the start of the embedded secret so we can recover a
# preview/hash for deduplication.
_TALISMAN_SECRET_MARKERS = (
    "such as:",
    "secret pattern :",
    "secret pattern:",
)

_NO_COMMIT_ERROR_MARKERS = (
    "exit status 128",
    "bad revision",
    "unknown revision",
    "ambiguous argument 'head'",
    "does not have any commits",
)


def _friendly_execution_error(error: str, display_path: Path, check_path: Path) -> str:
    """Translate Talisman's opaque empty-repository failure when provable.

    ``check_path`` locates the Git repository (the directory the scan ran
    from); ``display_path`` is what the user asked to scan and is what the
    message names — for a file target the two differ, and naming the parent
    directory instead of the file misdirects the user (#641).
    """
    normalized = error.lower()
    if any(marker in normalized for marker in _NO_COMMIT_ERROR_MARKERS):
        git_root = get_git_root(check_path)
        if git_root is not None and not has_git_head(git_root):
            return (
                f"Talisman cannot scan {display_path}: the Git repository has no commits. "
                "Create an initial commit, then run the scan again."
            )
    return error


def _execution_error(result: subprocess.CompletedProcess[str], path: Path, work_dir: Path) -> str:
    """Build a useful error from a failed Talisman subprocess."""
    raw_error = result.stderr.strip() or result.stdout.strip() or f"talisman scan failed for {path}"
    return _friendly_execution_error(raw_error, path, work_dir)


def _load_report(report_dir: Path) -> tuple[dict[str, Any] | None, bool]:
    """The report talisman wrote in ``report_dir``, and whether one could not be parsed.

    Talisman versions write the report in different places
    (``talisman_reports/data/report.json`` today), and the first location that holds a
    report that parses is used. The report is ``None`` when no location holds one. A
    report is a JSON object with a ``results`` list, empty when nothing was found. Anything
    else (a partly written file, a message where the report should be, an object without
    that list) cannot be parsed; when it is the only one, the findings are unknown, not
    absent (#874). Talisman writes UTF-8 whatever the platform's encoding is (#873).
    """
    unreadable = False
    for report_file in (
        report_dir / "talisman_reports" / "data" / "report.json",
        report_dir / "report.json",
        report_dir / "talisman_report.json",
    ):
        if not report_file.exists():
            continue
        try:
            report = json.loads(report_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            report = None
        if isinstance(report, dict) and isinstance(report.get("results"), list):
            return report, False
        unreadable = True
    return None, unreadable


def _extract_secret_from_message(message: str) -> str:
    """Recover the offending secret/content from a talisman failure message.

    Talisman's ``failure_list`` items have no ``match`` field; the secret is
    embedded in the human-readable ``message``. This pulls out the text after a
    known marker, strips surrounding quotes and a trailing ``...`` truncation
    marker so the result can be redacted/hashed for dedup.

    Args:
        message: The talisman failure ``message`` string.

    Returns:
        The extracted secret/content, or an empty string if none is found.
    """
    if not message:
        return ""

    lowered = message.lower()
    for marker in _TALISMAN_SECRET_MARKERS:
        idx = lowered.find(marker)
        if idx == -1:
            continue
        candidate = message[idx + len(marker) :].strip()
        # Drop a trailing truncation ellipsis talisman adds to long content.
        candidate = re.sub(r"\.{3,}$", "", candidate).strip()
        # Unwrap surrounding quotes when talisman quotes the literal.
        if len(candidate) >= 2 and candidate[0] in "\"'" and candidate[-1] == candidate[0]:
            candidate = candidate[1:-1]
        return candidate.strip()

    return ""


class TalismanNotFoundError(Exception):
    """Talisman binary not found."""

    pass


class TalismanInstallError(Exception):
    """Failed to install talisman."""

    pass


class TalismanError(Exception):
    """Talisman command failed."""

    pass


def get_talisman_path() -> Path:
    """Get the expected path to the talisman binary.

    Returns:
        Path where talisman should be installed.
    """
    bin_dir = get_venv_bin_dir()
    binary_name = "talisman.exe" if platform.system() == "Windows" else "talisman"
    return bin_dir / binary_name


class TalismanInstaller:
    """Installer for talisman binary."""

    # Download URLs by platform - talisman uses direct binary downloads (not archives)
    DOWNLOAD_URL_TEMPLATE = (
        "https://github.com/thoughtworks/talisman/releases/download/"
        "v{version}/talisman_{os}_{arch}{ext}"
    )

    PLATFORM_MAP: ClassVar[dict[tuple[str, str], tuple[str, str, str]]] = {
        ("Darwin", "x86_64"): ("darwin", "amd64", ""),
        ("Darwin", "arm64"): ("darwin", "arm64", ""),
        ("Linux", "x86_64"): ("linux", "amd64", ""),
        ("Linux", "arm64"): ("linux", "arm64", ""),
        ("Windows", "x86_64"): ("windows", "amd64", ".exe"),
    }

    def __init__(
        self,
        version: str | None = None,
        progress_callback: Callable[[str], None] | None = None,
    ) -> None:
        """Initialize installer.

        Args:
            version: Talisman version to install. Uses pinned version if None.
            progress_callback: Optional callback for progress updates.
        """
        self.version = version or _get_talisman_version()
        self.progress = progress_callback or (lambda x: None)

    def get_download_url(self) -> str:
        """Get the platform-specific download URL.

        Returns:
            URL to download talisman for the current platform.

        Raises:
            TalismanInstallError: If platform is not supported.
        """
        system, machine = get_platform_info()
        key = (system, machine)

        if key not in self.PLATFORM_MAP:
            supported = ", ".join(f"{s}/{m}" for s, m in self.PLATFORM_MAP)
            raise TalismanInstallError(
                f"Unsupported platform: {system} {machine}. Supported: {supported}"
            )

        os_name, arch, ext = self.PLATFORM_MAP[key]

        # Check if we have custom URLs in constants
        custom_urls = _get_talisman_download_urls()
        url_key = f"{os_name}_{arch}"
        if url_key in custom_urls:
            return custom_urls[url_key].format(version=self.version)

        return self.DOWNLOAD_URL_TEMPLATE.format(
            version=self.version,
            os=os_name,
            arch=arch,
            ext=ext,
        )

    def get_checksums_url(self) -> str:
        """Get the URL of the upstream-published checksums file for this version."""
        template = _get_talisman_checksums_url()
        return template.format(version=self.version) if template else ""

    def download_binary(self, target_path: Path) -> None:
        """Download, verify, and install the talisman binary.

        Talisman releases are direct binaries, not archives. The download is
        staged next to the target, verified against the upstream checksums
        file, and only then moved onto the final path, so a tampered or
        unverifiable download never replaces a working binary (#490).

        Args:
            target_path: Where to install the talisman binary.

        Raises:
            TalismanInstallError: If download or verification fails.
        """
        url = self.get_download_url()
        self.progress(f"Downloading talisman v{self.version}...")

        # Ensure target directory exists
        target_path.parent.mkdir(parents=True, exist_ok=True)

        # Stage the download; never write directly onto the install path.
        staging_path = target_path.parent / (target_path.name + ".download")
        try:
            try:
                download_file(url, staging_path, timeout=DOWNLOAD_TIMEOUT_SECONDS)
            except Exception as e:
                raise TalismanInstallError(f"Download failed: {e}") from e

            # Verify against the published checksums before installing.
            self.progress("Verifying checksum...")
            try:
                verify_download(
                    staging_path, url.split("/")[-1], self.get_checksums_url(), "talisman"
                )
            except ChecksumVerificationError as e:
                raise TalismanInstallError(str(e)) from e

            # Make executable (Unix)
            if platform.system() != "Windows":
                staging_path.chmod(
                    staging_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
                )

            try:
                staging_path.replace(target_path)
            except OSError as e:
                raise TalismanInstallError(f"Failed to move verified binary into place: {e}") from e
        finally:
            staging_path.unlink(missing_ok=True)

        self.progress(f"Installed to {target_path}")

    def install(self, force: bool = False) -> Path:
        """Install talisman binary.

        Args:
            force: Reinstall even if already installed.

        Returns:
            Path to the installed binary.
        """
        target_path = get_talisman_path()

        if target_path.exists() and not force:
            # Verify version
            try:
                result = run_tool(
                    [str(target_path), "--version"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                if self.version in result.stdout or self.version in result.stderr:
                    self.progress(f"talisman v{self.version} already installed")
                    return target_path
            except Exception:
                pass  # Version check failed, will reinstall

        self.download_binary(target_path)
        return target_path


class TalismanScanner(ScannerBackend):
    """Talisman scanner with automatic binary installation.

    Talisman detects secrets using:
    - Pattern matching against known secret formats
    - Entropy-based detection
    - File name analysis
    - Encoded content detection (base64, hex)
    - Credit card number detection

    Example:
        scanner = TalismanScanner(auto_install=True)
        result = scanner.scan([Path(".")])
        for finding in result.findings:
            print(f"{finding.severity}: {finding.description}")
    """

    def __init__(
        self,
        auto_install: bool = True,
        version: str | None = None,
    ) -> None:
        """Initialize the talisman scanner.

        Args:
            auto_install: Automatically install talisman if not found.
            version: Specific version to use. Uses pinned version if None.
        """
        self._auto_install = auto_install
        self._version = version or _get_talisman_version()
        self._binary_path: Path | None = None

    # Scans git history when ``include_git_history`` is set (#476).
    supports_git_history = True

    @property
    def name(self) -> str:
        """Return scanner identifier."""
        return "talisman"

    @property
    def description(self) -> str:
        """Return scanner description."""
        return "Talisman secret scanner (patterns + entropy + file analysis)"

    def is_installed(self) -> bool:
        """Check if talisman is available."""
        try:
            self._find_binary()
            return True
        except TalismanNotFoundError:
            return False

    def get_version(self) -> str | None:
        """Get installed talisman version."""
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
            # Output format varies, try to extract version
            output = result.stdout.strip() or result.stderr.strip()
            if output:
                # Look for version pattern
                for part in output.split():
                    if part and part[0].isdigit():
                        return part
            return None
        except Exception:
            return None

    def _find_binary(self) -> Path:
        """Find the talisman binary, installing if necessary.

        Returns:
            Path to the talisman binary.

        Raises:
            TalismanNotFoundError: If binary cannot be found or installed.
        """
        if self._binary_path and self._binary_path.exists():
            return self._binary_path

        # Check in venv first
        venv_path = get_talisman_path()
        if venv_path.exists():
            self._binary_path = venv_path
            return venv_path

        # Check system PATH
        system_path = shutil.which("talisman")
        if system_path:
            self._binary_path = Path(system_path)
            return self._binary_path

        # Auto-install if enabled
        if self._auto_install:
            try:
                installer = TalismanInstaller(version=self._version)
                self._binary_path = installer.install()
                return self._binary_path
            except TalismanInstallError as e:
                raise TalismanNotFoundError(
                    f"talisman not found and auto-install failed: {e}"
                ) from e

        raise TalismanNotFoundError(
            "talisman not found. Install with: `brew install talisman` or enable auto_install=True"
        )

    def install(
        self,
        progress_callback: Callable[[str], None] | None = None,
    ) -> Path | None:
        """Install talisman binary.

        Args:
            progress_callback: Optional callback for progress updates.

        Returns:
            Path to the installed binary.
        """
        installer = TalismanInstaller(
            version=self._version,
            progress_callback=progress_callback,
        )
        self._binary_path = installer.install()
        return self._binary_path

    def scan(
        self,
        paths: list[Path],
        include_git_history: bool = False,
    ) -> ScanResult:
        """Scan paths for secrets using talisman.

        Args:
            paths: List of files or directories to scan.
            include_git_history: If True, scan git history as well.

        Returns:
            ScanResult containing all findings.
        """
        start_time = time.time()

        try:
            binary = self._find_binary()
        except TalismanNotFoundError as e:
            return ScanResult(
                scanner_name=self.name,
                error=exception_message(e),
                duration_ms=int((time.time() - start_time) * 1000),
            )

        all_findings: list[ScanFinding] = []
        total_files = 0

        for path in paths:
            if not path.exists():
                continue

            # Create temp directory for JSON report
            with tempfile.TemporaryDirectory() as report_dir:
                report_path = Path(report_dir)

                try:
                    # Build command
                    # Talisman --scan scans the directory and outputs to report directory
                    args = [
                        str(binary),
                        "--scan",
                        "--reportDirectory",
                        str(report_path),
                    ]

                    # If not scanning git history, use --ignoreHistory
                    if not include_git_history:
                        args.append("--ignoreHistory")

                    # Limit scan scope when a specific file is provided
                    if path.is_file():
                        args.extend(["--pattern", path.name])

                    # Run talisman from the target directory
                    work_dir = path if path.is_dir() else path.parent
                    result = run_tool(
                        args,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=300,  # 5 minute timeout
                        cwd=str(work_dir),
                        # Its git reads the repository at work_dir, not a git hook's (#915).
                        env=without_git_location(),
                    )

                    report_data, unreadable = _load_report(report_path)
                    if report_data is not None:
                        findings, files = self._parse_report(report_data, path)
                        all_findings.extend(findings)
                        total_files += files
                    elif result.returncode != 0:
                        # Check for execution errors: non-zero exit code without valid report
                        return ScanResult(
                            scanner_name=self.name,
                            findings=all_findings,
                            error=_execution_error(result, path, work_dir),
                            duration_ms=int((time.time() - start_time) * 1000),
                        )
                    elif unreadable:
                        return ScanResult(
                            scanner_name=self.name,
                            findings=all_findings,
                            error=f"talisman wrote a report for {path} that envdrift cannot parse",
                            duration_ms=int((time.time() - start_time) * 1000),
                        )

                except subprocess.TimeoutExpired:
                    return ScanResult(
                        scanner_name=self.name,
                        findings=all_findings,
                        error=f"Scan timed out for {path}",
                        duration_ms=int((time.time() - start_time) * 1000),
                    )
                except Exception as e:
                    return ScanResult(
                        scanner_name=self.name,
                        findings=all_findings,
                        error=exception_message(e),
                        duration_ms=int((time.time() - start_time) * 1000),
                    )

        return ScanResult(
            scanner_name=self.name,
            findings=all_findings,
            files_scanned=total_files,
            duration_ms=int((time.time() - start_time) * 1000),
        )

    def _parse_report(
        self, report_data: dict[str, Any], base_path: Path
    ) -> tuple[list[ScanFinding], int]:
        """Parse talisman JSON report into findings.

        Args:
            report_data: Parsed JSON report from talisman.
            base_path: Base path for resolving relative paths.

        Returns:
            Tuple of (findings list, files scanned count).
        """
        findings: list[ScanFinding] = []
        files_scanned = 0

        # Talisman report structure varies, handle different formats
        results = report_data.get("results", [])
        if not results and isinstance(report_data, list):
            results = report_data

        for result in results:
            filename = result.get("filename", "")
            if filename:
                files_scanned += 1

            file_path = Path(filename)
            if not file_path.is_absolute():
                # If base_path is a file, paths are relative to its parent directory
                if base_path.is_file():
                    file_path = base_path.parent / file_path
                else:
                    file_path = base_path / file_path

            # Parse failures/warnings in result. Real talisman reports use the
            # keys ``failure_list``/``warning_list``/``ignore_list``; older/test
            # fixtures may use ``failures``/``warnings``/``ignores``.
            unparsable = f"talisman wrote a report for {base_path} that envdrift cannot parse"
            for failure in result.get("failure_list", result.get("failures", [])):
                findings.append(parsed_finding(self._parse_failure(failure, file_path), unparsable))

            for warning in result.get("warning_list", result.get("warnings", [])):
                findings.append(
                    parsed_finding(
                        self._parse_failure(warning, file_path, is_warning=True), unparsable
                    )
                )

            # Also check for ignores that are still flagged
            for _ignore in result.get("ignore_list", result.get("ignores", [])):
                # These are acknowledged but still noted
                pass

        return findings, files_scanned

    def _parse_failure(
        self,
        failure: dict[str, Any],
        file_path: Path,
        is_warning: bool = False,
    ) -> ScanFinding | None:
        """Parse a single talisman failure into a ScanFinding.

        Args:
            failure: Failure data from talisman report.
            file_path: Path to the file with the finding.
            is_warning: If True, this is a warning not a failure.

        Returns:
            ScanFinding or None if parsing fails.
        """
        try:
            # Get the type of detection
            failure_type = failure.get("type", "unknown")
            message = failure.get("message", "Secret detected")
            severity_str = failure.get("severity", "high" if not is_warning else "medium")

            # Map severity
            severity = SEVERITY_MAP.get(severity_str.lower(), FindingSeverity.HIGH)
            if is_warning:
                severity = FindingSeverity.MEDIUM

            # Get the matched content. Real talisman ``failure_list`` items have
            # no ``match`` field — the offending secret is embedded in the
            # ``message`` — so fall back to extracting it from there.
            matched = failure.get("match") or _extract_secret_from_message(message)
            redacted = redact_secret(matched) if matched else ""
            secret_hash = hash_secret(matched) if matched else ""

            # Real reports expose related commits as a ``commits`` list; older
            # fixtures may use a singular ``commit``. Use the first commit SHA.
            commit_sha = failure.get("commit")
            if not commit_sha:
                commits = failure.get("commits") or []
                if commits:
                    commit_sha = commits[0]

            # Build rule ID from type
            rule_id = f"talisman-{failure_type.lower().replace(' ', '-')}"

            return ScanFinding(
                file_path=file_path,
                line_number=failure.get("line_number"),
                column_number=None,
                rule_id=rule_id,
                rule_description=failure_type,
                description=message,
                severity=severity,
                secret_preview=redacted,
                secret_hash=secret_hash,
                commit_sha=commit_sha,
                commit_author=failure.get("author"),
                commit_date=failure.get("date"),
                entropy=failure.get("entropy"),
                scanner=self.name,
            )
        except Exception:
            return None

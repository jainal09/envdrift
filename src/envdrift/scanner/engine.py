"""Scan engine - orchestrates multiple secret scanners.

The ScanEngine is responsible for:
- Initializing and managing scanner instances
- Running scans across multiple scanners in parallel
- Aggregating and deduplicating findings
- Handling scanner failures gracefully
"""

from __future__ import annotations

import queue
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from envdrift.config import (
    coerce_check_entropy,
    coerce_entropy_threshold,
    coerce_fail_on_severity,
    normalize_ignore_paths,
    normalize_ignore_rules,
)
from envdrift.env_files import resolve_custom_env_file
from envdrift.scanner._native_filters import _line_values, _LineValues, _outside_encrypted_values
from envdrift.scanner.base import (
    LONE_CR_LINE_SCANNERS,
    AggregatedScanResult,
    FindingSeverity,
    ScanFinding,
    ScannerBackend,
    ScanResult,
    exception_message,
    finding_lines,
)
from envdrift.scanner.finding_paths import FindingPathDisplay
from envdrift.scanner.history_files import CommittedFiles
from envdrift.scanner.ignores import IgnoreConfig, IgnoreFilter
from envdrift.scanner.native import NativeScanner, _content_is_encrypted
from envdrift.scanner.patterns import hash_secret
from envdrift.utils.deadline import ScannerDeadline, scanner_deadline
from envdrift.utils.git import without_git_location
from envdrift.utils.text import LINE_CACHE_SIZE

if TYPE_CHECKING:
    pass

import logging

logger = logging.getLogger(__name__)

# How long one scanner may run, counted from when it starts. A scanner still running then is
# reported as timed out and left behind on its daemon thread (#870).
_SCANNER_TIMEOUT_SECONDS = 600
# At most this many scanners that the engine waits for run at once, so a full selection does not
# overwhelm the machine. A scanner left behind at its time limit no longer counts (#870, #900).
_MAX_PARALLEL_SCANNERS = 4
# How often the engine wakes, while it waits for the scanners, to look for one past its time.
_POLL_SECONDS = 1.0
# How long the engine waits, once scanners have timed out, for the tools they are running to be
# killed: one wait for all those that timed out together. Each tool is killed at its deadline by
# its capped timeout, which takes moments (#900).
_TOOL_KILL_GRACE_SECONDS = 5.0


def _timed_out(scanner_name: str) -> ScanResult:
    """The result of a scanner that ran past its time limit."""
    return ScanResult(
        scanner_name=scanner_name, error=f"Scanner timed out after {_SCANNER_TIMEOUT_SECONDS}s"
    )


def _wait_for_tools(deadlines: Iterable[ScannerDeadline]) -> None:
    """Wait for the tools of the scanners that timed out together to have been killed.

    Their running tools are killed at the deadline, by their own timeouts, on the scanners'
    threads. Wait for that, one grace period for all of them: if guard exited first, the threads
    would end with it and the tools would run on (#900).
    """
    grace_ends = time.monotonic() + _TOOL_KILL_GRACE_SECONDS
    for deadline in deadlines:
        deadline.wait_for_tools(max(0.0, grace_ends - time.monotonic()))


def _place_of(display: FindingPathDisplay | None) -> Callable[[Path], Path]:
    """Where a finding path puts its file for deduplication: its real location, or as it is."""
    return display.location if display is not None else _as_reported


def _as_reported(path: Path) -> Path:
    return path


# Scanners whose columns count bytes, not characters, as their real output shows: gitleaks
# 8.30.1 puts a key after 80 "é" at column 167, not 87 (#936).
_BYTE_COLUMN_SCANNERS = frozenset({"gitleaks"})


def _check_ignore_input(names: list[str]) -> str:
    """``names`` as ``git check-ignore --stdin -z`` reads them, each as that one path."""
    return "".join(f"{_check_ignore_form(name)}\0" for name in names)


def _names_printed(names: list[str], output: str) -> set[str]:
    """The ``names`` whose ``_check_ignore_form`` git printed in ``output``.

    git prints each path as it was given.
    """
    printed = set(output.split("\0"))
    return {name for name in names if _check_ignore_form(name) in printed}


def _check_ignore_form(name: str) -> str:
    """``name`` as ``git check-ignore --stdin`` reads it as that one path.

    git reads each path on stdin as a pathspec, so a leading ``:`` was pathspec magic and the
    answer was for another file (#1016). ``./`` in front keeps it a path.
    """
    return f"./{name}" if name.startswith(":") else name


class _EncryptedFiles:
    """Where the files that findings point at hold encrypted values, each file read once.

    A finding's file is read from disk, or, for a finding a history scan made in an old commit,
    from that commit (#1014).
    """

    def __init__(self, committed: CommittedFiles) -> None:
        self._committed = committed
        self._encrypted: dict[tuple[str, str | None], bool] = {}
        # Each file's lines as the scanners that break a line at a lone \r count them, and as
        # the others do (#1049).
        self._lines: dict[tuple[str, bool], list[str]] = {}
        # Found once for a line's findings, not once for each: a long line can hold thousands.
        # Only the last LINE_CACHE_SIZE lines are kept; no cycle holds them past the filter.
        self._values: dict[tuple[str, int, str | None, bool], _LineValues] = {}

    def keeps(self, finding: ScanFinding) -> bool:
        """Whether ``finding`` points at plaintext.

        That is a file without encrypted values, a line without one, or a column outside the
        encrypted values on its line (#937). A finding in an encrypted value, one without a
        column on the line of one, or one with no line information is in ciphertext.
        """
        file_path = str(finding.file_path)
        commit = self._committed.commit_of(finding)
        if not self._is_encrypted(file_path, commit):
            return True
        if finding.line_number is None:
            return False
        return _outside_encrypted_values(
            self._values_at(file_path, finding.line_number, commit, finding.scanner),
            finding.column_number,
            in_bytes=finding.scanner in _BYTE_COLUMN_SCANNERS,
        )

    def _values_at(
        self, file_path: str, line_number: int, commit: str | None, scanner: str
    ) -> _LineValues:
        key = (file_path, line_number, commit, scanner in LONE_CR_LINE_SCANNERS)
        if key not in self._values:
            if len(self._values) >= LINE_CACHE_SIZE:
                del self._values[next(iter(self._values))]  # the oldest line
            self._values[key] = self._line_values(file_path, line_number, commit, scanner)
        return self._values[key]

    def _is_encrypted(self, file_path: str, commit: str | None) -> bool:
        key = (file_path, commit)
        if key not in self._encrypted:
            if commit is None:
                text = _text_for_markers(file_path)
            else:
                text = self._committed.text(file_path, commit)
            # Structure-aware encryption check (#348): require the dotenvx marker in value
            # position / canonical SOPS envelopes, not a bare substring (which misfired on
            # plaintext mentioning "encrypted:").
            self._encrypted[key] = text is not None and _content_is_encrypted(text)
        return self._encrypted[key]

    def _line_values(
        self, file_path: str, line_number: int, commit: str | None, scanner: str
    ) -> _LineValues:
        if commit is not None:
            return _line_values(self._committed.line(file_path, commit, line_number))
        key = (file_path, scanner in LONE_CR_LINE_SCANNERS)
        if key not in self._lines:
            self._lines[key] = _lines_of(file_path, scanner)
        lines = self._lines[key]
        return _line_values(lines[line_number - 1] if 1 <= line_number <= len(lines) else "")


def _text_for_markers(file_path: str) -> str | None:
    """The whole text of ``file_path``, to look for encryption markers in; None if unreadable.

    The whole file (#368): the dotenvx ``encrypted:`` marker is a *value* prefix that can sit
    far past the first 2KB in a combined file (cleartext config first, encrypted secrets
    after). A 2KB window misjudged such files as unencrypted and leaked their ciphertext as
    findings. This matches ``_lines_of`` and the native scanner, which both read full content.
    """
    try:
        with open(file_path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return None


def _lines_of(file_path: str, scanner: str) -> list[str]:
    """The lines of ``file_path`` as ``scanner`` counts them; none if it cannot be read.

    surrogateescape keeps each byte that is not UTF-8 in its place, so a column that a scanner
    counts in bytes can be placed exactly (#936).
    """
    try:
        # newline="": text mode would turn a lone \r into \n before the lines are counted.
        with open(file_path, encoding="utf-8", errors="surrogateescape", newline="") as f:
            return finding_lines(scanner, f.read())
    except OSError:
        return []


def _by_git_root(paths: Iterable[Path]) -> dict[Path, list[Path]]:
    """``paths`` by the root of the git work tree each is in; one in none is left out."""

    def find_git_root(path: Path) -> Path | None:
        current = path if path.is_dir() else path.parent
        for parent in [current, *current.parents]:
            if (parent / ".git").exists():
                return parent
        return None

    by_root: dict[Path, list[Path]] = {}
    for path in paths:
        root = find_git_root(path)
        if root is not None:
            by_root.setdefault(root, []).append(path)
    return by_root


def _gitignored_below(root: Path, paths: list[Path]) -> set[Path]:
    """The ``paths`` below ``root`` that git ignores, resolved; none when git cannot tell."""
    import os
    import subprocess  # nosec B404

    # Use git check-ignore to check all files at once (relative to repo root)
    rel_paths: list[str] = []
    for p in paths:
        try:
            rel_paths.append(str(p.relative_to(root)))
        except ValueError:
            # Path is outside this repo root
            continue
    if not rel_paths:
        return set()

    try:
        # Binary pipes with ``os.fsencode``/``os.fsdecode``: the finding
        # paths live in filesystem space (``os.walk``/argv surface them
        # via the fs codec with surrogateescape), so the pipe must apply
        # the exact same mapping in both directions or paths stop
        # comparing equal. A text pipe with the locale codec mis-handled
        # non-ASCII filenames (#453); a pinned-UTF-8 text pipe still
        # broke both directions — ``errors="replace"`` rewrote raw
        # non-UTF-8 filename bytes to ``?`` on stdin (git never matched
        # the .gitignore entry), and decoding git's UTF-8 output produced
        # real non-ASCII chars that no longer matched surrogate-escaped
        # finding paths under a non-UTF-8 locale (and crashed
        # ``Path.resolve()``). Binary pipes also sidestep Windows
        # text-mode ``\n`` -> ``\r\n`` translation, and ``-z`` makes git
        # read/print paths verbatim (no core.quotepath quoting). git reads a
        # path on stdin as a pathspec: the committed ``:sec/app.env`` was
        # asked about as ``sec/app.env``, and its findings were dropped when
        # ``sec/`` was ignored (#1016). git prints each path as it was given,
        # and ``root / "./:sec/app.env"`` is the file.
        result = subprocess.run(  # nosec B603, B607
            ["git", "check-ignore", "--stdin", "-z"],
            input=b"\0".join(os.fsencode(_check_ignore_form(p)) for p in rel_paths) + b"\0",
            capture_output=True,
            timeout=30,
            cwd=str(root),
            # check-ignore takes "tracked" from the index of root's repository, not a
            # git hook's (#915).
            env=without_git_location(),
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError) as e:
        logger.warning(f"Could not check gitignore status: {e}")
        return set()
    if result.returncode not in (0, 1):
        logger.warning(
            "git check-ignore failed in %s (code %s): %s",
            root,
            result.returncode,
            result.stderr.decode("utf-8", "replace").strip()[:200],
        )
        return set()
    return {(root / os.fsdecode(rel)).resolve() for rel in result.stdout.split(b"\0") if rel}


@dataclass
class GuardConfig:
    """Configuration for the guard command and scan engine.

    Attributes:
        use_native: Enable the native scanner (always recommended).
        use_gitleaks: Enable gitleaks scanner (if available).
        use_trufflehog: Enable trufflehog scanner (if available).
        use_detect_secrets: Enable detect-secrets scanner - the "final boss".
        use_kingfisher: Enable Kingfisher scanner (Betterleaks and Veles rules, validation).
        use_git_secrets: Enable git-secrets scanner (AWS credential detection).
        use_talisman: Enable Talisman scanner (ThoughtWorks secret scanner).
        use_trivy: Enable Trivy scanner (Aqua Security comprehensive scanner).
        use_infisical: Enable Infisical scanner (140+ secret types).
        auto_install: Auto-install missing external scanners.
        include_git_history: Scan git history for secrets.
        check_entropy: Tri-state entropy knob — None (unset) scans env files
            only (default), True scans all files, False disables entropy
            detection entirely, env files included (#478).
        entropy_threshold: Minimum entropy to flag as potential secret.
        skip_clear_files: Skip .clear files from scanning entirely.
        skip_encrypted_files: Skip findings from files with dotenvx/SOPS encryption markers.
        skip_duplicate: Show only unique findings by secret value (ignore scanner source).
        skip_gitignored: Skip findings from files that are in .gitignore.
        ignore_paths: Glob patterns for paths to ignore.
        ignore_rules: Rule ID -> list of path patterns where that rule is ignored.
        fail_on_severity: Minimum severity to cause non-zero exit.
        allowed_clear_files: Files that are intentionally unencrypted (from partial_encryption config).
        combined_files: Combined files from partial_encryption config (secret + clear merged).
        mapped_env_files: Custom env files from vault.sync mappings.
        explicit_scanners: Names of scanners the caller EXPLICITLY requested
            (CLI flag or a ``scanners`` list written in the config), as opposed
            to scanners active only via the built-in default set. An explicit
            scanner whose binary is unavailable with auto-install disabled is
            retained fail-closed (recorded error, scan incomplete, exit 5); a
            default-set one is skipped with a visible warning and a truthful
            skip record instead of failing the run (#641).
    """

    use_native: bool = True
    use_gitleaks: bool = True
    use_trufflehog: bool = False
    use_detect_secrets: bool = False
    use_kingfisher: bool = False
    use_git_secrets: bool = False
    use_talisman: bool = False
    use_trivy: bool = False
    use_infisical: bool = False
    auto_install: bool = True
    include_git_history: bool = False
    check_entropy: bool | None = None  # None = entropy on env files only (default)
    entropy_threshold: float = 4.5
    skip_clear_files: bool = False
    skip_encrypted_files: bool = True  # Default True - skip findings from encrypted files
    skip_duplicate: bool = False
    skip_gitignored: bool = False  # Optional: skip findings from gitignored files
    ignore_paths: list[str] = field(default_factory=list)
    ignore_rules: dict[str, list[str]] = field(default_factory=dict)
    fail_on_severity: FindingSeverity = FindingSeverity.HIGH
    allowed_clear_files: list[str] = field(default_factory=list)
    combined_files: list[str] = field(
        default_factory=list
    )  # Combined files from partial_encryption
    mapped_env_files: list[str] = field(default_factory=list)
    explicit_scanners: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, config: dict) -> GuardConfig:
        """
        Construct a GuardConfig from a parsed configuration dictionary (for example, from envdrift.toml).

        Parses the "guard" section to enable scanner flags, normalization of the "scanners" entry (accepts a string or list; defaults to ["native", "gitleaks"]), and reads other guard settings such as auto_install, include_history, entropy checks, ignore paths/rules, and skip_clear_files. Interprets "fail_on_severity" case-insensitively, raising ValueError on non-string values and falling back to FindingSeverity.HIGH on unknown severity names.

        Also reads partial-encryption awareness fields so SDK callers get the same
        false-positive/false-negative protection as the CLI: ``allowed_clear_files``
        and ``combined_files`` are pulled from ``partial_encryption.environments``,
        and ``mapped_env_files`` from ``vault.sync.mappings`` (resolved relative to
        each mapping's ``folder_path``, mirroring the CLI construction).

        Parameters:
            config (dict): Configuration dictionary that may contain a "guard" mapping.

        Returns:
            GuardConfig: A GuardConfig populated from the provided dictionary.
        """
        guard_config = config.get("guard", {})

        # Parse scanners list. A ``scanners`` key written by the caller is an
        # explicit selection (those scanners fail closed when unavailable);
        # the fallback default set is not (#641).
        scanners_configured = "scanners" in guard_config
        scanners = guard_config.get("scanners", ["native", "gitleaks"])
        if isinstance(scanners, str):
            scanners = [scanners]

        # Parse severity. A non-string raises a clean ValueError like the
        # other knobs (it used to escape as AttributeError on .lower(), #478);
        # an invalid severity *name* keeps the documented fallback to HIGH.
        fail_on = coerce_fail_on_severity(guard_config.get("fail_on_severity", "high"))
        try:
            fail_severity = FindingSeverity(fail_on.lower())
        except ValueError:
            fail_severity = FindingSeverity.HIGH

        allowed_clear_files, combined_files, mapped_env_files = cls._partial_encryption_files(
            config
        )

        return cls(
            use_native="native" in scanners,
            use_gitleaks="gitleaks" in scanners,
            use_trufflehog="trufflehog" in scanners,
            use_detect_secrets="detect-secrets" in scanners,
            use_kingfisher="kingfisher" in scanners,
            use_git_secrets="git-secrets" in scanners,
            use_talisman="talisman" in scanners,
            use_trivy="trivy" in scanners,
            use_infisical="infisical" in scanners,
            auto_install=guard_config.get("auto_install", True),
            include_git_history=guard_config.get("include_history", False),
            # Same wrong-shape validation as the CLI config layer, so SDK
            # callers get a clean ValueError here instead of a scanner crash
            # mid-scan (#478).
            check_entropy=coerce_check_entropy(guard_config.get("check_entropy")),
            entropy_threshold=coerce_entropy_threshold(guard_config.get("entropy_threshold", 4.5)),
            skip_clear_files=guard_config.get("skip_clear_files", False),
            skip_encrypted_files=guard_config.get("skip_encrypted_files", True),
            skip_duplicate=guard_config.get("skip_duplicate", False),
            skip_gitignored=guard_config.get("skip_gitignored", False),
            ignore_paths=normalize_ignore_paths(guard_config.get("ignore_paths")),
            ignore_rules=normalize_ignore_rules(guard_config.get("ignore_rules")),
            fail_on_severity=fail_severity,
            allowed_clear_files=allowed_clear_files,
            combined_files=combined_files,
            mapped_env_files=mapped_env_files,
            explicit_scanners=list(scanners) if scanners_configured else [],
        )

    @staticmethod
    def _partial_encryption_files(
        config: dict,
    ) -> tuple[list[str], list[str], list[str]]:
        """Extract partial-encryption-aware file lists from a raw config dict.

        Mirrors the CLI construction in ``cli_commands/guard.py`` so SDK callers
        that build a config via :meth:`from_dict` keep the same awareness of
        intentionally-unencrypted ``.clear`` files, combined files, and custom
        mapped env files.

        Returns:
            A tuple of ``(allowed_clear_files, combined_files, mapped_env_files)``.
        """
        allowed_clear_files: list[str] = []
        combined_files: list[str] = []
        mapped_env_files: list[str] = []

        partial = config.get("partial_encryption", {})
        if partial.get("enabled", False):
            for env in partial.get("environments", []):
                # Skip malformed entries (None/str/list) so a bad SDK config is
                # ignored rather than crashing this pure constructor.
                if not isinstance(env, dict):
                    continue
                clear_file = env.get("clear_file")
                if clear_file:
                    allowed_clear_files.append(clear_file)
                combined_file = env.get("combined_file")
                if combined_file:
                    combined_files.append(combined_file)

        mappings = config.get("vault", {}).get("sync", {}).get("mappings", [])
        for mapping in mappings:
            if not isinstance(mapping, dict):
                continue
            env_file = mapping.get("env_file")
            folder_path = mapping.get("folder_path")
            if not env_file or not folder_path:
                continue
            try:
                resolved = resolve_custom_env_file(Path(folder_path), env_file).resolve()
            except (TypeError, ValueError):
                # Invalid env_file (escapes folder_path); skip rather than crash.
                # The CLI surfaces this as an error, but from_dict is a pure
                # constructor for SDK callers and must not raise here.
                continue
            mapped_env_files.append(str(resolved))

        return allowed_clear_files, combined_files, mapped_env_files


class ScanEngine:
    """Orchestrates multiple secret scanners.

    The engine manages scanner lifecycle, runs scans in parallel,
    and aggregates results from all scanners.

    Example:
        config = GuardConfig(use_native=True, use_gitleaks=False)
        engine = ScanEngine(config)
        result = engine.scan([Path(".")])
        print(f"Found {len(result.unique_findings)} issues")
    """

    # Config/build/lock files where only NOISY findings are ignored across all
    # scanners. These files contain "secret"/"token" keywords and high-entropy
    # integrity hashes that false-positive keyword/entropy rules — but they are
    # also real leak vectors (e.g. a private-index URL token in pyproject.toml),
    # so the suppression is scoped to noisy rule ids (see ignores.is_noisy_rule)
    # instead of unconditionally dropping every finding (#477). A
    # distinctive-prefix CRITICAL token (ghp_, AKIA, ...) in any of these files
    # still surfaces, from every scanner.
    DEFAULT_GLOBAL_IGNORE_PATHS = [
        "envdrift.toml",
        "pyproject.toml",
        "mkdocs.yml",
        "mkdocs.yaml",
        "*.lock",
        "*.sum",
        "*-lock.json",
        "*.lock.json",
        "package-lock.json",
        "yarn.lock",
        "poetry.lock",
    ]

    def __init__(self, config: GuardConfig | None = None) -> None:
        """Initialize the scan engine.

        Args:
            config: Configuration for scanners. Uses defaults if None.
        """
        self.config = config or GuardConfig()
        self.scanners: list[ScannerBackend] = []
        # Skip records for default-set scanners whose binary is unavailable
        # with auto-install disabled: they must stay visible in every output
        # mode without failing the run the way an explicit selection does
        # (#641). Included in every AggregatedScanResult this engine produces.
        self.skipped_results: list[ScanResult] = []
        self._explicit_scanner_names = frozenset(self.config.explicit_scanners)

        # Initialize centralized ignore filter for post-scan filtering.
        # User-configured ignore_paths suppress everything (explicit opt-out);
        # the built-in config/lock-file defaults are scoped to noisy
        # keyword/entropy rules only, so they can never swallow a
        # high-confidence distinctive-prefix finding (#477).
        # Wrong-shaped ignore config raises a clean ValueError HERE, at engine
        # construction, instead of an uncaught TypeError mid-scan on the first
        # run that has findings (#478). The CLI/config layer already validates,
        # so this guards direct SDK construction of GuardConfig.
        ignore_config = IgnoreConfig(
            ignore_paths=normalize_ignore_paths(self.config.ignore_paths),
            ignore_rules=normalize_ignore_rules(self.config.ignore_rules),
            noisy_rule_paths=list(self.DEFAULT_GLOBAL_IGNORE_PATHS),
        )
        self._ignore_filter = IgnoreFilter(ignore_config)

        self._initialize_scanners()

    def _run_scanner(
        self, scanner: ScannerBackend, paths: list[Path], include_git_history: bool
    ) -> ScanResult:
        """Run a single scanner (for parallel execution).

        Args:
            scanner: The scanner to run.
            paths: Paths to scan.
            include_git_history: Whether to include git history.

        Returns:
            ScanResult from the scanner.
        """
        try:
            return scanner.scan(
                paths=paths,
                include_git_history=include_git_history,
            )
        except Exception as e:
            return ScanResult(
                scanner_name=scanner.name,
                error=exception_message(e),
            )

    def _start_scanner(
        self,
        index: int,
        paths: list[Path],
        finished: queue.SimpleQueue[tuple[int, ScanResult]],
        deadline: ScannerDeadline,
    ) -> None:
        """Run ``self.scanners[index]`` on a new daemon thread, until ``deadline`` at most.

        The thread puts ``(index, result)`` on ``finished``. A daemon thread, not a
        ``ThreadPoolExecutor`` worker: a scanner that never returns is abandoned when its time is
        up, and the interpreter joins every pool worker at exit, so such a worker would hang the
        process after ``scan()`` had returned (#870). The tools the scanner runs are held to
        ``deadline`` (#900): one still running then is killed, and none starts after it. So a
        scanner that is done only after its deadline reports a timeout, as what it found may be
        incomplete.
        """
        scanner = self.scanners[index]
        include_git_history = self.config.include_git_history

        def run() -> None:
            try:
                with scanner_deadline(deadline):
                    scan_result = self._run_scanner(scanner, paths, include_git_history)
            except BaseException as e:
                # Always deliver a result: without one, scan() would wait out the whole time
                # limit for a scanner that has already ended.
                scan_result = ScanResult(
                    scanner_name=scanner.name, error=f"Scanner failed: {exception_message(e)}"
                )
            if deadline.passed():
                scan_result = _timed_out(scanner.name)
            finished.put((index, scan_result))

        threading.Thread(target=run, name=f"envdrift-scanner-{scanner.name}", daemon=True).start()

    @staticmethod
    def _delivered(
        finished: queue.SimpleQueue[tuple[int, ScanResult]],
    ) -> Iterator[tuple[int, ScanResult]]:
        """Yield the results on ``finished``, waiting up to ``_POLL_SECONDS`` for the first.

        Each later result is taken when the caller asks for it, so one delivered while the
        caller handles another is yielded too, before the caller goes on to check the time
        limits: a scanner whose result is in is never reported as timed out, unless it was done
        only after its deadline and reports so itself.
        """
        try:
            yield finished.get(timeout=_POLL_SECONDS)
            while True:
                yield finished.get_nowait()
        except queue.Empty:
            return

    def _run_scanners(
        self,
        paths: list[Path],
        on_scanner_complete: Callable[[str, int, int, ScanResult | None], None] | None,
    ) -> list[ScanResult]:
        """Run every scanner, at most ``_MAX_PARALLEL_SCANNERS`` at once, and return the results.

        Each scanner runs on its own daemon thread and has ``_SCANNER_TIMEOUT_SECONDS`` from when
        it starts, not from when it was queued behind other scanners. One still running then is
        recorded as timed out, an error that fails the run, and is abandoned: a thread cannot be
        stopped, so nothing waits for it, neither this method nor the exit of the process; a
        result it delivers later is dropped, and its place goes to the next scanner (#870). Its
        tools are killed at its deadline, and this method waits for them to have been before it
        goes on, so that none outlives guard (#900). ``on_scanner_complete`` is called on this
        thread as each scanner finishes or times out.
        """
        total = len(self.scanners)
        finished: queue.SimpleQueue[tuple[int, ScanResult]] = queue.SimpleQueue()
        queued = deque(range(total))
        running: dict[int, ScannerDeadline] = {}  # the deadlines of the scanners running now
        results: list[ScanResult] = []

        def record(index: int, scan_result: ScanResult) -> None:
            del running[index]
            results.append(scan_result)
            if on_scanner_complete:
                on_scanner_complete(self.scanners[index].name, len(results), total, scan_result)

        while queued or running:
            # A monotonic clock: setting the system time neither ends nor extends a run. The
            # scanners started together share a deadline, so they time out together and their
            # tools get one grace period, however long each scanner's thread takes to start.
            ends = time.monotonic() + _SCANNER_TIMEOUT_SECONDS
            while queued and len(running) < _MAX_PARALLEL_SCANNERS:
                index = queued.popleft()
                running[index] = ScannerDeadline(ends)
                self._start_scanner(index, paths, finished, running[index])

            for index, scan_result in self._delivered(finished):
                if index in running:  # not a scanner that has timed out already
                    record(index, scan_result)

            expired: list[ScannerDeadline] = []
            for index, deadline in list(running.items()):
                if deadline.passed():
                    record(index, _timed_out(self.scanners[index].name))
                    expired.append(deadline)
            _wait_for_tools(expired)

        return results

    def _retain_scanner(self, scanner: ScannerBackend) -> None:
        """Retain an external scanner, or record a skip when it cannot run.

        Explicitly-requested scanners (``config.explicit_scanners``) are always
        retained: with the binary unavailable and auto-install disabled the
        scan records their failure and the run exits 5 (scan incomplete), never
        the all-clear 0. A scanner active only via the DEFAULT set is skipped
        instead — with a warning and a truthful skip record — so a missing
        optional binary cannot fail a run the user never asked it to gate
        (#641).
        """
        if (
            self.config.auto_install
            or scanner.name in self._explicit_scanner_names
            or scanner.is_installed()
        ):
            self.scanners.append(scanner)
            return
        reason = (
            f"{scanner.name} is not installed and auto-install is disabled; "
            "skipping this default-selection scanner. Install it or select it "
            "explicitly to make the missing binary a blocking scan error."
        )
        logger.warning(reason)
        self.skipped_results.append(ScanResult(scanner_name=scanner.name, skip_reason=reason))

    def _initialize_scanners(self) -> None:
        """Initialize scanner instances based on configuration."""
        # Native scanner (always available)
        if self.config.use_native:
            self.scanners.append(
                NativeScanner(
                    check_entropy=self.config.check_entropy,
                    entropy_threshold=self.config.entropy_threshold,
                    # Normalized as for the ignore filter: a bare string would
                    # become one pattern per character, and "*" skips every file.
                    additional_ignore_patterns=normalize_ignore_paths(self.config.ignore_paths),
                    allowed_clear_files=self.config.allowed_clear_files,
                    skip_clear_files=self.config.skip_clear_files,
                    mapped_env_files=self.config.mapped_env_files,
                )
            )

        # Gitleaks scanner (Phase 2)
        if self.config.use_gitleaks:
            try:
                from envdrift.scanner.gitleaks import GitleaksScanner

                scanner = GitleaksScanner(auto_install=self.config.auto_install)
                self._retain_scanner(scanner)
            except ImportError:
                pass  # Gitleaks not yet implemented

        # Trufflehog scanner (Phase 3)
        if self.config.use_trufflehog:
            try:
                from envdrift.scanner.trufflehog import TrufflehogScanner

                scanner = TrufflehogScanner(auto_install=self.config.auto_install)
                self._retain_scanner(scanner)
            except ImportError:
                pass  # Trufflehog not yet implemented

        # Detect-secrets scanner - the "final boss"
        if self.config.use_detect_secrets:
            try:
                from envdrift.scanner.detect_secrets import DetectSecretsScanner

                scanner = DetectSecretsScanner(auto_install=self.config.auto_install)
                self._retain_scanner(scanner)
            except ImportError:
                pass  # detect-secrets not yet implemented

        # Kingfisher scanner - Betterleaks and Veles rules, validation
        if self.config.use_kingfisher:
            try:
                from envdrift.scanner.kingfisher import KingfisherScanner

                scanner = KingfisherScanner(
                    auto_install=self.config.auto_install,
                    validate_secrets=True,
                    confidence="low",  # Maximum detection
                    scan_binary_files=True,
                    extract_archives=True,
                    jobs=1,  # deterministic results over speed
                )
                self._retain_scanner(scanner)
            except ImportError:
                logger.debug("Kingfisher scanner not available - module not found")

        # git-secrets scanner - AWS credential detection + pre-commit hooks
        if self.config.use_git_secrets:
            try:
                from envdrift.scanner.git_secrets import GitSecretsScanner

                scanner = GitSecretsScanner(
                    auto_install=self.config.auto_install,
                    register_aws=True,  # Register AWS patterns by default
                )
                self._retain_scanner(scanner)
            except ImportError:
                logger.debug("git-secrets scanner not available - module not found")

        # Talisman scanner - ThoughtWorks secret scanner
        if self.config.use_talisman:
            try:
                from envdrift.scanner.talisman import TalismanScanner

                scanner = TalismanScanner(auto_install=self.config.auto_install)
                self._retain_scanner(scanner)
            except ImportError:
                logger.debug("Talisman scanner not available - module not found")

        # Trivy scanner - Aqua Security comprehensive scanner
        if self.config.use_trivy:
            try:
                from envdrift.scanner.trivy import TrivyScanner

                scanner = TrivyScanner(auto_install=self.config.auto_install)
                self._retain_scanner(scanner)
            except ImportError:
                logger.debug("Trivy scanner not available - module not found")

        # Infisical scanner - 140+ secret types
        if self.config.use_infisical:
            try:
                from envdrift.scanner.infisical import InfisicalScanner

                scanner = InfisicalScanner(auto_install=self.config.auto_install)
                self._retain_scanner(scanner)
            except ImportError:
                logger.debug("Infisical scanner not available - module not found")

    def _warn_if_history_unsupported(self) -> None:
        """Warn when a history request cannot be satisfied by any active scanner.

        A history request no active scanner can satisfy must not masquerade as
        coverage: warn so SDK callers see the gap. The guard CLI refuses the
        combination outright before reaching this point (#476).
        """
        if self.config.include_git_history and not any(
            s.supports_git_history for s in self.scanners
        ):
            logger.warning(
                "include_git_history requested but no active scanner supports git "
                "history; git history will NOT be scanned"
            )

    def scan(
        self,
        paths: list[Path],
        on_scanner_complete: Callable[[str, int, int, ScanResult | None], None] | None = None,
        aliases: Mapping[Path, Path] | None = None,
    ) -> AggregatedScanResult:
        """
        Run all configured scanners against the given file system paths, aggregate their findings, and apply deduplication and centralized filtering.

        Parameters:
            paths (list[Path]): Files or directories to scan.
            on_scanner_complete: Optional callback called when each scanner completes.
                                 Signature: (scanner_name: str, completed: int, total: int, result: ScanResult) -> None
            aliases: Maps a directory of copies, resolved, to the absolute directory they
                     copy (``guard --staged`` scans copies of the staged files in a temporary
                     directory laid out like the repository). Path-based ignores match the
                     names of the file a copy stands for, not of the copy.

        Returns:
            AggregatedScanResult: Aggregated scan outcome containing:
                - results: list of per-scanner ScanResult objects (including errors; a scanner
                  still running ``_SCANNER_TIMEOUT_SECONDS`` after it started is an error).
                - total_findings: total number of findings collected before deduplication/filtering.
                - unique_findings: deduplicated and filtered list of ScanFinding objects.
                - scanners_used: list of scanner names that were executed.
                - total_duration_ms: total scan duration in milliseconds.
        """
        start_time = time.time()
        # Skip records ride along in ``results`` so every output mode sees a
        # default-set scanner that was skipped for a missing binary (#641).
        results: list[ScanResult] = list(self.skipped_results)

        # Early return if no scanners configured
        if not self.scanners:
            return AggregatedScanResult(
                results=results,
                total_findings=0,
                unique_findings=[],
                scanners_used=[],
                total_duration_ms=int((time.time() - start_time) * 1000),
            )

        self._warn_if_history_unsupported()

        # Run the scanners in parallel. A scanner past its time limit is reported as failed
        # and left behind; it cannot hold up this scan or the exit of the process (#870).
        results.extend(self._run_scanners(paths, on_scanner_complete))

        # Collect all findings (sort results by scanner name for deterministic order)
        results.sort(key=lambda r: r.scanner_name)
        all_findings: list[ScanFinding] = []
        for result in results:
            all_findings.extend(result.findings)
            logger.debug(f"Scanner {result.scanner_name}: {len(result.findings)} findings")

        # Apply centralized filtering BEFORE deduplication so ignored/filtered findings
        # do not suppress valid findings from other locations.
        filtered_findings: list[ScanFinding] = list(all_findings)

        # Filter out .clear file findings if skip_clear_files is enabled
        # This applies centrally to ALL scanners (gitleaks, trufflehog, git-secrets, etc.)
        if self.config.skip_clear_files:
            filtered_findings = self._filter_clear_files(filtered_findings)

        # A history finding is judged by its file in the commit it was found in, not by
        # today's file: that line may now hold an encrypted value or an ignore comment (#1014).
        # The commit is read from the repository each scanned path is in, as the scanners did.
        committed = CommittedFiles(history=self.config.include_git_history, scanned=paths)

        # Filter out findings from encrypted files (dotenvx/SOPS markers)
        # Encrypted files contain ciphertext that triggers false positives
        if self.config.skip_encrypted_files:
            filtered_findings = self._filter_encrypted_files(filtered_findings, committed)

        # Filter out dotenvx public keys (EC keys starting with 02/03)
        # These are meant to be public and should not be flagged as secrets
        filtered_findings = self._filter_public_keys(filtered_findings)

        # Filter out findings from gitignored files if enabled
        # Uses git check-ignore for reliable detection
        if self.config.skip_gitignored:
            filtered_findings = self._filter_gitignored_files(filtered_findings, committed)

        # One display form per file (#855). Scanners report a file the way
        # their scan path gave it (native resolves a directory, gitleaks and
        # Infisical keep guard's form). The filters read each file by the path
        # its scanner reported; dedup and every output below see one form,
        # relative to the cwd when the file is under it.
        display = FindingPathDisplay(paths, aliases=aliases)

        # Apply centralized ignore filter (inline comments + TOML config rules)
        # This works across ALL scanners (native, gitleaks, trufflehog, etc.).
        # Relative path patterns match a file under the cwd by its names below
        # the cwd, the shown one included, so they give one verdict for such
        # a file whichever scanner reported it and however the scan path was
        # spelled, and never match through the directories above the cwd
        # (#859). Absolute patterns match its absolute names.
        filtered_findings = self._ignore_filter.filter(
            filtered_findings, display.forms, committed=committed
        )

        filtered_findings = display.findings(filtered_findings)
        results = [
            replace(result, findings=display.findings(result.findings)) for result in results
        ]

        # Deduplicate findings (after filtering for deterministic, correct results)
        unique_findings = self._deduplicate(filtered_findings, display)

        total_duration = int((time.time() - start_time) * 1000)

        return AggregatedScanResult(
            results=results,
            total_findings=len(all_findings),
            unique_findings=unique_findings,
            scanners_used=[s.name for s in self.scanners],
            total_duration_ms=total_duration,
        )

    def _deduplicate(
        self, findings: list[ScanFinding], display: FindingPathDisplay | None = None
    ) -> list[ScanFinding]:
        """Remove duplicate findings, keeping the highest severity.

        By default, duplicates are identified by file, line number, rule ID,
        and the secret's hash (when present). With ``display``, the file is the place
        it really is, not the name it was reported under, so a directory scanned both
        directly and through a symlink to it reports each secret once (#861); the name
        kept is the real one when the findings otherwise tie. Including the hash means two
        *distinct* secrets that match the same rule on the same line (e.g. two
        AWS keys on one ``.env`` line, #348) are both reported, while the same
        secret matched by the same rule at one location still collapses to one
        finding. Because the rule ID is part of the key and each scanner
        namespaces its rule IDs, the *same* secret flagged by two *different*
        scanners keeps two findings on this default path; cross-scanner
        same-secret collapse happens only under ``skip_duplicate`` (which keys on
        the secret hash alone). Findings without a secret value (policy findings)
        fall back to the location-only key so they continue to deduplicate by
        location.
        When skip_duplicate is enabled, duplicates are identified by secret value only,
        showing each unique secret only once regardless of where/how it was found.

        When duplicates are found:
        - Keep the one with highest severity
        - Prefer verified findings over unverified

        Args:
            findings: List of all findings from all scanners.
            display: Gives the real location and the real name of a finding path. Without it
                a file is its reported name.

        Returns:
            Deduplicated list sorted by severity (highest first).
        """
        place = _place_of(display)
        seen: dict[tuple, ScanFinding] = {}
        for finding in findings:
            key = self._dedup_key(finding, place(finding.file_path))
            existing = seen.get(key)
            if existing is None or self._should_replace(finding, existing, display):
                seen[key] = finding

        survivors = list(seen.values())
        if not self.config.skip_duplicate:
            survivors = self._drop_hashless_duplicates(survivors, place)

        # Sort by severity (highest first), then by file path
        return sorted(
            survivors,
            key=lambda f: (f.severity, str(f.file_path), f.line_number or 0),
            reverse=True,
        )

    def _dedup_key(self, finding: ScanFinding, place: Path) -> tuple:
        """Build the dedup key for ``finding``, which sits at ``place``, under the active config.

        ``skip_duplicate``: key on the secret value only -- the secret hash when
        present (accurate), else the preview (may collide), else the location for
        policy findings with no secret value. This is the only mode that collapses
        the same secret across scanners.

        Default: ``(file, line, rule, secret_hash)``. Two distinct secrets matching
        the same rule on one line have different hashes, so both survive (#348);
        the same secret matched by the same rule at one location shares a hash and
        collapses. Rule IDs are scanner-namespaced (e.g. ``gitleaks-...`` vs native
        bare ids), so the same secret found by two different scanners has different
        rule IDs and is *not* collapsed here. Policy findings carry no secret_hash
        and keep the historical location-only key.
        """
        if self.config.skip_duplicate:
            if finding.secret_hash:
                return (finding.secret_hash,)
            if finding.secret_preview:
                return (finding.secret_preview,)
            return (place, finding.line_number, finding.rule_id)
        return (
            place,
            finding.line_number,
            finding.rule_id,
            finding.secret_hash or None,
        )

    @staticmethod
    def _tie_key(finding: ScanFinding, display: FindingPathDisplay | None = None) -> tuple:
        """Deterministic tie-breaker for otherwise-equal duplicate findings.

        A name that is where its file really is comes before one reached through a symlink.
        """
        by_link = display is not None and not display.is_real_name(finding.file_path)
        return (
            by_link,
            str(finding.file_path),
            finding.line_number or 0,
            finding.rule_id,
            finding.scanner,
        )

    @classmethod
    def _should_replace(
        cls,
        finding: ScanFinding,
        existing: ScanFinding,
        display: FindingPathDisplay | None = None,
    ) -> bool:
        """Whether ``finding`` should replace ``existing`` at the same dedup key.

        Preference order, most significant first: higher severity, then verified
        over unverified, then a real ``secret_hash`` over none, then a stable
        tie-break so dedup is deterministic across runs.
        """
        if finding.severity != existing.severity:
            return finding.severity > existing.severity
        if finding.verified != existing.verified:
            return finding.verified
        if bool(finding.secret_hash) != bool(existing.secret_hash):
            return bool(finding.secret_hash)
        return cls._tie_key(finding, display) < cls._tie_key(existing, display)

    @staticmethod
    def _drop_hashless_duplicates(
        survivors: list[ScanFinding], place: Callable[[Path], Path]
    ) -> list[ScanFinding]:
        """Drop hashless findings that merely duplicate a co-located hashed one.

        A hashless finding (no extractable secret value) at the same
        ``(file, line, rule)`` as one or more hashed findings is the less
        precise duplicate of a hashed one -- drop it so we keep the hashed
        finding(s). This preserves "prefer the hashed finding" for the
        one-secret case without merging *distinct* hashed secrets that
        legitimately share a line (#348), since those each keep their own
        hashed key.

        A hashless finding is kept when it carries *higher* severity than every
        co-located hashed finding, so pruning never lowers the severity reported
        at a location (the hashed finding is more precise, but the hashless one
        may flag a more serious problem -- keep both rather than lose signal).
        """
        # Highest severity among hashed findings at each (file, line, rule).
        hashed_max_severity: dict[tuple, FindingSeverity] = {}
        for f in survivors:
            if not f.secret_hash:
                continue
            loc = (place(f.file_path), f.line_number, f.rule_id)
            current = hashed_max_severity.get(loc)
            if current is None or f.severity > current:
                hashed_max_severity[loc] = f.severity

        kept: list[ScanFinding] = []
        for f in survivors:
            if f.secret_hash:
                kept.append(f)
                continue
            co_located = hashed_max_severity.get((place(f.file_path), f.line_number, f.rule_id))
            if co_located is None or f.severity > co_located:
                kept.append(f)
        return kept

    def get_scanner_info(self) -> list[dict]:
        """Get information about configured scanners.

        Returns:
            List of scanner info dictionaries.
        """
        return [
            {
                "name": s.name,
                "description": s.description,
                "installed": s.is_installed(),
                "version": s.get_version(),
            }
            for s in self.scanners
        ]

    def _filter_clear_files(self, findings: list[ScanFinding]) -> list[ScanFinding]:
        """Filter out findings from .clear files.

        .clear files are used by partial encryption to store non-sensitive
        configuration values. When skip_clear_files is enabled, all findings
        from these files should be excluded.

        This applies centrally to ALL scanners (native, gitleaks, trufflehog,
        detect-secrets, kingfisher, git-secrets).

        Args:
            findings: List of findings to filter.

        Returns:
            Filtered list excluding .clear file findings.
        """
        return [finding for finding in findings if not finding.file_path.name.endswith(".clear")]

    def _filter_encrypted_files(
        self, findings: list[ScanFinding], committed: CommittedFiles | None = None
    ) -> list[ScanFinding]:
        """Filter out findings from the *encrypted portions* of files.

        Encrypted files contain ciphertext which can trigger false positives
        from external scanners (detect-secrets, infisical, etc.) that detect
        high-entropy strings or hex patterns in the encrypted values.

        The filter is line-aware so it does not discard real findings on the
        cleartext portion of a *combined* partial-encryption file (which
        interleaves dotenvx-encrypted secret lines with plaintext config). A
        finding survives when it points at plaintext: a line without an encrypted
        value, or a column outside the encrypted values on its line (#937). A
        finding in an encrypted value, one without a column on the line of one, or
        one with no line information (e.g. a blob flagged by an external scanner),
        is dropped.

        This applies centrally to ALL scanners. A finding a history scan made in an old
        commit is judged by its file in that commit, and kept when git cannot show it (#1014).

        Args:
            findings: List of findings to filter.
            committed: The files of the commits history findings were made in. By default
                no scanned repository is known, so no commit is read and each history finding
                is kept.

        Returns:
            Filtered list excluding findings on encrypted content.
        """
        if committed is None:
            committed = CommittedFiles(history=self.config.include_git_history)
        files = _EncryptedFiles(committed)
        return [finding for finding in findings if files.keeps(finding)]

    def _filter_public_keys(self, findings: list[ScanFinding]) -> list[ScanFinding]:
        """Filter out findings that are dotenvx public keys.

        Dotenvx public keys are EC secp256k1 compressed keys (``02``/``03`` + 64
        hex chars). They are public by definition and should not be flagged as
        secrets.

        Production findings only carry a *redacted* ``secret_preview`` (the
        middle is collapsed to ``*``) and a one-way ``secret_hash`` — never the
        full secret. The previous implementation compared the preview's length to
        66, which is never true after redaction, so the filter was dead on real
        data (#370). The native scanner now drops these keys at detection by
        value shape; this central filter salvages cross-scanner coverage
        (gitleaks/trufflehog/native — and trivy once it recovers the raw value
        from the file (#479) — all of which hash with ``hash_secret``) by
        matching each finding's ``secret_hash`` against the hash of the public
        key declared in its own file's ``DOTENV_PUBLIC_KEY*`` line.

        Args:
            findings: List of findings to filter.

        Returns:
            Filtered list excluding public key findings.
        """
        pubkey_hashes_by_file = self._collect_public_key_hashes(findings)
        if not pubkey_hashes_by_file:
            return findings

        def is_public_key(finding: ScanFinding) -> bool:
            # Per-file: a finding is only a public key if ITS OWN file declares
            # that value on a DOTENV_PUBLIC_KEY line. A global set would let a key
            # in file A suppress a same-hash finding in file B (cross-file FN).
            if not finding.secret_hash:
                return False
            file_hashes = pubkey_hashes_by_file.get(str(finding.file_path))
            if file_hashes and finding.secret_hash in file_hashes:
                logger.debug("Filtering dotenvx public key finding by hash")
                return True
            return False

        before_count = len(findings)
        filtered = [finding for finding in findings if not is_public_key(finding)]
        after_count = len(filtered)
        if before_count != after_count:
            logger.info(f"Filtered {before_count - after_count} public key findings")
        return filtered

    # Matches a dotenvx public-key assignment and captures the compressed EC key.
    _DOTENV_PUBLIC_KEY_RE = re.compile(
        r'^\s*DOTENV_PUBLIC_KEY[A-Za-z0-9_]*\s*=\s*["\']?(0[23][0-9a-fA-F]{64})["\']?'
    )

    def _collect_public_key_hashes(self, findings: list[ScanFinding]) -> dict[str, set[str]]:
        """Map each referenced file to the ``hash_secret`` values of the dotenvx
        public keys declared IN THAT FILE.

        The public key is present, in cleartext, on the file's
        ``DOTENV_PUBLIC_KEY*`` line. We hash it the same way scanners hash the
        secret they report, so a finding whose value *is* that file's public key
        matches by ``secret_hash`` and gets dropped. Per-file (not a global set)
        so a key in one file can't suppress findings in another. Each file is
        parsed once.
        """
        by_file: dict[str, set[str]] = {}
        for finding in findings:
            file_path = str(finding.file_path)
            if file_path in by_file:
                continue
            hashes: set[str] = set()
            try:
                with open(file_path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        match = self._DOTENV_PUBLIC_KEY_RE.match(line)
                        if match:
                            hashes.add(hash_secret(match.group(1)))
            except OSError:
                hashes = set()
            by_file[file_path] = hashes
        return by_file

    def _filter_gitignored_files(
        self, findings: list[ScanFinding], committed: CommittedFiles | None = None
    ) -> list[ScanFinding]:
        """Filter out findings from files that are in .gitignore.

        Uses `git check-ignore` to reliably determine if files are gitignored.
        This is the safest approach as it respects all .gitignore rules including
        nested .gitignore files and global gitignore configurations.

        A finding a history scan made in an old commit is kept: the file was committed
        there, whatever today's .gitignore says, so the secret is in the history (#1014).

        Args:
            findings: List of findings to filter.
            committed: Says which findings a history scan made in an old commit. By default
                it is told by this engine's configuration.

        Returns:
            Filtered list excluding findings from gitignored files.
        """
        if not findings:
            return findings
        if committed is None:
            committed = CommittedFiles(history=self.config.include_git_history)

        # Group file paths by git root for accurate check-ignore behavior
        file_paths = {
            Path(f.file_path).resolve() for f in findings if committed.commit_of(f) is None
        }
        gitignored_files: set[Path] = set()
        for root, paths in _by_git_root(file_paths).items():
            gitignored_files |= _gitignored_below(root, paths)

        if not gitignored_files:
            return findings

        before_count = len(findings)
        filtered = [
            finding
            for finding in findings
            if committed.commit_of(finding) is not None
            or Path(finding.file_path).resolve() not in gitignored_files
        ]
        after_count = len(filtered)

        if before_count != after_count:
            logger.info(f"Filtered {before_count - after_count} findings from gitignored files")

        return filtered

    def check_combined_files_security(self) -> list[str]:
        """Check if combined files from partial_encryption are in .gitignore.

        Combined files contain merged secret + clear content and should ALWAYS
        be in .gitignore to prevent accidental commits of sensitive data.

        Returns:
            List of security warnings for combined files not in gitignore.
        """
        import subprocess  # nosec B404

        from envdrift.utils.git import get_git_root

        warnings: list[str] = []

        if not self.config.combined_files:
            return warnings

        # Config-relative combined-file paths resolve against the repo root, so run
        # git check-ignore with cwd there (mirrors _filter_gitignored_files) — not
        # the process cwd, which may be a subdirectory and mis-resolve the paths.
        # Outside a git repo there is no .gitignore to consult, so skip the check
        # rather than emit a false "NOT in .gitignore" warning for every file (#413).
        git_root = get_git_root(Path.cwd())
        if git_root is None:
            logger.warning("Not in a git repository; skipping combined-file .gitignore check")
            return warnings

        try:
            # Use the same batched ``--stdin -z`` NUL-separated pipe as
            # _filter_gitignored_files. Explicit UTF-8: ``text=True`` alone uses
            # the platform locale codec (cp1252 on Windows), which mis-handles
            # non-ASCII filenames (#453). NUL separators (not newlines) are
            # required for correctness, not just consistency: Windows text-mode
            # pipes translate every written ``\n`` to ``\r\n``, so git would see
            # ``name\r`` and never match the .gitignore entry. ``-z`` also makes
            # git print paths verbatim (no core.quotepath C-quoting), so stdout
            # compares equal to the configured combined-file names.
            # ``surrogateescape`` mirrors _filter_gitignored_files: it round-trips
            # raw filename bytes exactly, where ``replace`` would rewrite them.
            # A name that starts with ``:`` is given as ``./:...``, as in
            # _filter_gitignored_files, and git prints each name as it was given.
            result = subprocess.run(  # nosec B603, B607
                ["git", "check-ignore", "--stdin", "-z"],
                input=_check_ignore_input(self.config.combined_files),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="surrogateescape",
                timeout=30,
                cwd=str(git_root),
                env=without_git_location(),
            )
            # git check-ignore exits 0 (some paths ignored) or 1 (none ignored) on
            # success; anything else (e.g. 128) is an error reported on stderr with
            # no exception raised. Skip on error so an empty stdout is not mistaken
            # for "nothing ignored", which would flag every file (#413).
            if result.returncode not in (0, 1):
                logger.warning(
                    "git check-ignore failed in %s (code %s): %s",
                    git_root,
                    result.returncode,
                    result.stderr.strip()[:200],
                )
                return warnings

            gitignored = _names_printed(self.config.combined_files, result.stdout)

            for combined_file in self.config.combined_files:
                if combined_file not in gitignored:
                    # File is NOT in gitignore - this is a security risk!
                    warnings.append(
                        f"⚠️  SECURITY WARNING: Combined file '{combined_file}' is NOT in .gitignore! "
                        f"This file contains sensitive secrets and may be accidentally committed. "
                        f"Add '{combined_file}' to .gitignore immediately."
                    )
        except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError) as e:
            logger.warning(f"Could not check gitignore for combined files: {e}")

        return warnings

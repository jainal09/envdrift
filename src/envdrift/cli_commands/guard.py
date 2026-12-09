"""Guard command - scan for secrets and policy violations.

The guard command provides defense-in-depth by detecting:
- Unencrypted .env files (missing dotenvx/SOPS markers)
- Common secret patterns (API keys, tokens, passwords)
- High-entropy strings (potential secrets)
- Previously committed secrets (in git history, with --history)
- Password hashes (bcrypt, sha512crypt)
- AWS credentials (with git-secrets)
- Encoded content and file analysis (with Talisman)
- Comprehensive multi-target scanning (with Trivy)
- 140+ secret types detection (with Infisical)

Configuration can be set in envdrift.toml:
    [guard]
    scanners = ["native", "gitleaks"]  # or add "trufflehog", "detect-secrets", "kingfisher",
                                       # "git-secrets", "talisman", "trivy", "infisical"
    auto_install = true
    include_history = false
    check_entropy = false
    fail_on_severity = "high"
    ignore_paths = ["tests/**", "*.test.py"]
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import tempfile
import time as time_module
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NamedTuple

import typer
from rich.console import Console
from rich.live import Live
from rich.spinner import Spinner
from rich.text import Text

from envdrift.config import (
    ConfigNotFoundError,
    EnvdriftConfig,
    load_config,
    partial_encryption_enabled,
)
from envdrift.config import (
    GuardConfig as GuardFileConfig,
)
from envdrift.env_files import resolve_custom_env_file
from envdrift.output.rich import print_message
from envdrift.scanner.base import (
    EXIT_OPERATIONAL_ERROR,
    AggregatedScanResult,
    FindingSeverity,
    ScanFinding,
)
from envdrift.scanner.engine import GuardConfig, ScanEngine
from envdrift.scanner.finding_paths import display_path
from envdrift.scanner.native import untrack_command, untrack_in
from envdrift.scanner.output import (
    format_json,
    format_rich,
    format_sarif,
    format_sarif_error,
)
from envdrift.utils.git import without_git_location
from envdrift.utils.shell import expansion_note, path_word, renamed_note, shell_word
from envdrift.utils.text import strip_ansi, styled_text

if TYPE_CHECKING:
    from rich.console import RenderableType

# emoji=False so a `:fire:`-like path or finding is printed as it is.
console = Console(emoji=False)
diagnostic_console = Console(stderr=True, emoji=False)

# Early-exit prose for the git-discovery branches; emitted only in human mode
# (machine modes get an empty-findings doc via _emit_empty_or_prose).
_NO_STAGED = "[green]No staged files to scan.[/green]"
_NO_PR_CHANGES = "[green]No changed files to scan in this PR.[/green]"


def _empty_scan_result() -> AggregatedScanResult:
    """Build an empty (no-findings) scan result for machine-readable output.

    Used by the early-exit branches (nothing staged / no PR diff) so that
    ``--json``/``--sarif`` consumers always receive a valid empty-findings
    document on stdout instead of human-readable prose (#413).
    """
    return AggregatedScanResult(
        results=[],
        total_findings=0,
        unique_findings=[],
        scanners_used=[],
        total_duration_ms=0,
    )


def _emit_empty_or_prose(json_output: bool, sarif: bool, prose: str) -> None:
    """Emit an empty-findings document (json/sarif) or human-readable prose.

    Keeps machine-readable stdout valid on the early-exit branches (#413): a
    consumer that always parses guard stdout receives a real empty-findings
    JSON/SARIF document instead of a sentence like ``No staged files to scan.``.
    """
    if sarif:
        print(format_sarif(_empty_scan_result()))
    elif json_output:
        print(format_json(_empty_scan_result()))
    else:
        console.print(prose)


def _load_guard_config(config_file: Path | None, json_output: bool, sarif: bool) -> EnvdriftConfig:
    """Load envdrift config, converting load failures into a clean CLI exit.

    ``load_config`` can raise ``ConfigNotFoundError`` (explicit --config that
    doesn't exist), ``tomllib.TOMLDecodeError`` (malformed TOML), or
    ``ValueError`` (eager config validation). All three are turned into a
    structured error document (json/sarif) or error prose plus the operational
    exit code 6 (#478) so a Rich traceback never contaminates machine output
    (#413) and an exit-code-only pipeline can tell a config failure from a
    critical finding. Mirrors sync.py / encryption_helpers.py.
    """
    try:
        return load_config(config_file)
    except (ConfigNotFoundError, tomllib.TOMLDecodeError, ValueError) as exc:
        _emit_error(json_output, sarif, f"Could not load config: {exc}")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from None


def _emit_error(json_output: bool, sarif: bool, message: str) -> None:
    """Emit a structured error (json/sarif) or human-readable error prose.

    In ``--sarif`` mode a schema-valid SARIF run with ``executionSuccessful:
    false`` is written so a Code Scanning consumer that always expects SARIF
    still parses cleanly (mirrors the ``format_sarif`` success path). In
    ``--json`` mode a clean ``{"error": ...}`` object is written instead. Either
    way stdout never receives a Rich traceback or a bare ``Error:`` sentence
    (#413), and the literal ``message`` is emitted via stdlib ``json``/``print``
    so no ANSI escapes leak into machine output.
    """
    if sarif:
        print(format_sarif_error(message))
    elif json_output:
        print(json.dumps({"error": message}, indent=2))
    else:
        # The message is literal text, so bracketed literals (e.g. TOML section
        # names like ``[vault.sync]``, a path like ``cfg[/x]``) and backslashes
        # print as they are instead of being read as console markup (mirrors
        # output/rich.py print_error). The static label stays markup. A command in
        # it is never broken across lines, as print_error's is not (#1101).
        print_message(styled_text("[red]Error:[/red] {}", message), diagnostic_console)


def _machine_mode(json_output: bool, sarif: bool) -> bool:
    """Whether machine-readable output (``--json`` / ``--sarif``) is active.

    Centralizes the ``json_output or sarif`` predicate so the call sites that
    must suppress human-readable progress/status prose (to keep stdout valid
    JSON/SARIF, #413) read as a single flat condition instead of repeating the
    two-term boolean inline.
    """
    return json_output or sarif


def _emit_progress(json_output: bool, sarif: bool, message: RenderableType) -> None:
    """Print a human-mode progress/status line, suppressed in machine modes.

    A no-op under ``--json``/``--sarif`` so machine-readable stdout never gains
    a stray prose line (#413); otherwise the Rich-styled ``message`` is printed.
    A message that names user input (a ``--pr-base`` revision) is passed as
    ``Text`` so it is printed as it is. Keeps the discovery branches flat (no
    inline ``not json_output and not sarif`` guard at each progress print).
    """
    if not _machine_mode(json_output, sarif):
        console.print(message)


def _warn_stderr(message: str) -> None:
    """Print a warning on stderr (visible in every output mode).

    Warnings must reach the user even under ``--json``/``--sarif``, where prose
    on stdout would corrupt the machine-readable document — stderr keeps them
    visible in CI logs without contaminating stdout (#476).
    """
    print(f"Warning: {message}", file=sys.stderr)


def _materialize_staged_index(
    staged_files: list[str], repo_root: Path
) -> tuple[tempfile.TemporaryDirectory, list[Path], dict[Path, Path]]:
    """Mirror the staged *index blobs* of ``staged_files`` into a temp dir.

    ``--staged`` must scan what is about to be committed — the blob staged in
    the git index — not the current working-tree copy: a secret staged and then
    edited away (or deleted) in the working tree would otherwise pass with exit
    0 while the commit still ships it (#476). Each repo-root-relative staged
    path (the form ``git diff --cached --name-only`` emits) is read with ``git
    show :0:<path>`` and written under the mirror with the same relative layout,
    so filename/suffix rules keep matching. Path-pattern ignores match the
    staged file itself: the scan engine is told the mirror copies the
    repository (#859).

    Returns the ``TemporaryDirectory`` handle (caller cleans up), the mirror
    paths to scan, and a map of resolved mirror path -> display path (in the
    form every mode shows: cwd-relative under the cwd, absolute outside it)
    used to rewrite finding locations after the scan.
    """
    import subprocess  # nosec B404

    tmpdir = tempfile.TemporaryDirectory(prefix="envdrift-staged-", ignore_cleanup_errors=True)
    # Resolved, so a path a scanner prints is spelled as a key of display_paths
    # is: macOS's /var is /private/var, and Windows may name the temp dir in 8.3.
    mirror_root = Path(tmpdir.name).resolve()
    scan_paths: list[Path] = []
    display_paths: dict[Path, Path] = {}
    cwd = Path.cwd()

    try:
        for rel in staged_files:
            # ``:0:<path>`` reads the staged blob; <path> is repo-root-relative
            # regardless of cwd, but run from the repo root for unambiguity. The
            # stage is explicit: ``:0:x/.env`` alone is stage 0 of ``x/.env``, so
            # the staged ``0:x/.env`` went unscanned and another file's blob was
            # scanned in its place.
            show = subprocess.run(  # nosec B603, B607
                ["git", "show", f":0:{rel}"],
                capture_output=True,
                timeout=30,
                cwd=str(repo_root),
            )
            if show.returncode != 0:
                # E.g. a submodule (gitlink) entry: there is no blob to
                # content-scan. Skip it loudly, never silently.
                detail = show.stderr.decode("utf-8", errors="replace").strip()
                _warn_stderr(
                    f"skipping staged entry '{rel}' — could not read its index blob"
                    + (f" ({detail})" if detail else "")
                )
                continue
            dest = mirror_root / Path(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(show.stdout)
            scan_paths.append(dest)
            # The display rule of every other mode: cwd-relative under the
            # cwd, absolute outside it (#855).
            display_paths[dest.resolve()] = display_path(repo_root / rel, cwd)

        if scan_paths:
            _git_index_mirror(mirror_root)
    except BaseException:
        # The caller can only clean up a *returned* handle: if we raise
        # mid-mirror (disk full, git timeout, ...) the temp dir holding staged
        # secret content must not linger until a GC finalizer runs.
        tmpdir.cleanup()
        raise

    return tmpdir, scan_paths, display_paths


def _git_index_mirror(mirror_root: Path) -> None:
    """Stage every mirrored file in a throwaway git repo at ``mirror_root``.

    In the real repository every collected file IS staged, and rules that ask
    git about a file's state (``git_tracks`` behind committed-private-key)
    must keep answering "staged" for the mirror copies (#476). Hook-injected
    git env (GIT_DIR/GIT_INDEX_FILE/...) is stripped so the mirror can never
    touch the real repository's index. Failure only degrades those git-state
    rules, so it warns instead of aborting the scan.
    """
    import subprocess  # nosec B404

    env = without_git_location()
    # An injected global/system git config (core.hooksPath, init.templateDir,
    # core.fsmonitor, ...) must not shape the throwaway mirror repo either.
    # Point both at the null device — merely unsetting them would fall back to
    # the real ~/.gitconfig / system config.
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    try:
        for args in (
            ["git", "init", "--quiet", str(mirror_root)],
            # --force: a user-global excludes file must not keep e.g. .env
            # files out of the mirror index.
            ["git", "-C", str(mirror_root), "add", "--force", "--all"],
        ):
            proc = subprocess.run(  # nosec B603, B607
                args, capture_output=True, timeout=30, env=env
            )
            if proc.returncode != 0:
                raise OSError(proc.stderr.decode("utf-8", errors="replace").strip())
    except (subprocess.TimeoutExpired, OSError) as exc:
        _warn_stderr(
            f"could not git-index the staged-file mirror ({exc}); "
            "git-state rules (e.g. committed-private-key) may not fire"
        )


def _mirror_renames(display_paths: dict[Path, Path]) -> list[tuple[str, str]]:
    """Each form a staged mirror path is printed in, with its display path, longest first.

    A scanner warning names a file as display_path shows it: absolute, or relative to the
    cwd, resolved or not, when the mirror is under it. Longest first, so that no path is
    rewritten through a shorter one it begins with ("a" in "a.bak").
    """
    cwds = {Path.cwd(), Path.cwd().resolve()}
    return sorted(
        {
            (str(form), str(display))
            for mirror, display in display_paths.items()
            for form in (mirror, *(display_path(mirror, cwd) for cwd in cwds))
        },
        key=lambda rename: len(rename[0]),
        reverse=True,
    )


def _remap_warnings(warnings: list[str], renames: list[tuple[str, str]]) -> list[str]:
    """``warnings`` with each staged mirror path in them shown as its repository path."""
    remapped = []
    for warning in warnings:
        for mirror, display in renames:
            warning = warning.replace(mirror, display)
        remapped.append(warning)
    return remapped


def _remap_untrack(description: str, copy: Path, display: Path) -> str:
    """``description`` with native's ``git rm --cached`` of ``copy`` run on the staged file.

    The command runs git in the folder of the key file it names (``untrack_command``): for
    the copy ``guard --staged`` scanned, a folder of the mirror, which is deleted right after
    the scan. It runs git in the folder of the staged file, shown as ``display`` is, instead,
    and the note that ends the description is the one that command needs (#1122). A staged
    file's folder can be gone from disk, deleted after the file was staged: git cannot enter
    it, so the command failed and the key stayed staged. git then runs in the nearest folder
    that still exists, and the command names the path below it.
    """
    copied = untrack_command(copy)
    if copied not in description:
        return description
    folder, name = display.parent, Path(display.name)
    while not folder.is_dir() and folder != folder.parent:
        folder, name = folder.parent, Path(folder.name) / name
    staged = untrack_in(folder, str(name))
    return renamed_note(description.replace(copied, staged), copied, staged)


def _remap_finding_paths(
    result: AggregatedScanResult, display_paths: dict[Path, Path]
) -> AggregatedScanResult:
    """Rewrite staged-mirror scan paths in findings back to repo display paths.

    The staged mirror exists only for the duration of the scan; findings (and
    the per-scanner results embedded in the aggregate) must point at the real
    cwd-relative repo paths in every output mode, exactly like the other
    collection branches (#476). Descriptions are rewritten too: scanners embed
    the scanned path in prose (e.g. native's "Run `envdrift encrypt <path>`"),
    and a mirror temp path there is both a leak and a dead suggestion — the
    directory is deleted right after the scan. Scanner warnings are rewritten
    for the same reason: the native scanner names a file too big to scan in one.
    A command names the path as one shell word, which is renamed first, to the
    display path's word, so the command still runs as printed (#1000), and the note
    that ends the description is the one the display path's word needs (``renamed_note``).
    The ``git rm --cached`` of a committed key file runs git in the folder of the file it
    names, the copy's, so it runs in the staged file's folder instead (``_remap_untrack``).
    """

    renames = _mirror_renames(display_paths)

    def remap(finding: ScanFinding) -> ScanFinding:
        try:
            resolved = Path(finding.file_path).resolve()
        except OSError:
            return finding
        display = display_paths.get(resolved)
        if display is None:
            return finding
        description = _remap_untrack(finding.description, resolved, display)
        for mirror_str in (str(finding.file_path), str(resolved)):
            mirror_word, display_word = path_word(mirror_str), path_word(display)
            if mirror_word in description:
                description = description.replace(mirror_word, display_word)
                description = renamed_note(description, mirror_word, display_word)
            description = description.replace(mirror_str, str(display))
        return dataclasses.replace(finding, file_path=display, description=description)

    # dataclasses.replace carries every unlisted field forward, so a future
    # AggregatedScanResult field can never be silently dropped here.
    return dataclasses.replace(
        result,
        results=[
            dataclasses.replace(
                scan,
                findings=[remap(f) for f in scan.findings],
                warnings=_remap_warnings(scan.warnings, renames),
            )
            for scan in result.results
        ],
        unique_findings=[remap(f) for f in result.unique_findings],
    )


def _warn_sarif_overrides_json(json_output: bool, sarif: bool) -> None:
    """Warn when ``--json`` is ignored because ``--sarif`` was also passed."""
    if sarif and json_output:
        # SARIF takes precedence over JSON; warn on stderr so the choice is not
        # silent, without contaminating the (SARIF) stdout (#443 #31).
        print(
            "[WARN] --json is ignored because --sarif was also passed "
            "(SARIF output takes precedence).",
            file=sys.stderr,
        )


def _git_toplevel() -> Path:
    """Return the git repository root, falling back to cwd if unavailable.

    ``git diff`` emits paths relative to the repository root, so returned
    paths must be resolved against the toplevel (not the process cwd) or
    every file is dropped by the ``.exists()`` filter when guard is invoked
    from a subdirectory.
    """
    import subprocess  # nosec B404

    try:
        toplevel = subprocess.run(  # nosec B603, B607
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if toplevel.returncode == 0 and toplevel.stdout.strip():
            return Path(toplevel.stdout.strip())
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return Path.cwd()


def _collect_staged_targets(
    json_output: bool, sarif: bool
) -> tuple[tempfile.TemporaryDirectory, list[Path], dict[Path, Path], dict[Path, Path]]:
    """Collect the ``--staged`` (pre-commit) scan targets from the git index.

    Returns the staged-mirror temp dir handle (the caller cleans it up), the
    mirror paths to scan, the mirror-path -> display-path map used to
    rewrite finding locations after the scan (#476), and the scan engine's
    ``aliases``: the resolved mirror directory -> the repository root it
    copies, so path ignores match the staged files (#859). Exits 0 when
    nothing is staged and with the operational exit code when git fails.
    """
    import subprocess  # nosec B404

    try:
        # ``-z`` + a binary pipe: git prints staged paths NUL-terminated and
        # verbatim (no ``core.quotepath`` C-quoting of spaces/non-ASCII), and
        # ``os.fsdecode`` round-trips the raw filesystem bytes so the decoded
        # path still resolves under ``git show :0:<path>``. A text pipe with
        # ``split("\n")`` mis-parsed any name git would quote (spaces, quotes,
        # non-ASCII) — the same class #531 fixed for check-ignore.
        result = subprocess.run(  # nosec B603, B607
            ["git", "diff", "--cached", "-z", "--name-only", "--diff-filter=ACMR"],
            capture_output=True,
            timeout=10,
        )
        # A failing ``git diff --cached`` (e.g. not a git repository) is an
        # error, not "nothing staged": conflating the two turned a broken
        # pre-commit gate into a green pass (#476).
        if result.returncode != 0:
            detail = result.stderr.decode("utf-8", "replace").strip() or "unknown git error"
            _emit_error(
                json_output,
                sarif,
                f"--staged could not list staged files (git diff --cached failed): {detail}",
            )
            # An operational git failure, not a critical finding: exit 6 so
            # an exit-code-only pipeline never reads it as a leak (exit 1 is
            # EXIT_CRITICAL_FINDINGS under the #526 contract).
            raise typer.Exit(code=EXIT_OPERATIONAL_ERROR)
        staged_files = [os.fsdecode(p) for p in result.stdout.split(b"\0") if p]
        if not staged_files:
            _emit_empty_or_prose(json_output, sarif, _NO_STAGED)
            raise typer.Exit(code=0)
        # Scan the staged *index blobs*, not the working-tree copies: the
        # blob is what the commit ships, and the two can differ (#476).
        # Path ignores match the staged files, not their temporary copies
        # (#859), and findings are remapped to cwd-relative repo paths after
        # the scan, so output and path-based config matching are unchanged.
        repo_root = _git_toplevel()
        staged_tmpdir, paths, staged_display_paths = _materialize_staged_index(
            staged_files, repo_root
        )
        if not paths:
            staged_tmpdir.cleanup()
            _emit_error(
                json_output,
                sarif,
                "--staged could not read any staged file content from the git index.",
            )
            # Operational failure (no readable index blobs), not a finding.
            raise typer.Exit(code=EXIT_OPERATIONAL_ERROR)
        _emit_progress(json_output, sarif, f"[dim]Scanning {len(paths)} staged file(s)...[/dim]")
        aliases = {Path(staged_tmpdir.name).resolve(): repo_root}
        return staged_tmpdir, paths, staged_display_paths, aliases
    except subprocess.TimeoutExpired as err:
        # Route through _emit_error so --json/--sarif stdout stays a
        # parseable document on git failures too (#478 review).
        _emit_error(json_output, sarif, "Git command timed out")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from err
    except FileNotFoundError as err:
        _emit_error(json_output, sarif, "Git not found. --staged requires git.")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from err


def _collect_pr_base_targets(pr_base: str, json_output: bool, sarif: bool) -> list[Path]:
    """Collect files changed since the ``--pr-base`` ref as scan targets.

    Paths are returned cwd-relative so findings display short filenames and
    path-based config matching is stable. Exits 0 (emitting an empty-findings
    document in machine modes) when the diff is empty, and with the
    operational exit code when the base ref cannot be diffed or git is
    unavailable (#476, #526).
    """
    import subprocess  # nosec B404

    try:
        # Fetch the base branch first to ensure it's up to date.
        # Strip only a leading "origin/" prefix; a global replace would
        # corrupt refs that contain "origin/" elsewhere (e.g.
        # "release/origin-mirror").
        base_ref = pr_base.removeprefix("origin/")
        if not base_ref:
            base_ref = pr_base
        # ``--end-of-options`` (git 2.24+) keeps the base a refspec when it
        # starts with ``-``: ``git fetch origin --upload-pack=<command>`` runs
        # the command, and ``origin/--upload-pack=...`` reaches the fetch
        # without its ``origin/``.
        fetch_result = subprocess.run(  # nosec B603, B607
            ["git", "fetch", "origin", "--end-of-options", base_ref],
            capture_output=True,
            timeout=30,
        )
        if fetch_result.returncode != 0:
            # Surface fetch failures unconditionally (#476): they used to be
            # verbose-gated and swallowed in machine modes, hiding the usual
            # root cause of an unresolvable base ref.
            _warn_stderr(f"could not fetch '{base_ref}' from origin; using local refs")
        # Get all files changed between base and HEAD. ``--end-of-options``
        # keeps a base that starts with ``-`` a revision: ``-S`` or
        # ``--output=<file>`` was an option of the diff. The ``--`` makes git
        # read the range as revisions only: without it a base holding ``*``,
        # ``?`` or ``[`` that is not a revision is taken as a path pattern.
        # Either way the diff "succeeded" empty, so the gate passed on a base
        # git never resolved.
        result = subprocess.run(  # nosec B603, B607
            [
                "git",
                "diff",
                "--name-only",
                "--diff-filter=ACMR",
                "--end-of-options",
                f"{pr_base}...HEAD",
                "--",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        # rc != 0 means git itself failed (unknown revision, shallow clone
        # missing the base, ...) — distinct from a successful empty diff.
        # Conflating the two passed the CI secret gate green on a typo'd or
        # unfetched base ref (#476).
        if result.returncode != 0:
            stderr_lines = (result.stderr or "").strip().splitlines()
            reason = stderr_lines[0] if stderr_lines else "unknown git error"
            # git ends some messages with a full stop and not others (``bad
            # revision 'x...HEAD'``): end the reason with exactly one. The
            # suggested fetch keeps a base that starts with ``-`` a ref, as
            # the fetch above does, and names it as one shell word (#1000).
            end_of_options = "--end-of-options " if base_ref.startswith("-") else ""
            fetch = f"git fetch origin {end_of_options}{shell_word(base_ref)}"
            _emit_error(
                json_output,
                sarif,
                f"--pr-base '{pr_base}' could not be diffed against: {reason.rstrip('.')}. "
                f"Fetch or fix the base ref (e.g. `{fetch}`)." + expansion_note(fetch),
            )
            # An unresolvable base ref is an operational failure, not a
            # critical finding: exit 6, never 1 (#526 contract).
            raise typer.Exit(code=EXIT_OPERATIONAL_ERROR)
        if result.stdout.strip():
            repo_root = _git_toplevel()
            candidates = [repo_root / f for f in result.stdout.strip().split("\n") if f]
            # Resolve against the repo root for existence, scan with
            # cwd-relative paths so path-based config matching behaves as it
            # did from the repo root, and gitleaks fingerprints are relative
            # to the cwd, so a repo-root .gitleaksignore covers nested files
            # (#854).
            paths = [Path(os.path.relpath(p, Path.cwd())) for p in candidates if p.exists()]
            if not paths:
                _emit_empty_or_prose(json_output, sarif, _NO_PR_CHANGES)
                raise typer.Exit(code=0)
            _emit_progress(
                json_output,
                sarif,
                styled_text(
                    "[bold]Scanning {} file(s) changed since {}...[/bold]", len(paths), pr_base
                ),
            )
            return paths
        else:
            _emit_empty_or_prose(json_output, sarif, _NO_PR_CHANGES)
            raise typer.Exit(code=0)
    except subprocess.TimeoutExpired as err:
        # Same machine-output contract as the --staged branch (#478 review).
        _emit_error(json_output, sarif, "Git command timed out")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from err
    except FileNotFoundError as err:
        _emit_error(json_output, sarif, "Git not found. --pr-base requires git.")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from err


def _validate_target_paths(paths: list[Path] | None, json_output: bool, sarif: bool) -> list[Path]:
    """Default to the current directory and require every scan path to exist.

    A nonexistent path is an operational error (exit 6), reported as a clean
    error document in machine modes.
    """
    if not paths:
        paths = [Path.cwd()]

    # Validate paths exist
    for path in paths:
        if not path.exists():
            _emit_error(json_output, sarif, f"Path not found: {path}")
            raise typer.Exit(code=EXIT_OPERATIONAL_ERROR)
    return paths


def _resolve_fail_severity(
    fail_on: str | None, guard_cfg: GuardFileConfig, json_output: bool, sarif: bool
) -> FindingSeverity:
    """Resolve the minimum severity that fails the run (CLI overrides config).

    An unrecognized severity name is an operational error, emitted as a clean
    error document in machine modes (#28).
    """
    # Determine fail_on severity (CLI overrides config)
    fail_on_value = fail_on or guard_cfg.fail_on_severity or "high"
    try:
        return FindingSeverity(fail_on_value.lower())
    except ValueError as e:
        # Route through _emit_error so --json/--sarif get a clean error document
        # instead of Rich-markup human prose contaminating machine stdout (#28).
        _emit_error(
            json_output,
            sarif,
            f"Invalid severity '{fail_on_value}'. Valid options: critical, high, medium, low",
        )
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from e


class _ScannerSelection(NamedTuple):
    """Resolved scanner enablement plus the explicitly selected scanner names."""

    use_gitleaks: bool
    use_trufflehog: bool
    use_detect_secrets: bool
    use_kingfisher: bool
    use_git_secrets: bool
    use_talisman: bool
    use_trivy: bool
    use_infisical: bool
    explicit_scanners: list[str]


def _resolve_scanner_selection(
    *,
    gitleaks: bool | None,
    trufflehog: bool | None,
    detect_secrets: bool | None,
    kingfisher: bool | None,
    git_secrets: bool | None,
    talisman: bool | None,
    trivy: bool | None,
    infisical: bool | None,
    native_only: bool,
    guard_cfg: GuardFileConfig,
) -> _ScannerSelection:
    """Decide which scanners run (CLI flag > config > built-in default set).

    Also records which scanners were EXPLICITLY selected — the engine retains
    those fail-closed when their binary is missing (#641). ``--native-only``
    disables every external scanner.
    """
    # Determine which scanners to use
    # CLI flags override config file settings when provided
    use_gitleaks_final = gitleaks if gitleaks is not None else "gitleaks" in guard_cfg.scanners
    use_trufflehog_final = (
        trufflehog if trufflehog is not None else "trufflehog" in guard_cfg.scanners
    )
    use_detect_secrets_final = (
        detect_secrets if detect_secrets is not None else "detect-secrets" in guard_cfg.scanners
    )
    use_kingfisher_final = (
        kingfisher if kingfisher is not None else "kingfisher" in guard_cfg.scanners
    )
    use_git_secrets_final = (
        git_secrets if git_secrets is not None else "git-secrets" in guard_cfg.scanners
    )
    use_talisman_final = talisman if talisman is not None else "talisman" in guard_cfg.scanners
    use_trivy_final = trivy if trivy is not None else "trivy" in guard_cfg.scanners
    use_infisical_final = infisical if infisical is not None else "infisical" in guard_cfg.scanners

    # A scanner is EXPLICITLY selected when its CLI flag was passed or the
    # config file itself lists it under [guard] scanners — not when it is
    # active only via the built-in default set. Explicit scanners are retained
    # fail-closed by the engine (missing binary + no auto-install => recorded
    # error, exit 5); default-set ones are skipped with a visible warning so a
    # missing optional binary cannot fail a run nobody asked it to gate (#641).
    explicit_scanners = [
        name
        for flag, name in (
            (gitleaks, "gitleaks"),
            (trufflehog, "trufflehog"),
            (detect_secrets, "detect-secrets"),
            (kingfisher, "kingfisher"),
            (git_secrets, "git-secrets"),
            (talisman, "talisman"),
            (trivy, "trivy"),
            (infisical, "infisical"),
        )
        if flag is True
        or (flag is None and guard_cfg.scanners_explicit and name in guard_cfg.scanners)
    ]

    if native_only:
        use_gitleaks_final = False
        use_trufflehog_final = False
        use_detect_secrets_final = False
        use_kingfisher_final = False
        use_git_secrets_final = False
        use_talisman_final = False
        use_trivy_final = False
        use_infisical_final = False

    return _ScannerSelection(
        use_gitleaks=use_gitleaks_final,
        use_trufflehog=use_trufflehog_final,
        use_detect_secrets=use_detect_secrets_final,
        use_kingfisher=use_kingfisher_final,
        use_git_secrets=use_git_secrets_final,
        use_talisman=use_talisman_final,
        use_trivy=use_trivy_final,
        use_infisical=use_infisical_final,
        explicit_scanners=explicit_scanners,
    )


def _collect_policy_file_lists(
    file_config: EnvdriftConfig,
    staged_display_paths: dict[Path, Path],
    json_output: bool,
    sarif: bool,
) -> tuple[list[str], list[str], list[str]]:
    """Collect the allowed-clear, combined, and vault-mapped env file lists.

    These feed the engine's policy checks: partial-encryption clear files are
    intentionally unencrypted, combined files get a .gitignore check, and
    vault.sync custom env files must keep tripping the unencrypted-env-file
    policy — including their staged mirror copies in ``--staged`` mode (#476).
    An invalid ``env_file`` mapping is an operational error.
    """
    # Extract allowed clear files from partial_encryption config
    # These files are intentionally unencrypted and should not be flagged
    allowed_clear_files: list[str] = []
    combined_files: list[str] = []
    mapped_env_files: list[str] = []
    try:
        partial_enabled = partial_encryption_enabled(file_config.partial_encryption)
    except ValueError as e:
        # A quoted boolean (enabled = "false") is refused where it is read (#945).
        _emit_error(json_output, sarif, f"Invalid config: {e}")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from e
    if partial_enabled:
        for env in file_config.partial_encryption.environments:
            if env.clear_file:
                allowed_clear_files.append(env.clear_file)
            if env.combined_file:
                combined_files.append(env.combined_file)

    for mapping in file_config.vault.sync.mappings:
        if mapping.env_file:
            try:
                mapped_env_files.append(
                    str(
                        resolve_custom_env_file(
                            Path(mapping.folder_path), mapping.env_file
                        ).resolve()
                    )
                )
            except ValueError as e:
                # Same machine-output contract as the other operational-error
                # paths: --json/--sarif stdout stays parseable (#478 review).
                _emit_error(json_output, sarif, f"Invalid env_file for {mapping.folder_path}: {e}")
                raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from e

    # In --staged mode the scan runs on mirror copies of the index blobs, but
    # mapped env files are matched by canonical absolute path. Alias each
    # staged mirror copy of a mapped file or the unencrypted-env-file policy
    # would silently stop firing for custom vault.sync env files (#476).
    if staged_display_paths and mapped_env_files:
        cwd = Path.cwd()
        mapped_set = set(mapped_env_files)
        mapped_env_files.extend(
            str(mirror)
            for mirror, display in staged_display_paths.items()
            if str((cwd / display).resolve()) in mapped_set
        )

    return allowed_clear_files, combined_files, mapped_env_files


def _build_engine_config(
    *,
    selection: _ScannerSelection,
    auto_install: bool,
    history: bool,
    entropy: bool | None,
    skip_clear: bool | None,
    skip_duplicate: bool | None,
    skip_encrypted: bool | None,
    skip_gitignored: bool | None,
    fail_severity: FindingSeverity,
    guard_cfg: GuardFileConfig,
    allowed_clear_files: list[str],
    combined_files: list[str],
    mapped_env_files: list[str],
) -> GuardConfig:
    """Merge the file config with the CLI overrides into the engine config."""
    # Determine skip_clear_files (CLI overrides config)
    skip_clear_final = skip_clear if skip_clear is not None else guard_cfg.skip_clear_files

    # Determine skip_duplicate (CLI overrides config)
    skip_duplicate_final = (
        skip_duplicate if skip_duplicate is not None else guard_cfg.skip_duplicate
    )

    # Determine skip_encrypted_files (CLI overrides config)
    skip_encrypted_final = (
        skip_encrypted if skip_encrypted is not None else guard_cfg.skip_encrypted_files
    )

    # Determine skip_gitignored (CLI overrides config)
    skip_gitignored_final = (
        skip_gitignored if skip_gitignored is not None else guard_cfg.skip_gitignored
    )

    # Build configuration merging file config with CLI overrides
    return GuardConfig(
        use_native=True,
        use_gitleaks=selection.use_gitleaks,
        use_trufflehog=selection.use_trufflehog,
        use_detect_secrets=selection.use_detect_secrets,
        use_kingfisher=selection.use_kingfisher,
        use_git_secrets=selection.use_git_secrets,
        use_talisman=selection.use_talisman,
        use_trivy=selection.use_trivy,
        use_infisical=selection.use_infisical,
        auto_install=auto_install,
        include_git_history=history or guard_cfg.include_history,
        # Tri-state: an explicit --entropy/--no-entropy wins; otherwise the
        # config knob (true/false/unset) decides. Unset means the native
        # scanner's default of entropy on env files only (#478).
        check_entropy=entropy if entropy is not None else guard_cfg.check_entropy,
        entropy_threshold=guard_cfg.entropy_threshold,
        skip_clear_files=skip_clear_final,
        skip_encrypted_files=skip_encrypted_final,
        skip_duplicate=skip_duplicate_final,
        skip_gitignored=skip_gitignored_final,
        ignore_paths=guard_cfg.ignore_paths,
        ignore_rules=guard_cfg.ignore_rules,
        fail_on_severity=fail_severity,
        allowed_clear_files=allowed_clear_files,
        combined_files=combined_files,
        mapped_env_files=mapped_env_files,
        explicit_scanners=selection.explicit_scanners,
    )


def _make_output_console(ci: bool, json_output: bool, sarif: bool) -> Console:
    """Return the console for results output.

    Colors are suppressed in CI mode and in machine modes so ``--json`` /
    ``--sarif`` stdout stays free of ANSI escapes.
    """
    # Create output console (suppress colors in CI mode or JSON/SARIF output)
    output_console = console
    if ci or _machine_mode(json_output, sarif):
        output_console = Console(force_terminal=False, no_color=True, emoji=False)
    return output_console


def _create_scan_engine(config: GuardConfig, json_output: bool, sarif: bool) -> ScanEngine:
    """Construct the scan engine, exiting cleanly on an invalid guard config."""
    # Create scan engine. Wrong-shaped guard config (e.g. ignore_rules built
    # programmatically as a list) raises a clean ValueError at construction;
    # surface it as an operational error instead of a Rich traceback (#478).
    try:
        return ScanEngine(config)
    except ValueError as exc:
        _emit_error(json_output, sarif, f"Invalid guard configuration: {exc}")
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR) from None


def _refuse_unsupported_history(
    config: GuardConfig, engine: ScanEngine, json_output: bool, sarif: bool
) -> None:
    """Exit when git-history scanning is requested but no active scanner supports it."""
    # Refuse a history request that no active scanner can satisfy: silently
    # dropping the flag reported "No secrets detected" over an unscanned git
    # history — a false security PASS (#476).
    if config.include_git_history and not any(s.supports_git_history for s in engine.scanners):
        active = ", ".join(s.name for s in engine.scanners) or "none"
        _emit_error(
            json_output,
            sarif,
            "Git history scanning was requested (--history or include_history in "
            f"config), but no active scanner ({active}) supports it. Enable a "
            "history-capable scanner (gitleaks, trufflehog, kingfisher, "
            "git-secrets, talisman, or infisical) or drop --history.",
        )
        # Refusing an unsatisfiable history request is an operational error, not
        # a critical finding: exit 6 like the other guard misconfig paths (#526).
        raise typer.Exit(code=EXIT_OPERATIONAL_ERROR)


def _print_combined_files_warnings(
    combined_files: list[str],
    engine: ScanEngine,
    json_output: bool,
    sarif: bool,
) -> None:
    """Warn when combined (partial-encryption) files are not covered by .gitignore."""
    # Check combined files security (should be in .gitignore)
    # Only check if partial_encryption is enabled and not in JSON/SARIF mode
    if combined_files and not _machine_mode(json_output, sarif):
        security_warnings = engine.check_combined_files_security()
        for warning in security_warnings:
            # The warning names a configured path: print it as it is (#957).
            diagnostic_console.print(Text(warning, style="bold red"))
        if security_warnings:
            diagnostic_console.print()


def _print_scan_header(
    output_console: Console,
    engine: ScanEngine,
    scanner_names: list[str],
    show_progress: bool | list[str],
    verbose: bool,
) -> None:
    """Print the scanner roster (and per-scanner install/version details with -v)."""
    if show_progress:
        output_console.print(f"[bold]Running scanners:[/bold] {', '.join(scanner_names)}")
        output_console.print("[dim]Scanners run in parallel for better performance...[/dim]")

        if verbose:
            output_console.print()
            output_console.print("[bold]Scanner details:[/bold]")
            for info in engine.get_scanner_info():
                status = (
                    "[green]installed[/green]"
                    if info["installed"]
                    else "[yellow]not installed[/yellow]"
                )
                version = f" (v{info['version']})" if info["version"] else ""
                # A version is what the tool printed: show it as it is (#957).
                output_console.print(styled_text("  - {}: " + status + "{}", info["name"], version))


def _run_scan_with_progress(
    engine: ScanEngine,
    paths: list[Path],
    output_console: Console,
    scanner_names: list[str],
    show_progress: bool | list[str],
    aliases: dict[Path, Path],
) -> AggregatedScanResult:
    """Run the scan, with a live per-scanner progress display in human mode.

    ``aliases`` maps the ``--staged`` mirror directory to the repository root
    it copies, so path ignores match the staged files, not the temporary
    copies (#859).
    """
    # Track completed scanners for progress display
    completed_scanners: dict[str, float] = {}  # name -> duration in seconds
    total_scanners = len(scanner_names)
    scan_start_time = time_module.time()

    def format_duration(seconds: float) -> str:
        """Format duration as human readable string."""
        if seconds < 60:
            return f"{seconds:.1f}s"
        minutes = int(seconds // 60)
        secs = seconds % 60
        return f"{minutes}m {secs:.0f}s"

    def make_progress_text() -> Text:
        """Build progress display text."""
        text = Text()
        done_count = len(completed_scanners)
        elapsed = time_module.time() - scan_start_time
        text.append(f"Scanning {done_count}/{total_scanners} complete ", style="bold")
        text.append(f"({format_duration(elapsed)})\n\n", style="dim")
        for name in scanner_names:
            if name in completed_scanners:
                duration = completed_scanners[name]
                text.append("  [*] ", style="green bold")
                text.append(f"{name:<15}", style="green")
                text.append(f" done in {format_duration(duration)}\n", style="green")
            else:
                text.append("  [ ] ", style="yellow")
                text.append(f"{name:<15}", style="yellow")
                text.append(" running...\n", style="yellow dim")
        return text

    def on_scanner_complete(
        name: str,
        completed: int,
        total: int,
        result: object | None = None,
    ) -> None:
        """Callback when a scanner completes."""
        elapsed = time_module.time() - scan_start_time
        duration = elapsed
        # Prefer scanner-reported duration if available
        if result is not None and hasattr(result, "duration_ms"):
            try:
                duration_ms = float(getattr(result, "duration_ms", 0))
                if duration_ms > 0:
                    duration = duration_ms / 1000.0
            except (TypeError, ValueError):
                pass
        completed_scanners[name] = duration
        if show_progress and live:
            live.update(Spinner("dots", text=make_progress_text()))

    # Run scan with progress indicator
    if show_progress:
        output_console.print()
        live = Live(
            Spinner("dots", text=make_progress_text()),
            console=output_console,
            refresh_per_second=10,
        )
        with live:
            result = engine.scan(paths, on_scanner_complete=on_scanner_complete, aliases=aliases)
        output_console.print()
    else:
        live = None
        result = engine.scan(paths, aliases=aliases)
    return result


def _warn_skipped_scanners(result: AggregatedScanResult) -> None:
    """Surface scanners skipped for a missing binary on stderr in every mode."""
    # A default-set scanner skipped for a missing binary (no auto-install) must
    # be visible in every output mode; stderr keeps --json/--sarif stdout
    # parseable (#641). Human mode additionally gets the Scanners Skipped panel.
    for skip_record in (r for r in result.results if r.skipped):
        _warn_stderr(skip_record.skip_reason or f"{skip_record.scanner_name} scanner was skipped")


def _warn_scanner_notices(result: AggregatedScanResult, json_output: bool, sarif: bool) -> None:
    """Put what the scanners had to say about their run on stderr, where stdout is a document.

    A skipped scanner is shown in every mode. A scanner's warnings are repeated under
    --json/--sarif only: human mode has the Scanner Warnings panel, and in the documents they
    are data, but stdout is usually redirected to a file, so stderr keeps them visible in CI
    logs without contaminating it.
    """
    _warn_skipped_scanners(result)
    if not _machine_mode(json_output, sarif):
        return
    for scan_result in result.results:
        for message in scan_result.warnings:
            _warn_stderr(f"{scan_result.scanner_name}: {strip_ansi(message)}")


def _render_results(
    result: AggregatedScanResult,
    exit_code: int,
    json_output: bool,
    sarif: bool,
    output_console: Console,
) -> None:
    """Emit the scan result as SARIF, JSON, or Rich human-readable output."""
    # Output results
    if sarif:
        print(format_sarif(result, exit_code=exit_code))
    elif json_output:
        print(format_json(result, exit_code=exit_code))
    else:
        format_rich(result, output_console)


def guard(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            help="Paths to scan (default: current directory)",
        ),
    ] = None,
    # Scanner selection
    gitleaks: Annotated[
        bool | None,
        typer.Option(
            "--gitleaks/--no-gitleaks",
            help="Use gitleaks scanner (auto-installs if missing)",
        ),
    ] = None,
    trufflehog: Annotated[
        bool | None,
        typer.Option(
            "--trufflehog/--no-trufflehog",
            help="Use trufflehog scanner (auto-installs if missing)",
        ),
    ] = None,
    detect_secrets: Annotated[
        bool | None,
        typer.Option(
            "--detect-secrets/--no-detect-secrets",
            help="Use detect-secrets scanner - the 'final boss' with 27+ detectors",
        ),
    ] = None,
    kingfisher: Annotated[
        bool | None,
        typer.Option(
            "--kingfisher/--no-kingfisher",
            help="Use Kingfisher scanner - Betterleaks and Veles rules, secret validation",
        ),
    ] = None,
    git_secrets: Annotated[
        bool | None,
        typer.Option(
            "--git-secrets/--no-git-secrets",
            help="Use git-secrets scanner - AWS credential detection, pre-commit hooks",
        ),
    ] = None,
    talisman: Annotated[
        bool | None,
        typer.Option(
            "--talisman/--no-talisman",
            help="Use Talisman scanner - ThoughtWorks secret scanner with entropy detection",
        ),
    ] = None,
    trivy: Annotated[
        bool | None,
        typer.Option(
            "--trivy/--no-trivy",
            help="Use Trivy scanner - Aqua Security comprehensive security scanner",
        ),
    ] = None,
    infisical: Annotated[
        bool | None,
        typer.Option(
            "--infisical/--no-infisical",
            help="Use Infisical scanner - 140+ secret types with git history support",
        ),
    ] = None,
    native_only: Annotated[
        bool,
        typer.Option(
            "--native-only",
            help="Only use native scanner (no external tools)",
        ),
    ] = False,
    # Scan options
    staged: Annotated[
        bool,
        typer.Option(
            "--staged",
            "-s",
            help="Only scan staged files (for pre-commit hooks)",
        ),
    ] = False,
    pr_base: Annotated[
        str | None,
        typer.Option(
            "--pr-base",
            help="Scan all files changed since this base branch/commit (for CI, e.g., 'origin/main')",
        ),
    ] = None,
    history: Annotated[
        bool,
        typer.Option(
            "--history",
            "-H",
            help="Scan git history for previously committed secrets",
        ),
    ] = False,
    entropy: Annotated[
        bool | None,
        typer.Option(
            "--entropy/--no-entropy",
            "-e",
            help="Entropy detection: --entropy scans all files, --no-entropy disables it "
            "entirely (default: env files only)",
        ),
    ] = None,
    skip_clear: Annotated[
        bool | None,
        typer.Option(
            "--skip-clear/--no-skip-clear",
            help="Skip .clear files from scanning (default: scan them)",
        ),
    ] = None,
    skip_duplicate: Annotated[
        bool | None,
        typer.Option(
            "--skip-duplicate/--no-skip-duplicate",
            help="Show only unique secrets by value (ignore scanner source and location)",
        ),
    ] = None,
    skip_encrypted: Annotated[
        bool | None,
        typer.Option(
            "--skip-encrypted/--no-skip-encrypted",
            help="Skip findings from encrypted files (dotenvx/SOPS markers detected)",
        ),
    ] = None,
    skip_gitignored: Annotated[
        bool | None,
        typer.Option(
            "--skip-gitignored/--no-skip-gitignored",
            help="Skip findings from files in .gitignore (uses git check-ignore)",
        ),
    ] = None,
    # Installation options
    auto_install: Annotated[
        bool,
        typer.Option(
            "--auto-install/--no-auto-install",
            help="Auto-install missing scanner binaries",
        ),
    ] = True,
    # Output options
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help="Output results as JSON",
        ),
    ] = False,
    sarif: Annotated[
        bool,
        typer.Option(
            "--sarif",
            help="Output results as SARIF (for GitHub/GitLab Code Scanning)",
        ),
    ] = False,
    ci: Annotated[
        bool,
        typer.Option(
            "--ci",
            help="CI mode: strict exit codes, no colors",
        ),
    ] = False,
    # Severity threshold
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Minimum severity to cause non-zero exit (critical|high|medium|low)",
        ),
    ] = None,
    # Verbosity
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-v",
            help="Show detailed output including scanner info",
        ),
    ] = False,
    # Config file
    config_file: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to envdrift.toml config file (auto-detected if not specified)",
        ),
    ] = None,
) -> None:
    """Scan for unencrypted secrets and policy violations.

    This command provides defense-in-depth by detecting secrets that may have
    slipped through other guardrails (git hooks, CI checks).

    \b
    Exit codes:
      0 - No blocking findings
      1 - Critical severity findings detected
      2 - High severity findings detected
      3 - Medium severity findings detected
      4 - Low severity findings detected
      5 - Scan incomplete: a selected scanner failed to run
      6 - Operational error (bad config, invalid path or flags)

    \b
    Examples:
      envdrift guard                     # Basic scan with native + gitleaks
      envdrift guard --native-only       # No external dependencies
      envdrift guard --history           # Include git history
      envdrift guard --ci --fail-on high # CI mode, fail on high+ severity
      envdrift guard --json              # JSON output for automation
      envdrift guard ./src ./config      # Scan specific directories
    """
    _warn_sarif_overrides_json(json_output, sarif)

    # Staged-mirror state (set only by the --staged branch): the temp dir
    # holding the staged index blobs, the mirror-path -> display-path map
    # used to rewrite finding locations after the scan (#476), and the
    # mirror -> repository map path ignores are matched through (#859).
    staged_tmpdir: tempfile.TemporaryDirectory | None = None
    staged_display_paths: dict[Path, Path] = {}
    staged_aliases: dict[Path, Path] = {}

    # Handle --staged flag (pre-commit mode)
    if staged:
        staged_tmpdir, paths, staged_display_paths, staged_aliases = _collect_staged_targets(
            json_output, sarif
        )
    # Handle --pr-base flag (CI mode for PRs)
    elif pr_base:
        paths = _collect_pr_base_targets(pr_base, json_output, sarif)
    # Default behavior: use provided paths or current directory
    else:
        paths = _validate_target_paths(paths, json_output, sarif)

    # Load configuration from envdrift.toml (a bad/missing --config exits
    # cleanly via _load_guard_config instead of a Rich traceback; see #413).
    file_config = _load_guard_config(config_file, json_output, sarif)
    guard_cfg = file_config.guard

    fail_severity = _resolve_fail_severity(fail_on, guard_cfg, json_output, sarif)

    selection = _resolve_scanner_selection(
        gitleaks=gitleaks,
        trufflehog=trufflehog,
        detect_secrets=detect_secrets,
        kingfisher=kingfisher,
        git_secrets=git_secrets,
        talisman=talisman,
        trivy=trivy,
        infisical=infisical,
        native_only=native_only,
        guard_cfg=guard_cfg,
    )

    allowed_clear_files, combined_files, mapped_env_files = _collect_policy_file_lists(
        file_config, staged_display_paths, json_output, sarif
    )

    config = _build_engine_config(
        selection=selection,
        auto_install=auto_install,
        history=history,
        entropy=entropy,
        skip_clear=skip_clear,
        skip_duplicate=skip_duplicate,
        skip_encrypted=skip_encrypted,
        skip_gitignored=skip_gitignored,
        fail_severity=fail_severity,
        guard_cfg=guard_cfg,
        allowed_clear_files=allowed_clear_files,
        combined_files=combined_files,
        mapped_env_files=mapped_env_files,
    )

    output_console = _make_output_console(ci, json_output, sarif)
    engine = _create_scan_engine(config, json_output, sarif)
    _refuse_unsupported_history(config, engine, json_output, sarif)
    _print_combined_files_warnings(combined_files, engine, json_output, sarif)

    # Show scanner info in verbose mode or when running interactively
    scanner_names = [s.name for s in engine.scanners]
    show_progress = not _machine_mode(json_output, sarif) and scanner_names
    _print_scan_header(output_console, engine, scanner_names, show_progress, verbose)

    try:
        result = _run_scan_with_progress(
            engine, paths, output_console, scanner_names, show_progress, staged_aliases
        )
        if staged_display_paths:
            # Findings point into the staged mirror; rewrite them to the real
            # cwd-relative repo paths before any output (#476).
            result = _remap_finding_paths(result, staged_display_paths)
    finally:
        if staged_tmpdir is not None:
            staged_tmpdir.cleanup()

    _warn_scanner_notices(result, json_output, sarif)

    # One source of truth for the verdict (#478): compute the effective exit
    # code BEFORE rendering, so the machine-readable documents carry the exact
    # code the process returns. In CI mode the --fail-on threshold applies
    # (severity-derived codes keep CRITICAL=1/HIGH=2/MEDIUM=3/LOW=4 distinct,
    # #413); in any mode a run that would otherwise pass while a selected
    # scanner RAN AND FAILED exits 5 (scan incomplete) instead of the
    # all-clear 0.
    exit_code = result.effective_exit_code(fail_severity if ci else None)

    _render_results(result, exit_code, json_output, sarif, output_console)

    if exit_code != 0:
        raise typer.Exit(code=exit_code)

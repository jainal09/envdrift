"""Tests for native scanner module."""

from __future__ import annotations

import errno
import json
import os
import stat
import subprocess
import sys
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from typing import NamedTuple

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.scanner import _native_io as native_io
from envdrift.scanner import native as native_module
from envdrift.scanner._native_io import (
    NATIVE_MAX_SCAN_BYTES,
    FileTooLargeError,
    read_raw_scannable_bytes,
)
from envdrift.scanner.base import FindingSeverity
from envdrift.scanner.engine import GuardConfig, ScanEngine
from envdrift.scanner.native import _ENV_FILE_PATHSPECS, NativeScanner, _complete_paths


def _native_io_os(**replaced: object) -> SimpleNamespace:
    """The ``os`` module as ``_native_io`` sees it, with some of its functions replaced.

    Swapped in for that one module, so nothing else that uses ``os`` meanwhile is affected.
    """
    names = ("open", "fdopen", "fstat", "close", "O_RDONLY")
    return SimpleNamespace(**{**{name: getattr(os, name) for name in names}, **replaced})


# Where this platform lists the open descriptors of the process, if it does.
_FD_DIR = next((Path(path) for path in ("/proc/self/fd", "/dev/fd") if Path(path).is_dir()), None)


class TestNativeScanner:
    """Tests for NativeScanner class."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    @pytest.fixture
    def scanner_with_entropy(self) -> NativeScanner:
        """Create a scanner with entropy checking enabled."""
        return NativeScanner(check_entropy=True, entropy_threshold=4.0)

    def test_scanner_properties(self, scanner: NativeScanner):
        """Test scanner name and description."""
        assert scanner.name == "native"
        assert "Built-in" in scanner.description
        assert scanner.is_installed() is True

    @pytest.mark.parametrize(
        "bad",
        [float("nan"), float("inf"), float("-inf"), "nan", "inf"],
        ids=["nan", "inf", "neg-inf", "str-nan", "str-inf"],
    )
    def test_non_finite_entropy_threshold_rejected_at_construction(self, bad):
        """#478 review: nan/inf pass float() but disable every entropy
        comparison; direct SDK construction must fail fast like the config layer."""
        with pytest.raises(ValueError, match="finite"):
            NativeScanner(check_entropy=True, entropy_threshold=bad)

    def test_scan_empty_directory(self, scanner: NativeScanner, tmp_path: Path):
        """Test scanning an empty directory."""
        result = scanner.scan([tmp_path])

        assert result.scanner_name == "native"
        assert result.findings == []
        assert result.files_scanned == 0
        assert result.error is None

    def test_scan_nonexistent_path(self, scanner: NativeScanner):
        """Test scanning a nonexistent path."""
        result = scanner.scan([Path("/nonexistent/path/12345")])

        assert result.findings == []
        assert result.files_scanned == 0

    def test_a_file_over_the_size_limit_is_reported_and_not_counted(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A file the scanner never read must not pass for a clean, scanned one (#933).

        Its start is text: past it the file is sparse, NULs that would make it look binary.
        """
        dump = tmp_path / "dump.sql"
        dump.write_text(
            "GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" + "-- row\n" * 2048
        )
        with dump.open("ab") as stream:
            stream.truncate(NATIVE_MAX_SCAN_BYTES + 1)

        result = scanner.scan([dump])

        assert result.findings == []
        assert result.files_scanned == 0
        assert any("dump.sql" in warning for warning in result.warnings), result.warnings

    def test_a_utf16_file_over_the_size_limit_is_reported_too(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Its NULs would pass it for binary, but its BOM shows it is text (#477, #933)."""
        dump = tmp_path / "dump.txt"
        dump.write_bytes(("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" * 256).encode("utf-16"))
        with dump.open("ab") as stream:
            stream.truncate(NATIVE_MAX_SCAN_BYTES + 1)

        result = scanner.scan([dump])

        assert result.files_scanned == 0
        assert any("dump.txt" in warning for warning in result.warnings), result.warnings

    def test_a_binary_file_over_the_size_limit_is_skipped_as_any_binary_file(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """No warning for it: the scanner skips a binary file whatever its size (#933)."""
        blob = tmp_path / "model.bin"
        blob.write_bytes(bytes(range(256)) * 32)
        with blob.open("ab") as stream:
            stream.truncate(NATIVE_MAX_SCAN_BYTES + 1)

        result = scanner.scan([blob])

        assert result.findings == []
        assert result.warnings == []
        assert result.files_scanned == 1

    def test_guard_says_which_file_it_did_not_scan_for_its_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """In --json the warning names it, the file is not counted, and the exit stays 0 (#933)."""
        dump = tmp_path / "dump.sql"
        dump.write_text(
            "GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" + "-- row\n" * 2048
        )
        with dump.open("ab") as stream:
            stream.truncate(NATIVE_MAX_SCAN_BYTES + 1)
        monkeypatch.chdir(tmp_path)

        result = CliRunner().invoke(app, ["guard", "dump.sql", "--native-only", "--json"])

        assert result.exit_code == 0, result.output
        (native,) = json.loads(result.stdout)["scanner_results"]
        assert native["files_scanned"] == 0
        assert native["warnings"] == [
            "Not scanned: dump.sql is larger than the native scanner's 10 MiB limit. Scan it "
            "with another scanner, or add it to [guard] ignore_paths to skip it on purpose."
        ]


class _GitFailure(NamedTuple):
    """How the stand-in for git fails a listing (#910).

    ``listing`` is "untracked" (``git ls-files --others`` without ``--ignored``) or "ignored"
    (with it). The stand-in writes ``prints`` (a printf format) for those calls, then fails, or
    with ``hangs`` sleeps past any timeout.
    """

    listing: str
    prints: str = ""
    hangs: bool = False


def _git(cwd: Path, *args: str) -> None:
    """Run git in ``cwd`` with a throwaway identity and no commit signing."""
    config = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *config, *args], cwd=cwd, check=True, capture_output=True)


class TestNativeScannerInternals:
    """Tests for internal native scanner behaviors."""

    def test_collect_files_handles_permission_error(self, tmp_path: Path, monkeypatch):
        """Permission errors during rglob return empty results."""
        scanner = NativeScanner()

        def raise_permission(self, _pattern: str):
            raise PermissionError("nope")

        monkeypatch.setattr(Path, "rglob", raise_permission)
        assert scanner._collect_files(tmp_path) == []

    def test_collect_files_sorts_nul_delimited_git_results(self, tmp_path: Path, monkeypatch):
        """Git collection uses NUL output so quoted or newline-containing paths stay intact (#576)."""
        import subprocess

        scanner = NativeScanner()

        (tmp_path / "a.txt").touch()
        (tmp_path / "b.txt").touch()
        (tmp_path / ".env.a").touch()
        (tmp_path / ".env.z").touch()
        calls: list[list[str]] = []

        outputs = iter(("b.txt\0a.txt\0", ".env.z\0.env.a\0", ".env.z\0.env.a\0"))

        def mock_run(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=next(outputs), stderr="")

        monkeypatch.setattr(subprocess, "run", mock_run)

        files = scanner._collect_files(tmp_path)
        expected = sorted(
            {tmp_path / "a.txt", tmp_path / "b.txt", tmp_path / ".env.a", tmp_path / ".env.z"},
            key=lambda p: str(p),
        )

        assert files == expected
        assert len(calls) == 3
        assert all("-z" in cmd for cmd in calls)
        _, ordinary_untracked, ignored_env = calls
        assert "--" not in ordinary_untracked
        assert ignored_env[-3:] == ["--", *_ENV_FILE_PATHSPECS]

    @pytest.mark.skipif(os.name == "nt", reason="Windows filenames cannot contain arbitrary bytes")
    def test_collect_files_round_trips_non_utf8_git_paths(self, tmp_path: Path):
        """Raw Git pathname bytes must map back to the file on disk (#576)."""
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "core.quotepath", "true")
        raw_directory_name = os.fsdecode(b"secrets-\xff")
        env_file = tmp_path / raw_directory_name / ".env"
        try:
            env_file.parent.mkdir()
        except OSError as exc:
            if exc.errno == errno.EILSEQ:
                pytest.skip("filesystem does not support non-UTF-8 filename bytes")
            raise
        env_file.write_bytes(b"TOKEN=secret\n")
        git("add", "-A")

        collected = NativeScanner()._collect_files(tmp_path)

        assert env_file in collected

    def test_collect_files_includes_gitignored_env_secret(self, tmp_path: Path):
        """A gitignored, untracked, plaintext .env secret must still be collected.

        Partial-encryption secret files are typically gitignored and left as
        plaintext on disk after `pull-partial`. They must never slip through the
        secret scan just because git is told to ignore them.
        """
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")

        # .env.production.secret is gitignored and never committed; on disk it is
        # plaintext (as it would be right after `envdrift pull-partial`).
        (tmp_path / ".gitignore").write_text(".env.production.secret\n")
        (tmp_path / ".env.production.secret").write_text("API_KEY=plaintext-leak\n")
        (tmp_path / "tracked.txt").write_text("hello\n")
        git("add", ".gitignore", "tracked.txt")
        git("commit", "-m", "init")

        scanner = NativeScanner()
        collected = scanner._collect_files(tmp_path)

        assert (tmp_path / ".env.production.secret").resolve() in {p.resolve() for p in collected}

    def test_collect_files_includes_untracked_non_env_files_but_respects_gitignore(
        self, tmp_path: Path
    ):
        """Untracked commit candidates are scanned regardless of filename.

        The native scanner used to ask Git only for untracked .env-shaped paths,
        so a secret in config.txt or settings.yaml produced a clean exit. Gitignored
        non-env files remain an explicit repository opt-out, while the existing
        ignored-env safety pass still includes plaintext secret stores.
        """
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        (tmp_path / ".gitignore").write_text("ignored.txt\n.env.production.secret\n")
        git("add", ".gitignore")

        untracked = tmp_path / "config.txt"
        oversized = tmp_path / "big-output.txt"
        ignored_non_env = tmp_path / "ignored.txt"
        ignored_env = tmp_path / ".env.production.secret"
        untracked.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")
        oversized.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")
        with oversized.open("ab") as stream:
            stream.truncate(NATIVE_MAX_SCAN_BYTES + 1)
        ignored_non_env.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")
        ignored_env.write_text("API_KEY=plaintext-leak\n")

        collected = {path.resolve() for path in NativeScanner()._collect_files(tmp_path)}

        assert untracked.resolve() in collected
        assert oversized.resolve() in collected
        assert ignored_non_env.resolve() not in collected
        assert ignored_env.resolve() in collected

        result = NativeScanner().scan([tmp_path])
        finding_paths = {finding.file_path.resolve() for finding in result.findings}
        assert untracked.resolve() in finding_paths
        assert oversized.resolve() not in finding_paths

    @staticmethod
    def _repo_whose_git_fails(tmp_path: Path, monkeypatch, failure: _GitFailure) -> Path:
        """A repository, and a stand-in for git first on PATH that fails one of its listings.

        The stand-in fails the listing as ``failure`` says and hands every other call to the
        real git.
        """
        import shutil

        real_git = shutil.which("git")
        if real_git is None:
            pytest.skip("git not available")
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run([real_git, "init", "-q"], cwd=repo, check=True)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        git = bin_dir / "git"
        git.write_text(
            "#!/bin/sh\n"
            "others=0; ignored=0\n"
            'for a in "$@"; do\n'
            '  [ "$a" = "--others" ] && others=1\n'
            '  [ "$a" = "--ignored" ] && ignored=1\n'
            "done\n"
            f"if [ $others = 1 ] && [ $ignored = {int(failure.listing == 'ignored')} ]; then\n"
            f"  printf '{failure.prints}'\n"
            + (
                "  exec sleep 10\n"
                if failure.hangs
                else '  echo "fatal: simulated failure" >&2; exit 128\n'
            )
            + "fi\n"
            f'exec "{real_git}" "$@"\n'
        )
        git.chmod(0o755)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        return repo

    @pytest.mark.skipif(sys.platform == "win32", reason="the stand-in for git is a shell script")
    @pytest.mark.parametrize(
        ("failing", "unlisted"),
        [("untracked", "the untracked files"), ("ignored", "the ignored .env files")],
    )
    def test_files_git_cannot_list_fail_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: str, unlisted: str
    ):
        """The files git did list are scanned, and the scan fails for the rest (#910).

        A secret in a file git did not list used to pass the scan without a word.
        """
        repo = self._repo_whose_git_fails(tmp_path, monkeypatch, _GitFailure(failing))
        untracked = repo / "config.txt"
        untracked.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")

        result = NativeScanner().scan([repo])

        assert result.error == (
            f"git could not list files in {repo.resolve()}: {unlisted}: fatal: simulated failure"
        )
        reported = {finding.file_path.resolve() for finding in result.findings}
        if failing == "ignored":
            assert untracked.resolve() in reported

    @pytest.mark.skipif(sys.platform == "win32", reason="the stand-in for git is a shell script")
    @pytest.mark.parametrize(
        ("hangs", "failure"),
        [(False, "fatal: simulated failure"), (True, "timed out after 1s")],
        ids=["failed", "timed-out"],
    )
    def test_files_git_listed_before_it_failed_are_scanned(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hangs: bool, failure: str
    ):
        """Every path git ended with its NUL before it failed is scanned; one cut short is not.

        The scan still fails for the files git never listed (#910).
        """
        monkeypatch.setattr(native_module, "_GIT_LIST_TIMEOUT_SECONDS", 1)
        repo = self._repo_whose_git_fails(
            tmp_path, monkeypatch, _GitFailure("untracked", "listed.txt\\000cut.txt", hangs)
        )
        for name in ("listed.txt", "cut.txt"):
            (repo / name).write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")

        result = NativeScanner().scan([repo])

        assert result.error == (
            f"git could not list files in {repo.resolve()}: the untracked files: {failure}"
        )
        assert {finding.file_path.name for finding in result.findings} == {"listed.txt"}

    @pytest.mark.skipif(sys.platform == "win32", reason="the stand-in for git is a shell script")
    def test_guard_does_not_pass_files_git_cannot_list(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """A clean scan of what git listed is no pass when git could not list the rest (#910)."""
        repo = self._repo_whose_git_fails(tmp_path, monkeypatch, _GitFailure("untracked"))
        (repo / "config.txt").write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")

        result = ScanEngine(GuardConfig(use_gitleaks=False)).scan([repo])

        assert result.exit_code == 5
        assert [r.error is not None for r in result.results] == [True]

    @pytest.mark.parametrize(
        ("variable", "location"),
        [
            ("GIT_DIR", ".git"),
            ("GIT_INDEX_FILE", ".git/index"),
            ("GIT_WORK_TREE", "."),
            ("GIT_COMMON_DIR", ".git"),
        ],
    )
    def test_git_lists_the_repository_the_directory_is_in(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variable: str, location: str
    ):
        """The git location variables, which a git hook exports, do not change what git lists.

        Inherited from a hook in another repository, they made git read that repository's index,
        work tree or exclude file. A tracked file that .gitignore matches, or an untracked file
        that only the other repository excludes, then went unscanned, with no error.
        """
        import shutil

        if shutil.which("git") is None:
            pytest.skip("git not available")

        other = tmp_path / "other"
        other.mkdir()
        _git(other, "init", "-q")
        (other / "readme.txt").write_text("hello\n")
        _git(other, "add", "readme.txt")
        _git(other, "commit", "-qm", "init")
        info = other / ".git" / "info"
        info.mkdir(exist_ok=True)
        with (info / "exclude").open("a") as exclude:
            exclude.write("untracked.txt\n")
        scanned = tmp_path / "scanned"
        scanned.mkdir()
        _git(scanned, "init", "-q")
        (scanned / ".gitignore").write_text("secrets.txt\n")
        (scanned / "secrets.txt").write_text("GITHUB_TOKEN=ghp_" + "x" * 36 + "\n")
        (scanned / "untracked.txt").write_text("GITHUB_TOKEN=ghp_" + "y" * 36 + "\n")
        _git(scanned, "add", ".gitignore")
        _git(scanned, "add", "--force", "secrets.txt")
        _git(scanned, "commit", "-qm", "init")
        monkeypatch.setenv(variable, str(other / location))

        result = NativeScanner().scan([scanned])

        assert result.error is None
        found = {finding.file_path.name for finding in result.findings}
        assert {"secrets.txt", "untracked.txt"} <= found

    def test_git_lists_a_subdirectory_of_a_linked_worktree_from_its_hook(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """In a linked worktree, git exports GIT_DIR and GIT_INDEX_FILE to every hook.

        With GIT_DIR set, git took the scanned subdirectory as the top of the work tree and read
        the index paths against it. A tracked file that src/.gitignore matches went unscanned.
        """
        import shutil

        if shutil.which("git") is None:
            pytest.skip("git not available")

        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        _git(repo, "init", "-q")
        (repo / "src" / ".gitignore").write_text("secrets.txt\n")
        (repo / "src" / "secrets.txt").write_text("GITHUB_TOKEN=ghp_" + "x" * 36 + "\n")
        _git(repo, "add", "src/.gitignore")
        _git(repo, "add", "--force", "src/secrets.txt")
        _git(repo, "commit", "-qm", "init")
        worktree = tmp_path / "worktree"
        _git(repo, "worktree", "add", "-q", str(worktree))
        # The worktree's .git file names its git directory, which is what git exports to its hooks.
        git_dir = Path((worktree / ".git").read_text().split(":", 1)[1].strip())
        monkeypatch.setenv("GIT_DIR", str(git_dir))
        monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "index"))

        result = NativeScanner().scan([worktree / "src"])

        assert result.error is None
        assert "secrets.txt" in {finding.file_path.name for finding in result.findings}

    @pytest.mark.parametrize(
        ("output", "paths"),
        [
            ("a.txt\0sub/b.env\0", ["a.txt", "sub/b.env"]),
            ("a.txt\0cut", ["a.txt"]),
            (b"a.txt\0caf\xe9.env\0cu", ["a.txt", "caf\udce9.env"]),
            ("", []),
            (None, []),
        ],
        ids=["complete", "cut-short", "bytes-not-utf8", "empty", "none"],
    )
    def test_complete_paths_are_those_their_nul_ends(self, output, paths):
        """A listing killed by its timeout hands over bytes on POSIX and text on Windows."""
        assert _complete_paths(output) == paths

    def test_collect_files_includes_gitignored_mapped_env_file(self, tmp_path: Path):
        """A gitignored custom env filename from vault.sync must still be collected."""
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")

        mapped_env = tmp_path / "postgresql.env"
        (tmp_path / ".gitignore").write_text("postgresql.env\n")
        mapped_env.write_text("POSTGRES_PASSWORD=plaintext-leak\n")
        (tmp_path / "tracked.txt").write_text("hello\n")
        git("add", ".gitignore", "tracked.txt")
        git("commit", "-m", "init")

        scanner = NativeScanner(mapped_env_files=[str(mapped_env)])
        collected = {p.resolve() for p in scanner._collect_files(tmp_path)}

        assert mapped_env.resolve() in collected

    def test_collect_files_finds_relative_mapped_file_in_subdir_scan(
        self, tmp_path: Path, monkeypatch
    ):
        """A relative mapped path is found when scanning its subdirectory.

        Regression: relative mapped paths used to be re-rooted under each scan
        directory, so ``guard secrets/postgresql`` looked for
        ``secrets/postgresql/secrets/postgresql/postgresql.env`` and missed it.
        """
        service_dir = tmp_path / "secrets" / "postgresql"
        service_dir.mkdir(parents=True)
        mapped_env = service_dir / "postgresql.env"
        mapped_env.write_text("POSTGRES_PASSWORD=plaintext-leak\n")

        monkeypatch.chdir(tmp_path)
        # Path is relative to cwd, as guard would pass it.
        scanner = NativeScanner(mapped_env_files=["secrets/postgresql/postgresql.env"])

        # Scanning the service subdirectory still collects the mapped file.
        collected = {p.resolve() for p in scanner._collect_files(service_dir)}
        assert mapped_env.resolve() in collected
        assert scanner._is_env_file(mapped_env)

    def test_collect_files_excludes_gitignored_env_keys(self, tmp_path: Path):
        """A gitignored .env.keys must NOT be collected — that is its correct state.

        .env.keys is dotenvx's private-key file: always plaintext, meant to stay
        local-only. Now that `push` gitignores it, scanning it would wrongly flag a
        properly-configured project. A gitignored secret file is still collected.
        """
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")

        (tmp_path / ".gitignore").write_text(".env.keys\n.env.production.secret\n")
        (tmp_path / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc123\n")
        (tmp_path / ".env.production.secret").write_text("API_KEY=plaintext-leak\n")
        (tmp_path / "tracked.txt").write_text("hello\n")
        git("add", ".gitignore", "tracked.txt")
        git("commit", "-m", "init")

        scanner = NativeScanner()
        collected = {p.resolve() for p in scanner._collect_files(tmp_path)}

        # Gitignored private-key file is excluded...
        assert (tmp_path / ".env.keys").resolve() not in collected
        # ...but a gitignored secret file is still scanned.
        assert (tmp_path / ".env.production.secret").resolve() in collected

    def test_collect_files_includes_tracked_env_keys(self, tmp_path: Path):
        """A *tracked* (committed) .env.keys IS still collected — it is a real leak."""
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")

        # .env.keys committed to the repo — a private key leak that must be scanned.
        (tmp_path / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc123\n")
        git("add", ".env.keys")
        git("commit", "-m", "oops committed keys")

        scanner = NativeScanner()
        collected = {p.resolve() for p in scanner._collect_files(tmp_path)}

        assert (tmp_path / ".env.keys").resolve() in collected

    def test_collect_files_includes_staged_env_keys(self, tmp_path: Path):
        """A staged (git add'd, not yet committed) .env.keys IS collected — still a leak.

        The ignored-pass exclusion must not hide a key that is on its way into a
        commit. `git ls-files` reports the index, so a staged .env.keys — even one
        force-added past .gitignore — is picked up via Method 1.
        """
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")

        # .env.keys is gitignored but force-staged — about to be committed.
        (tmp_path / ".gitignore").write_text(".env.keys\n")
        (tmp_path / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc123\n")
        git("add", "-f", ".env.keys")

        scanner = NativeScanner()
        collected = {p.resolve() for p in scanner._collect_files(tmp_path)}

        assert (tmp_path / ".env.keys").resolve() in collected

    def test_collect_files_fallback_sorts_results(self, tmp_path: Path):
        """Fallback file collection returns deterministically ordered results."""
        scanner = NativeScanner()

        (tmp_path / "z").mkdir()
        (tmp_path / "a").mkdir()
        (tmp_path / "z" / "b.txt").write_text("x")
        (tmp_path / "a" / "c.txt").write_text("x")

        files = scanner._collect_files_fallback(tmp_path)
        expected = sorted(files, key=lambda p: str(p))

        assert files == expected

    def test_should_ignore_handles_outside_base(self):
        """A file that cannot be placed below the base is matched by its name."""
        scanner = NativeScanner(ignore_patterns=["secret.txt"])
        assert scanner._should_ignore(Path("/outside/secret.txt"), Path("/base")) is True

    def test_should_ignore_matches_path_parts(self, tmp_path: Path):
        """Ignore patterns match individual path parts."""
        scanner = NativeScanner(ignore_patterns=["secrets"])
        file_path = tmp_path / "nested" / "secrets" / "file.txt"
        assert scanner._should_ignore(file_path, tmp_path) is True

    def test_scan_file_handles_read_errors(self, tmp_path: Path, monkeypatch):
        """Read failures return no findings."""
        scanner = NativeScanner()
        file_path = tmp_path / "config.py"
        file_path.write_text("GITHUB_TOKEN=ghp_" + "x" * 36 + "\n")
        assert scanner._scan_file(file_path), "the token must be found when the file can be read"
        original_open = os.open

        def raise_error(path, *args, **kwargs):
            if Path(path) == file_path:
                raise OSError("boom")
            return original_open(path, *args, **kwargs)

        monkeypatch.setattr(os, "open", raise_error)
        assert scanner._scan_file(file_path) == []

    def test_read_scannable_content_bounds_a_file_that_grows_after_the_size_check(
        self, tmp_path: Path, monkeypatch
    ):
        """The read cap still holds if a file grows between the size check and the read.

        The file is reported as too large, as one that was already would be (#933).
        """
        file_path = tmp_path / "growing.txt"
        file_path.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" * 256)
        with file_path.open("ab") as stream:
            stream.truncate(NATIVE_MAX_SCAN_BYTES + 1)

        def report_small_size(descriptor: int):
            return SimpleNamespace(st_size=1, st_mode=os.fstat(descriptor).st_mode)

        monkeypatch.setattr(native_io, "os", _native_io_os(fstat=report_small_size))
        with pytest.raises(FileTooLargeError):
            NativeScanner._read_scannable_content(file_path)

    def test_read_scannable_content_skips_a_file_that_is_no_regular_file_once_opened(
        self, tmp_path: Path, monkeypatch
    ):
        """A file swapped for a named pipe after the first check is caught on its descriptor."""
        file_path = tmp_path / "swapped.txt"
        file_path.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")

        def report_a_pipe(descriptor: int):
            return SimpleNamespace(st_size=0, st_mode=stat.S_IFIFO | 0o644)

        monkeypatch.setattr(native_io, "os", _native_io_os(fstat=report_a_pipe))
        assert NativeScanner._read_scannable_content(file_path) is None

    @pytest.mark.skipif(_FD_DIR is None, reason="counts descriptors through /proc or /dev/fd")
    def test_a_path_that_turns_into_a_directory_after_the_stat_leaks_no_descriptor(
        self, tmp_path: Path, monkeypatch
    ):
        """Opening a directory succeeds, wrapping it does not: the descriptor must still be closed."""
        directory = tmp_path / "swapped.env"
        directory.mkdir()
        original_stat = Path.stat

        def report_a_regular_file(self: Path, *args, **kwargs):
            if self == directory:  # what stat saw just before the path became a directory
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=0)
            return original_stat(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", report_a_regular_file)
        assert _FD_DIR is not None
        before = len(list(_FD_DIR.iterdir()))

        for _ in range(50):
            assert read_raw_scannable_bytes(directory) is None

        assert len(list(_FD_DIR.iterdir())) == before

    def test_scan_file_skips_empty_content(self, tmp_path: Path):
        """Empty files return no findings."""
        scanner = NativeScanner()
        file_path = tmp_path / "empty.txt"
        file_path.write_text("")
        assert scanner._scan_file(file_path) == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes need a POSIX file system")
class TestNamedPipes:
    """A named pipe has no size, and opening it blocks until a writer opens the other end (#863).

    Except for the first, every check runs in a child process with a timeout, so a scan that
    blocks fails the test instead of hanging the suite.
    """

    def test_a_named_pipe_is_rejected_before_it_is_opened(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Opening the pipe is what blocks, so ``open`` fails the test instead of waiting."""
        pipe = tmp_path / "pipe.env"
        os.mkfifo(pipe)

        def refuse(path: object, *args: object, **kwargs: object):
            raise AssertionError(f"{path} must not be opened")

        monkeypatch.setattr(native_io, "os", _native_io_os(open=refuse))

        assert read_raw_scannable_bytes(pipe) is None

    READ = (
        "import sys; from pathlib import Path; "
        "from envdrift.scanner._native_io import read_raw_scannable_bytes; "
        "print(read_raw_scannable_bytes(Path(sys.argv[1])))"
    )
    # ``stat`` reports a regular file, as it did just before the file was swapped for a pipe.
    SWAPPED = (
        "import stat, sys; from pathlib import Path; from types import SimpleNamespace; "
        "from envdrift.scanner._native_io import read_raw_scannable_bytes; "
        "Path.stat = lambda self, *a, **k: SimpleNamespace(st_size=0, st_mode=stat.S_IFREG | 0o644); "
        "print(read_raw_scannable_bytes(Path(sys.argv[1])))"
    )
    SCAN = (
        "import sys; from pathlib import Path; from envdrift.scanner.native import NativeScanner; "
        "result = NativeScanner().scan([Path(sys.argv[1])]); "
        "print(result.error); print(sorted({f.file_path.name for f in result.findings}))"
    )

    @staticmethod
    def _run(code: str, target: Path) -> list[str]:
        import envdrift

        # The child imports the same package as this process.
        source = str(Path(envdrift.__file__).resolve().parents[1])
        env = {**os.environ, "PYTHONPATH": source}
        try:
            result = subprocess.run(
                [sys.executable, "-c", code, str(target)],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired:
            pytest.fail("the native scanner blocked on a named pipe")
        assert result.returncode == 0, result.stderr
        return result.stdout.strip().splitlines()

    def test_a_named_pipe_is_not_read(self, tmp_path: Path):
        pipe = tmp_path / "pipe.env"
        os.mkfifo(pipe)

        assert self._run(self.READ, pipe) == ["None"]

    def test_a_file_swapped_for_a_named_pipe_after_the_stat_is_not_read(self, tmp_path: Path):
        """The type is checked again on what was opened, which does not wait for a writer."""
        pipe = tmp_path / "pipe.env"
        os.mkfifo(pipe)

        assert self._run(self.SWAPPED, pipe) == ["None"]

    def test_a_symlink_to_a_named_pipe_is_not_read(self, tmp_path: Path):
        pipe = tmp_path / "pipe.env"
        os.mkfifo(pipe)
        link = tmp_path / "link.env"
        link.symlink_to(pipe)

        assert self._run(self.READ, link) == ["None"]

    def test_a_scan_of_a_directory_holding_a_named_pipe_finishes_and_scans_the_rest(
        self, tmp_path: Path
    ):
        os.mkfifo(tmp_path / "pipe.env")
        (tmp_path / "config.txt").write_text("GITHUB_TOKEN=ghp_" + "x" * 36 + "\n")

        error, found = self._run(self.SCAN, tmp_path)

        assert error == "None"
        assert found == "['config.txt']"

    def test_a_regular_file_and_a_symlink_to_one_are_still_read(self, tmp_path: Path):
        target = tmp_path / "real.env"
        target.write_bytes(b"X=1\n")
        link = tmp_path / "link.env"
        link.symlink_to(target)

        assert self._run(self.READ, target) == ["b'X=1\\n'"]
        assert self._run(self.READ, link) == ["b'X=1\\n'"]


class TestUnencryptedEnvDetection:
    """Tests for unencrypted .env file detection."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    def test_detects_unencrypted_env_file(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of unencrypted .env file."""
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://localhost/db\n")

        result = scanner.scan([tmp_path])

        assert len(result.findings) >= 1
        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 1
        assert unencrypted_findings[0].severity == FindingSeverity.HIGH

    def test_detects_unencrypted_env_production(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of unencrypted .env.production file."""
        env_file = tmp_path / ".env.production"
        env_file.write_text("SECRET_KEY=mysecret\n")

        result = scanner.scan([tmp_path])

        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 1

    def test_ignores_encrypted_dotenvx_file(self, scanner: NativeScanner, tmp_path: Path):
        """Test that encrypted dotenvx files are not flagged."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            """#/---[DOTENV_PUBLIC_KEY]---/
DOTENV_PUBLIC_KEY="abc123"
DATABASE_URL="encrypted:xyz789"
"""
        )

        result = scanner.scan([tmp_path])

        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 0

    def test_ignores_encrypted_sops_file(self, scanner: NativeScanner, tmp_path: Path):
        """Test that encrypted SOPS files are not flagged."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            """DATABASE_URL=ENC[AES256_GCM,data:xyz789]
sops:
    version: 3.7.0
"""
        )

        result = scanner.scan([tmp_path])

        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 0

    def test_ignores_env_example(self, scanner: NativeScanner, tmp_path: Path):
        """Test that .env.example files are ignored."""
        env_example = tmp_path / ".env.example"
        env_example.write_text("DATABASE_URL=\n")

        result = scanner.scan([tmp_path])

        assert len(result.findings) == 0

    def test_detects_unencrypted_mapped_env_file(self, tmp_path: Path):
        """Custom mapped dotenv files are subject to the unencrypted env rule."""
        env_file = tmp_path / "postgresql.env"
        env_file.write_text("POSTGRES_PASSWORD=plaintext-leak\n")

        scanner = NativeScanner(mapped_env_files=[str(env_file)])
        result = scanner.scan([tmp_path])

        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 1
        assert unencrypted_findings[0].file_path == env_file

    def test_ignores_encrypted_mapped_env_file(self, tmp_path: Path):
        """Encrypted custom mapped dotenv files are not flagged as plaintext."""
        env_file = tmp_path / "postgresql.env"
        env_file.write_text('POSTGRES_PASSWORD="encrypted:xyz789"\n')

        scanner = NativeScanner(mapped_env_files=[str(env_file)])
        result = scanner.scan([tmp_path])

        assert not [f for f in result.findings if f.rule_id == "unencrypted-env-file"]


class TestStructureAwareEncryptionDetection:
    """Structure-aware encryption marker detection (#348).

    A bare substring check (``"encrypted:" in content`` / ``"sops:" in content``)
    falsely treated plaintext that merely *mentions* a marker as encrypted, which
    suppressed the unencrypted-env-file / unencrypted-secret-file policy and hid a
    real leak. Detection must require the marker in its real structural position:
    the dotenvx marker in value position on an assignment line (never a comment),
    and SOPS via a canonical ``ENC[AES256_GCM,...]`` envelope or a top-level
    ``sops:`` metadata key.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    def test_comment_mentioning_marker_does_not_suppress(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A comment ``# ... not encrypted: true`` must NOT mark the file encrypted."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            "# this is not encrypted: true\nDATABASE_URL=postgres://user:hunter2@localhost/db\n"
        )

        result = scanner.scan([tmp_path])

        unencrypted = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted) == 1, "comment mentioning 'encrypted:' must not suppress the policy"

    def test_comment_marker_in_secret_file_still_flagged(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A plaintext .secret with a misleading comment stays unencrypted-secret-file."""
        secret = tmp_path / ".env.production.secret"
        secret.write_text("# this is not encrypted: true\nAPI_KEY=plaintext-leak\n")

        result = scanner.scan([tmp_path])

        secret_findings = [f for f in result.findings if f.rule_id == "unencrypted-secret-file"]
        assert len(secret_findings) == 1
        assert secret_findings[0].severity == FindingSeverity.CRITICAL

    def test_value_mentioning_marker_does_not_suppress(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A value like ``MESSAGE=not encrypted: yes`` must NOT mark the file encrypted."""
        env_file = tmp_path / ".env"
        env_file.write_text("MESSAGE=not encrypted: yes\nDB_PASSWORD=hunter2\n")

        result = scanner.scan([tmp_path])

        unencrypted = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted) == 1, "'encrypted:' mid-value must not suppress the policy"

    def test_loose_sops_substring_does_not_suppress(self, scanner: NativeScanner, tmp_path: Path):
        """A plaintext value mentioning ``sops:`` mid-line must NOT mark file encrypted."""
        env_file = tmp_path / ".env"
        env_file.write_text("NOTE=ask sops: about the deploy\nSECRET_KEY=plaintext-leak\n")

        result = scanner.scan([tmp_path])

        unencrypted = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted) == 1, "inline 'sops:' must not suppress the policy"

    def test_var_starting_with_sops_underscore_does_not_suppress(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A plaintext var like ``sops_token=...`` must NOT mark the file encrypted.

        Regression for the over-loose ``^sops[:_]`` marker: SOPS only emits
        ``sops_version`` / ``sops_mac`` keys in its dotenv metadata trailer, so a
        user var that merely *starts with* ``sops_`` (``sops_token``,
        ``sops_enabled``, ...) is plaintext and must still be flagged.
        """
        env_file = tmp_path / ".env"
        env_file.write_text("sops_token=plaintext-leak\nsops_enabled=true\n")

        result = scanner.scan([tmp_path])

        unencrypted = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted) == 1, "a var starting with 'sops_' must not suppress the policy"

    def test_comment_mentioning_enc_envelope_does_not_suppress(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A comment mentioning ``ENC[AES256_GCM,`` must NOT mark the file encrypted.

        Regression for the SOPS-envelope path being unfiltered for comments while
        the dotenvx path skipped them: a doc comment describing the SOPS ciphertext
        envelope must not suppress the unencrypted-env-file policy.
        """
        env_file = tmp_path / ".env"
        env_file.write_text(
            "# SOPS wraps ciphertext as ENC[AES256_GCM,data:...,type:str]\n"
            "DB_PASSWORD=plaintext-leak\n"
        )

        result = scanner.scan([tmp_path])

        unencrypted = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted) == 1, "a comment mentioning 'ENC[AES256_GCM,' must not suppress"

    def test_genuine_sops_dotenv_metadata_still_encrypted(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A real SOPS dotenv file (``sops_version=`` / ``sops_mac=`` trailer) stays encrypted."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            "DATABASE_URL=ENC[AES256_GCM,data:xyz789,type:str]\n"
            "sops_version=3.7.0\n"
            "sops_mac=ENC[AES256_GCM,data:abc,type:str]\n"
        )

        result = scanner.scan([tmp_path])

        assert not [f for f in result.findings if f.rule_id == "unencrypted-env-file"]

    def test_genuine_dotenvx_file_still_encrypted(self, scanner: NativeScanner, tmp_path: Path):
        """A real dotenvx-encrypted value (``KEY="encrypted:BASE64..."``) is still encrypted."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            '#/---[DOTENV_PUBLIC_KEY]---/\nDOTENV_PUBLIC_KEY="abc123"\n'
            'DATABASE_URL="encrypted:vault1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"\n'
        )

        result = scanner.scan([tmp_path])

        assert not [f for f in result.findings if f.rule_id == "unencrypted-env-file"]

    def test_genuine_sops_file_still_encrypted(self, scanner: NativeScanner, tmp_path: Path):
        """A real SOPS file (ENC[...] envelope + top-level sops:) is still encrypted."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            "DATABASE_URL=ENC[AES256_GCM,data:xyz789,type:str]\nsops:\n    version: 3.7.0\n"
        )

        result = scanner.scan([tmp_path])

        assert not [f for f in result.findings if f.rule_id == "unencrypted-env-file"]


class TestSopsMetadataPatternParity:
    """The scanner's per-line SOPS markers are derived from the canonical set.

    ``_native_filters._SOPS_METADATA_RES`` must not hand-copy the SOPS metadata
    regexes: it derives them from ``SOPSEncryptionBackend.SOPS_METADATA_PATTERNS``
    (the single source of truth, also aliased by ``core/encryption.py``). This
    pins that derivation so a future SOPS format variant added to the backend is
    honoured by the scanner automatically and the two paths can never silently
    diverge (which would re-classify a genuinely SOPS-encrypted file as plaintext
    and re-flag its ciphertext).
    """

    def test_scanner_markers_share_canonical_source_strings(self):
        """Each scanner marker's regex source equals a canonical backend source."""
        from envdrift.encryption.sops import SOPSEncryptionBackend
        from envdrift.scanner._native_filters import _SOPS_METADATA_RES

        canonical_sources = [p.pattern for p in SOPSEncryptionBackend.SOPS_METADATA_PATTERNS]
        scanner_sources = [p.pattern for p in _SOPS_METADATA_RES]

        # Same source strings, same order — derived, not independently authored.
        assert scanner_sources == canonical_sources
        # And the same count, so a new backend pattern can't be dropped on the floor.
        assert len(_SOPS_METADATA_RES) == len(SOPSEncryptionBackend.SOPS_METADATA_PATTERNS)

    def test_scanner_recognizes_every_canonical_metadata_marker(self):
        """Every canonical SOPS metadata line the backend recognizes, the scanner does too.

        Parity check: feed each backend pattern a minimal line it is meant to match
        and assert the scanner's per-line ``_line_is_sops_metadata`` agrees. Without
        the derivation (hand-copied patterns), adding a backend variant would break
        this; with it, the scanner stays in lockstep.
        """
        from envdrift.encryption.sops import SOPSEncryptionBackend
        from envdrift.scanner._native_filters import _line_is_sops_metadata

        # One representative line per canonical metadata marker (matched per-line).
        canonical_marker_lines = [
            "sops:",  # YAML top-level mapping key
            '  "sops":',  # JSON key (indented)
            "sops_version=3.7.0",  # dotenv trailer
            "sops_mac=ENC[AES256_GCM,data:abc,type:str]",  # dotenv MAC
        ]
        # Sanity: the fixture covers every canonical pattern (drift guard).
        assert len(canonical_marker_lines) == len(SOPSEncryptionBackend.SOPS_METADATA_PATTERNS)

        for line in canonical_marker_lines:
            assert _line_is_sops_metadata(line), (
                f"scanner must recognize SOPS marker line: {line!r}"
            )

    def test_scanner_markers_drop_multiline_flag_for_per_line_match(self):
        """Scanner patterns are recompiled without re.MULTILINE for ``.match()`` use.

        The canonical patterns carry ``re.MULTILINE`` for whole-content
        ``.search()``; the scanner matches each line, so the flag must be stripped.
        """
        import re

        from envdrift.scanner._native_filters import _SOPS_METADATA_RES

        for pattern in _SOPS_METADATA_RES:
            assert not (pattern.flags & re.MULTILINE), (
                f"scanner SOPS marker {pattern.pattern!r} must not carry re.MULTILINE"
            )


class TestUnencryptedSecretFile:
    """Tests for the dedicated plaintext .secret rule (Severity 2 hard block).

    A partial-encryption ``.secret`` file is sensitive by definition. A plaintext
    one is flagged with a dedicated CRITICAL ``unencrypted-secret-file`` rule (not
    the generic HIGH ``unencrypted-env-file``) so ``guard --staged`` blocks the
    commit and the remediation points at ``envdrift push``.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    def test_plaintext_secret_file_flagged_critical(self, scanner: NativeScanner, tmp_path: Path):
        """A plaintext .secret is flagged unencrypted-secret-file (CRITICAL)."""
        secret = tmp_path / ".env.production.secret"
        secret.write_text("API_KEY=plaintext-leak\nDB_PASSWORD=hunter2\n")

        result = scanner.scan([tmp_path])

        secret_findings = [f for f in result.findings if f.rule_id == "unencrypted-secret-file"]
        assert len(secret_findings) == 1
        assert secret_findings[0].severity == FindingSeverity.CRITICAL
        assert "push" in secret_findings[0].description.lower()
        # Must NOT also be flagged with the generic env-file rule.
        assert not [f for f in result.findings if f.rule_id == "unencrypted-env-file"]

    def test_encrypted_secret_file_not_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """An already-encrypted .secret produces no unencrypted finding."""
        secret = tmp_path / ".env.production.secret"
        secret.write_text(
            '#/---[DOTENV_PUBLIC_KEY]---/\nDOTENV_PUBLIC_KEY="abc"\n'
            'API_KEY="encrypted:vault1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"\n'
        )

        result = scanner.scan([tmp_path])

        assert not [
            f
            for f in result.findings
            if f.rule_id in ("unencrypted-secret-file", "unencrypted-env-file")
        ]

    def test_regular_env_file_still_flagged_high(self, scanner: NativeScanner, tmp_path: Path):
        """A plaintext non-secret .env file keeps the HIGH unencrypted-env-file rule."""
        env = tmp_path / ".env.production"
        env.write_text("SECRET_KEY=mysecret\n")

        result = scanner.scan([tmp_path])

        env_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(env_findings) == 1
        assert env_findings[0].severity == FindingSeverity.HIGH
        assert not [f for f in result.findings if f.rule_id == "unencrypted-secret-file"]


class TestMixedContentScanning:
    """Tests for partial-encryption combined files (Severity 4).

    Combined files interleave dotenvx-encrypted secret lines with cleartext
    config lines. A whole-file skip (triggered by a single ``encrypted:`` marker)
    used to leave the cleartext portion unscanned, hiding plaintext secrets that
    were pasted into the clear half. Pattern scanning now runs per-line.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    def test_scans_cleartext_secret_in_combined_file(self, scanner: NativeScanner, tmp_path: Path):
        """A plaintext secret in the cleartext half of a combined file is flagged."""
        env_file = tmp_path / ".env.production"
        env_file.write_text(
            """#/---[DOTENV_PUBLIC_KEY]---/
DOTENV_PUBLIC_KEY="abc123"
# clear (non-sensitive) config
LOG_LEVEL=info
AWS_KEY="AKIAIOSFODNN7EXAMPLE"
# secrets (encrypted)
DATABASE_URL="encrypted:xyz789"
"""
        )

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws_findings) >= 1, (
            "plaintext secret in the cleartext half of a combined file must be scanned"
        )

    def test_combined_file_ignores_encrypted_and_public_key(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Encrypted values and the dotenvx public key produce no pattern findings."""
        env_file = tmp_path / ".env.production"
        env_file.write_text(
            """#/---[DOTENV_PUBLIC_KEY]---/
DOTENV_PUBLIC_KEY_PRODUCTION="0339d2eef5d3a3a4f8c1d2b3a4958e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4"
LOG_LEVEL=info
DATABASE_URL="encrypted:vault1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
API_KEY="encrypted:vault2ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
"""
        )

        result = scanner.scan([tmp_path])

        assert result.findings == [], (
            f"encrypted values / public key should not be flagged, got: "
            f"{[f.rule_id for f in result.findings]}"
        )

    def test_sops_file_metadata_not_pattern_scanned(self, scanner: NativeScanner, tmp_path: Path):
        """SOPS files are skipped by the pattern scan (no metadata false positives).

        Unlike dotenvx combined files, SOPS files are wholly encrypted with no
        cleartext/partial model, so their plaintext metadata lines must not be
        pattern-scanned (they would only yield false positives).
        """
        env_file = tmp_path / ".env"
        env_file.write_text(
            "DATABASE_URL=ENC[AES256_GCM,data:xyz789,type:str]\n"
            "sops_version=3.7.1\n"
            "sops_lastmodified=2021-01-01T00:00:00Z\n"
            'sops_pgp__fp="85D77543B3D624B63CEA9E6DBC17301B491B3F21"\n'
        )

        result = scanner.scan([tmp_path])

        assert result.findings == [], (
            f"SOPS metadata must not be pattern-scanned, got: "
            f"{[f.rule_id for f in result.findings]}"
        )

    def test_user_var_sharing_public_key_prefix_is_still_scanned(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A var that only shares the DOTENV_PUBLIC_KEY prefix is NOT skipped.

        The skip must match dotenvx's artifact (DOTENV_PUBLIC_KEY[_<ENV>]) exactly,
        not any variable starting with that string, or a real secret could hide
        behind the prefix.
        """
        env_file = tmp_path / ".env.production"
        # No underscore after the prefix -> not the dotenvx artifact -> must scan.
        env_file.write_text(
            'DOTENV_PUBLIC_KEYSTORE_TOKEN="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n'
        )

        result = scanner.scan([tmp_path])

        assert [f for f in result.findings if "github" in f.rule_id.lower()], (
            "a secret behind a DOTENV_PUBLIC_KEY-like prefix must still be detected"
        )


class TestPrivateKeyFileScanResult:
    """Tests for the dedicated .env.keys (committed-private-key) rule.

    Collection of .env.keys is covered in TestNativeScannerInternals; these tests
    cover the *finding* produced. A tracked/staged key file is flagged
    committed-private-key (CRITICAL) with accurate remediation — never the awkward
    unencrypted-env-file rule, whose "encrypt it" advice is wrong for a key file.
    A local/untracked key file is left alone.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    @staticmethod
    def _git_repo(tmp_path: Path):
        """Initialise a git repo in tmp_path, returning a git() runner."""
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        return git

    _KEY_CONTENT = (
        'DOTENV_PRIVATE_KEY_PRODUCTION="a1b2c3d4e5f6a7b8c9d0e1f2'
        'a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"\n'
    )

    def test_local_untracked_key_file_is_not_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """A local, untracked .env.keys (the expected state) produces no findings."""
        self._git_repo(tmp_path)
        (tmp_path / ".env.keys").write_text(self._KEY_CONTENT)

        result = scanner.scan([tmp_path])

        assert result.findings == [], (
            f"local key file should not be flagged, got: {[f.rule_id for f in result.findings]}"
        )

    def test_gitignored_key_file_is_not_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """A gitignored .env.keys (normal safe state) produces no findings."""
        self._git_repo(tmp_path)
        (tmp_path / ".gitignore").write_text(".env.keys\n")
        (tmp_path / ".env.keys").write_text(self._KEY_CONTENT)

        result = scanner.scan([tmp_path])

        assert result.findings == []

    def test_staged_key_file_flagged_as_committed_private_key(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A staged .env.keys is flagged as committed-private-key (CRITICAL)."""
        git = self._git_repo(tmp_path)
        (tmp_path / ".env.keys").write_text(self._KEY_CONTENT)
        git("add", "-f", ".env.keys")

        result = scanner.scan([tmp_path])

        key_findings = [f for f in result.findings if f.rule_id == "committed-private-key"]
        assert len(key_findings) == 1
        assert key_findings[0].severity == FindingSeverity.CRITICAL
        # Remediation must NOT tell the user to encrypt the key file: "encrypt"
        # may appear only inside the explicit "do not encrypt" negation, nowhere else.
        description = key_findings[0].description.lower()
        assert "do not encrypt" in description
        assert description.count("encrypt") == 1
        assert "rotate" in description
        # The key file must not also be flagged with the wrong rule.
        assert not [f for f in result.findings if f.rule_id == "unencrypted-env-file"]

    def test_committed_key_file_flagged_as_committed_private_key(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A committed .env.keys is flagged as committed-private-key (CRITICAL)."""
        git = self._git_repo(tmp_path)
        (tmp_path / ".env.keys").write_text(self._KEY_CONTENT)
        git("add", "-f", ".env.keys")
        git("commit", "-m", "oops")

        result = scanner.scan([tmp_path])

        key_findings = [f for f in result.findings if f.rule_id == "committed-private-key"]
        assert len(key_findings) == 1
        assert key_findings[0].severity == FindingSeverity.CRITICAL

    def test_a_key_file_git_cannot_answer_for_fails_the_scan(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """git failing on the tracked check is not "not tracked" (#1016).

        With an index git cannot read, a committed key passed the scan as clean.
        """
        git = self._git_repo(tmp_path)
        (tmp_path / ".env.keys").write_text(self._KEY_CONTENT)
        git("add", "-f", ".env.keys")
        git("commit", "-m", "oops")
        (tmp_path / ".git" / "index").write_bytes(b"not an index")

        result = scanner.scan([tmp_path])

        assert result.error is not None, result.findings
        assert "git could not tell whether it tracks" in result.error
        assert ".env.keys" in result.error

    def test_a_key_file_below_a_repository_git_cannot_use_fails_the_scan(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A ``.git`` git cannot use is not "outside a repository" (#1016).

        With ``HEAD`` unreadable, git says there is no repository, and the committed key
        passed the scan as clean.
        """
        git = self._git_repo(tmp_path)
        (tmp_path / ".env.keys").write_text(self._KEY_CONTENT)
        git("add", "-f", ".env.keys")
        git("commit", "-m", "oops")
        (tmp_path / ".git" / "HEAD").write_text("not a ref\n")

        result = scanner.scan([tmp_path])

        assert result.error is not None, result.findings
        assert "though a .git is above it" in result.error

    @pytest.mark.parametrize(
        ("variable", "path"), [("GIT_DIR", ".git"), ("GIT_INDEX_FILE", ".git/index")]
    )
    def test_staged_key_file_flagged_whatever_index_a_hook_exported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variable: str, path: str
    ):
        """Another repository's GIT_DIR or GIT_INDEX_FILE, as a git hook exports it, hides nothing.

        is_file_tracked read that repository's index, so a staged key file went unflagged (#915).
        """
        repo, hook = tmp_path / "repo", tmp_path / "hook"
        repo.mkdir()
        hook.mkdir()
        git = self._git_repo(repo)
        self._git_repo(hook)
        (repo / ".env.keys").write_text(self._KEY_CONTENT)
        git("add", "-f", ".env.keys")
        monkeypatch.setenv(variable, str(hook / path))

        result = NativeScanner().scan([repo])

        assert [f.rule_id for f in result.findings] == ["committed-private-key"]


class TestSecretPatternDetection:
    """Tests for secret pattern detection."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    def test_detects_aws_access_key(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of AWS access key."""
        config_file = tmp_path / "config.py"
        config_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws_findings) >= 1
        assert aws_findings[0].severity == FindingSeverity.CRITICAL

    def test_detects_github_token(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of GitHub personal access token."""
        config_file = tmp_path / "config.py"
        config_file.write_text('GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n')

        result = scanner.scan([tmp_path])

        github_findings = [f for f in result.findings if "github" in f.rule_id.lower()]
        assert len(github_findings) >= 1

    def test_detects_private_key(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of private key."""
        key_file = tmp_path / "key.pem"
        key_file.write_text(
            """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
-----END RSA PRIVATE KEY-----
"""
        )

        result = scanner.scan([tmp_path])

        key_findings = [f for f in result.findings if "private-key" in f.rule_id]
        assert len(key_findings) >= 1
        assert key_findings[0].severity == FindingSeverity.CRITICAL

    def test_detects_stripe_key(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of Stripe secret key."""
        config_file = tmp_path / "config.py"
        config_file.write_text('STRIPE_KEY = "sk_live_TESTKEY00000000000000000"\n')

        result = scanner.scan([tmp_path])

        stripe_findings = [f for f in result.findings if "stripe" in f.rule_id.lower()]
        assert len(stripe_findings) >= 1

    def test_skips_comments(self, scanner: NativeScanner, tmp_path: Path):
        """Test that commented lines are skipped."""
        config_file = tmp_path / "config.py"
        config_file.write_text('# AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws_findings) == 0

    def test_finding_has_line_number(self, scanner: NativeScanner, tmp_path: Path):
        """Test that findings include line numbers."""
        config_file = tmp_path / "config.py"
        config_file.write_text(
            """# Configuration
import os

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
"""
        )

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws_findings) >= 1
        assert aws_findings[0].line_number == 4

    def test_finding_has_redacted_preview(self, scanner: NativeScanner, tmp_path: Path):
        """Test that findings have redacted secret preview."""
        config_file = tmp_path / "config.py"
        config_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws_findings) >= 1
        preview = aws_findings[0].secret_preview
        assert "AKIA" in preview
        assert "*" in preview

    def test_two_aws_keys_on_one_line_yield_two_findings(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Two AWS access keys on a single line each produce a finding (#348).

        The per-line pattern pass used ``search`` (first match only), so the
        second key on the line was silently dropped. With ``finditer`` both keys
        are reported, each with its own distinct column number.
        """
        config_file = tmp_path / "config.py"
        # Canonical AWS documentation example keys (not live credentials),
        # separated by ", " on one line.
        config_file.write_text("KEYS = AKIAIOSFODNN7EXAMPLE, AKIAI44QH8DHBEXAMPLE\n")

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if f.rule_id == "aws-access-key-id"]
        assert len(aws_findings) == 2, (
            f"both AWS keys on the line must be flagged, got: "
            f"{[(f.rule_id, f.column_number) for f in result.findings]}"
        )
        # Both on line 1, with distinct (ascending) column numbers: each key's own
        # column, not that of the leading boundary char the aws pattern reads
        # before it (the space before the first key, the space after the comma).
        assert {f.line_number for f in aws_findings} == {1}
        assert all(f.column_number is not None for f in aws_findings)
        columns = sorted(f.column_number for f in aws_findings if f.column_number is not None)
        assert len(set(columns)) == 2, f"columns must be distinct, got {columns}"
        assert columns == [8, 30], f"unexpected columns {columns}"

    def test_two_adjacent_aws_keys_single_delimiter_yield_two_findings(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Adjacent AWS keys split by a single delimiter both match (#348).

        The aws pattern ends in a zero-width lookahead ``(?=[^A-Z0-9]|$)`` rather
        than a consuming group. Because the lookahead does not consume the
        trailing delimiter, that same delimiter remains available as the leading
        boundary of the next key, so ``finditer`` still finds both even with no
        spare separator between them. (A *consuming* trailing group would eat the
        single delimiter, leaving the second key with no leading boundary -- the
        bug this PR fixes.)
        """
        config_file = tmp_path / "config.py"
        config_file.write_text("KEYS=AKIAIOSFODNN7EXAMPLE,AKIAI44QH8DHBEXAMPLE\n")

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if f.rule_id == "aws-access-key-id"]
        assert len(aws_findings) == 2, (
            f"adjacent AWS keys split by one delimiter must both be flagged, got: "
            f"{[(f.rule_id, f.column_number) for f in result.findings]}"
        )
        assert len({f.column_number for f in aws_findings}) == 2

    def test_two_api_key_assignments_on_one_line_yield_two_findings(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Two generic api_key assignments on one line each produce a finding (#348)."""
        config_file = tmp_path / "config.cfg"
        # Build the high-entropy values by concatenation so the literal never
        # looks like a single committed secret to push-protection scanners.
        val_a = "abcdefghij" + "1234567890"
        val_b = "zyxwvutsrq" + "0987654321"
        config_file.write_text(f"api_key={val_a} apikey={val_b}\n")

        result = scanner.scan([tmp_path])

        api_findings = [f for f in result.findings if f.rule_id == "generic-api-key"]
        assert len(api_findings) == 2, (
            f"both api_key assignments must be flagged, got: "
            f"{[(f.rule_id, f.column_number) for f in result.findings]}"
        )
        assert len({f.column_number for f in api_findings}) == 2

    def test_single_aws_key_line_yields_exactly_one_finding(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A single-secret line yields exactly one finding (no finditer regression)."""
        config_file = tmp_path / "config.py"
        config_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        aws_findings = [f for f in result.findings if f.rule_id == "aws-access-key-id"]
        assert len(aws_findings) == 1, (
            f"a single-secret line must yield exactly one finding, got: "
            f"{[(f.rule_id, f.column_number) for f in aws_findings]}"
        )

    def test_two_aws_keys_one_line_survive_engine_dedup_default(self, tmp_path: Path):
        """End-to-end: two distinct same-line keys survive default engine dedup (#348).

        The ``finditer`` fix makes ``NativeScanner`` emit both keys, but the
        user-facing path runs findings through ``ScanEngine._deduplicate``. With
        the default config (``skip_duplicate=False``) the dedup key used to be
        ``(file_path, line_number, rule_id)``, which collapsed two *distinct*
        secrets on one line back into a single finding -- defeating the fix for
        real ``envdrift guard`` / ``scan`` invocations. The dedup key now also
        includes the secret's hash, so genuinely different secrets both survive.
        This test drives the engine end-to-end (not just the scanner) to lock in
        that behavior.
        """
        config_file = tmp_path / "config.py"
        config_file.write_text("KEYS = AKIAIOSFODNN7EXAMPLE, AKIAI44QH8DHBEXAMPLE\n")

        # Native-only, no auto-install: keeps the assertion deterministic and
        # avoids constructing/probing optional external scanners (e.g. gitleaks
        # auto-install/lookup) during engine init, which the overridden
        # ``engine.scanners`` below would otherwise still trigger.
        engine = ScanEngine(
            config=GuardConfig(use_native=True, use_gitleaks=False, auto_install=False)
        )
        engine.scanners = [NativeScanner()]
        result = engine.scan([tmp_path])

        aws_findings = [f for f in result.unique_findings if f.rule_id == "aws-access-key-id"]
        assert len(aws_findings) == 2, (
            f"both distinct same-line AWS keys must survive engine dedup, got: "
            f"{[(f.rule_id, f.column_number) for f in result.unique_findings]}"
        )
        # Distinct columns and distinct secret hashes prove these are two
        # different secrets, not one duplicated finding.
        assert len({f.column_number for f in aws_findings}) == 2
        assert len({f.secret_hash for f in aws_findings}) == 2

    def test_same_secret_repeated_collapses_in_engine_dedup_default(self, tmp_path: Path):
        """End-to-end: the *same* secret repeated still collapses under default dedup.

        Counterpart to the multi-secret test: including the secret hash in the
        default dedup key must not regress the case where one identical secret
        appears more than once on a line -- those share a hash and must still
        deduplicate to a single finding.
        """
        config_file = tmp_path / "config.py"
        config_file.write_text("KEYS = AKIAIOSFODNN7EXAMPLE, AKIAIOSFODNN7EXAMPLE\n")

        # Native-only, no auto-install (see sibling test) -- deterministic and
        # never probes optional external scanners during engine construction.
        engine = ScanEngine(
            config=GuardConfig(use_native=True, use_gitleaks=False, auto_install=False)
        )
        engine.scanners = [NativeScanner()]
        result = engine.scan([tmp_path])

        aws_findings = [f for f in result.unique_findings if f.rule_id == "aws-access-key-id"]
        assert len(aws_findings) == 1, (
            f"the same secret repeated on a line must dedup to one finding, got: "
            f"{[(f.rule_id, f.column_number) for f in result.unique_findings]}"
        )


class TestEntropyDetection:
    """Tests for entropy-based secret detection."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a scanner with entropy checking enabled."""
        return NativeScanner(check_entropy=True, entropy_threshold=4.0)

    def test_detects_high_entropy_string(self, scanner: NativeScanner, tmp_path: Path):
        """Test detection of high-entropy strings."""
        config_file = tmp_path / "config.py"
        # High entropy random string
        config_file.write_text('SECRET = "aB3xK9mN2pQ5vR8tY1wZ4cF7hJ0kL6"\n')

        result = scanner.scan([tmp_path])

        entropy_findings = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(entropy_findings) >= 1
        assert entropy_findings[0].severity == FindingSeverity.MEDIUM
        assert entropy_findings[0].entropy is not None
        assert entropy_findings[0].entropy >= 4.0

    def test_ignores_low_entropy_string(self, scanner: NativeScanner, tmp_path: Path):
        """Test that low-entropy strings are not flagged."""
        config_file = tmp_path / "config.py"
        config_file.write_text('VALUE = "aaaaaaaaaaaaaaaa"\n')

        result = scanner.scan([tmp_path])

        entropy_findings = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(entropy_findings) == 0

    def test_ignores_urls(self, scanner: NativeScanner, tmp_path: Path):
        """Test that URLs are not flagged as high entropy."""
        config_file = tmp_path / "config.py"
        config_file.write_text('URL = "https://example.com/path/to/resource"\n')

        result = scanner.scan([tmp_path])

        entropy_findings = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(entropy_findings) == 0

    def test_skips_comments_and_paths(self, scanner: NativeScanner, tmp_path: Path):
        """Comment lines and path-like values are skipped."""
        content = (
            "# SECRET = ABCDEFGHIJKLMNOP\n"
            "PATH = /var/tmp/abcdefghijklmnop\n"
            "REL = ./abcdefghijklmnop\n"
        )
        findings = scanner._scan_entropy(tmp_path / "config.py", content)
        assert findings == []

    def test_skips_alpha_only_values(self, scanner: NativeScanner, tmp_path: Path):
        """Alpha-only uppercase or lowercase values are skipped."""
        content = "LOWER = abcdefghijklmnop\nUPPER = ABCDEFGHIJKLMNOP\n"
        findings = scanner._scan_entropy(tmp_path / "config.py", content)
        assert findings == []

    def test_disabled_by_default(self, tmp_path: Path):
        """Test that entropy detection is disabled by default."""
        scanner = NativeScanner()  # Default: check_entropy=False
        config_file = tmp_path / "config.py"
        config_file.write_text('SECRET = "aB3xK9mN2pQ5vR8tY1wZ4cF7hJ0kL6"\n')

        result = scanner.scan([tmp_path])

        entropy_findings = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(entropy_findings) == 0


# A public age key, as SOPS records each recipient; high-entropy, but no secret.
_AGE_RECIPIENT = "age1c89jtrvyl72y0muvdp5lm3jpemvc2gr303up4g37tuq4uftcku3q4svqau"
# A 32-character base62 value that only the entropy check catches (concatenated: push protection).
_ENTROPY_SECRET = "Zx9Kq2Wm7" + "Lp4Rt8Nv6" + "Bs3Yd1Hf5Gj0Qc"
_SOPS_ENVELOPE = "ENC[AES256_GCM,data:pruKYVEI,iv:kwd=,tag:MHao==,type:str]"


class TestSopsMetadataEntropy:
    """The entropy check leaves out SOPS's own metadata, and only that (#1055).

    ``test_guard_sops_metadata_e2e.py`` runs the real sops; these pin the edges.
    """

    @staticmethod
    def _flagged(content: str, name: str = ".env.production") -> list[int | None]:
        scanner = NativeScanner(check_entropy=True)
        return [f.line_number for f in scanner._scan_entropy(Path(name), content)]

    def test_the_recipient_is_high_entropy_outside_a_sops_file(self):
        """The control: without SOPS's markers, the same line is a user's own variable."""
        assert self._flagged(f"sops_age__list_0__map_recipient={_AGE_RECIPIENT}\n") == [1]

    def test_a_dotenv_file_s_metadata_is_left_out(self):
        content = (
            f"API_KEY={_SOPS_ENVELOPE}\n"
            "sops_age__list_0__map_enc=-----BEGIN AGE ENCRYPTED FILE-----\\n"
            f"{_ENTROPY_SECRET}==\\n-----END AGE ENCRYPTED FILE-----\\n\n"
            f"sops_age__list_0__map_recipient={_AGE_RECIPIENT}\n"
            f"sops_mac={_SOPS_ENVELOPE}\n"
            "sops_version=3.13.3\n"
        )
        assert self._flagged(content) == []

    def test_a_user_s_own_values_in_a_sops_file_are_still_scanned(self):
        """A value SOPS left unencrypted, and a name that only looks like metadata."""
        content = (
            f"API_KEY={_SOPS_ENVELOPE}\n"
            f"CACHE_SALT_unencrypted={_ENTROPY_SECRET}\n"
            f"sops_age_backup={_ENTROPY_SECRET}\n"
            f"sops_age__list_0__map_recipient={_AGE_RECIPIENT}\n"
            f"sops_mac={_SOPS_ENVELOPE}\n"
        )
        assert self._flagged(content) == [2, 3]

    def test_a_yaml_file_s_sops_block_is_left_out_and_what_follows_it_is_not(self):
        content = (
            f"api_key: {_SOPS_ENVELOPE}\n"
            f"cache_salt_unencrypted: {_ENTROPY_SECRET}\n"
            "sops:\n"
            "    age:\n"
            "        - enc: |\n"
            "            -----BEGIN AGE ENCRYPTED FILE-----\n"
            "            -----END AGE ENCRYPTED FILE-----\n"
            "\n"
            "# a comment at column 0 does not end the block\n"
            f"          recipient: {_AGE_RECIPIENT}\n"
            f"    mac: {_SOPS_ENVELOPE}\n"
            "    version: 3.13.3\n"
            "---\n"
            f"extra: {_ENTROPY_SECRET}\n"
        )
        assert self._flagged(content, "app.yaml") == [2, 14]

    def test_the_yaml_block_needs_a_top_level_sops_key(self):
        """An indented ``sops:`` opens no block: it is no SOPS metadata."""
        from envdrift.scanner._native_filters import _sops_yaml_block_lines

        lines = ["app:", "  sops:", f"    recipient: {_AGE_RECIPIENT}", "sops:", "  version: 3"]
        assert _sops_yaml_block_lines(lines) == frozenset({4, 5})

    @pytest.mark.parametrize(
        ("header", "opens"),
        [
            ("sops:", True),
            ("sops:  ", True),
            ("sops: # encryption metadata", True),
            ("sops:\t# encryption metadata", True),
            ("sops: value", False),  # a scalar, not a mapping
            ("sops:#x", False),  # YAML reads one plain scalar: no comment without a space
        ],
    )
    def test_a_comment_after_the_sops_header_still_opens_the_block(self, header: str, opens: bool):
        """sops still reads a file whose ``sops:`` line has a comment after it."""
        from envdrift.scanner._native_filters import _sops_yaml_block_lines

        lines = ["api_key: x", header, f"    recipient: {_AGE_RECIPIENT}", "port: 1"]
        assert _sops_yaml_block_lines(lines) == (frozenset({2, 3}) if opens else frozenset())

    def test_a_sops_line_in_a_dotenv_file_hides_nothing(self):
        """Only a YAML file has a ``sops:`` block: in a dotenv file the lines after one are values."""
        content = (
            f"API_KEY={_SOPS_ENVELOPE}\n"
            'NOTES_unencrypted="one\n'
            "sops:\n"
            f'  token={_ENTROPY_SECRET}"\n'
            f"sops_mac={_SOPS_ENVELOPE}\n"
        )
        assert self._flagged(content) == [4]

    def test_a_yaml_file_with_a_commented_sops_header_is_left_out(self):
        content = (
            f"api_key: {_SOPS_ENVELOPE}\n"
            "sops: # encryption metadata\n"
            "    age:\n"
            f"        - recipient: {_AGE_RECIPIENT}\n"
            f"    mac: {_SOPS_ENVELOPE}\n"
            f"extra: {_ENTROPY_SECRET}\n"
        )
        assert self._flagged(content, "app.yaml") == [6]

    @pytest.mark.parametrize(
        "metadata",
        [
            f"sops_key_groups__list_0__map_age__list_0__map_recipient={_AGE_RECIPIENT}",
            f"sops_key_groups__list_1__map_pgp__list_0__map_enc={_ENTROPY_SECRET}",
            f"sops_hckms__list_0__map_enc={_ENTROPY_SECRET}",
            f"sops_key_groups__list_0__map_hckms__list_0__map_enc={_ENTROPY_SECRET}",
        ],
    )
    def test_key_group_and_hckms_metadata_is_left_out(self, metadata: str):
        """With Shamir key groups, sops 3.13.3 nests each group's keys under ``key_groups``.

        ``hckms`` is HuaweiCloud KMS. ``test_guard_sops_metadata_e2e.py`` runs the real sops on
        a file with two key groups.
        """
        content = f"API_KEY={_SOPS_ENVELOPE}\n{metadata}\nsops_mac={_SOPS_ENVELOPE}\n"
        assert self._flagged(content) == []

    @pytest.mark.parametrize(
        "name", ["sops_key_groups", "sops_key_groups_backup", "sops_hckms", "sops_hckms_key"]
    )
    def test_a_name_that_only_looks_like_key_group_metadata_is_still_scanned(self, name: str):
        content = f"API_KEY={_SOPS_ENVELOPE}\n{name}={_ENTROPY_SECRET}\nsops_mac={_SOPS_ENVELOPE}\n"
        assert self._flagged(content) == [2]


class TestIgnorePatterns:
    """Tests for file ignore patterns."""

    def test_ignores_node_modules(self, tmp_path: Path):
        """Test that node_modules is ignored."""
        scanner = NativeScanner()
        node_modules = tmp_path / "node_modules" / "package"
        node_modules.mkdir(parents=True)
        secret_file = node_modules / "config.js"
        secret_file.write_text('const KEY = "AKIAIOSFODNN7EXAMPLE";\n')

        result = scanner.scan([tmp_path])

        assert result.files_scanned == 0

    def test_ignores_git_directory(self, tmp_path: Path):
        """Test that .git directory is ignored."""
        scanner = NativeScanner()
        git_dir = tmp_path / ".git" / "config"
        git_dir.parent.mkdir(parents=True)
        git_dir.write_text('token = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n')

        result = scanner.scan([tmp_path])

        github_findings = [f for f in result.findings if "github" in f.rule_id.lower()]
        assert len(github_findings) == 0

    def test_ignores_venv(self, tmp_path: Path):
        """Test that virtual environment directories are ignored."""
        scanner = NativeScanner()
        venv_dir = tmp_path / ".venv" / "lib"
        venv_dir.mkdir(parents=True)
        secret_file = venv_dir / "config.py"
        secret_file.write_text('KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        assert result.files_scanned == 0

    def test_custom_ignore_patterns(self, tmp_path: Path):
        """Test custom ignore patterns."""
        scanner = NativeScanner(ignore_patterns=["*.test.py"])
        test_file = tmp_path / "config.test.py"
        test_file.write_text('KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        assert result.files_scanned == 0

    def test_additional_ignore_patterns(self, tmp_path: Path):
        """Test additional ignore patterns (added to defaults)."""
        scanner = NativeScanner(additional_ignore_patterns=["*.custom"])
        custom_file = tmp_path / "secrets.custom"
        custom_file.write_text('KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        assert result.files_scanned == 0


class TestScanSingleFile:
    """Tests for scanning individual files."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        """Create a native scanner instance."""
        return NativeScanner()

    def test_scan_single_file(self, scanner: NativeScanner, tmp_path: Path):
        """Test scanning a single file directly."""
        config_file = tmp_path / "config.py"
        config_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([config_file])

        assert result.files_scanned == 1
        assert len(result.findings) >= 1

    def test_scan_multiple_files(self, scanner: NativeScanner, tmp_path: Path):
        """Test scanning multiple specific files."""
        file1 = tmp_path / "config1.py"
        file1.write_text('KEY1 = "AKIAIOSFODNN7EXAMPLE"\n')
        file2 = tmp_path / "config2.py"
        file2.write_text('KEY2 = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n')

        result = scanner.scan([file1, file2])

        assert result.files_scanned == 2
        assert len(result.findings) >= 2

    def test_scan_binary_file_skipped(self, scanner: NativeScanner, tmp_path: Path):
        """A genuinely-binary file is skipped (don't scan compiled blobs as text).

        The payload is overwhelmingly non-text bytes, and it embeds a *non-
        allowlisted* AWS key, so a 0-finding result proves the file was SKIPPED —
        not merely that the key was allowlisted. A lone stray NUL in an otherwise
        text file is the opposite case (see the next test) and must NOT be skipped.
        """
        binary_file = tmp_path / "blob.dat"
        real_key = "AKIA" + "ZZ7QF4N3XW2KLMNP"
        binary_file.write_bytes(bytes(range(8)) * 512 + b"AWS_ACCESS_KEY_ID=" + real_key.encode())

        result = scanner.scan([binary_file])

        assert len(result.findings) == 0  # genuinely binary -> skipped

    def test_text_file_with_stray_nul_byte_still_detects_secret(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """#22: a single NUL byte must not hide secrets in an otherwise-text file.

        A stray (or maliciously injected) NUL used to make ``_scan_file`` discard
        ALL findings, so a real plaintext AWS key slipped through guard with a
        clean ``[OK]`` / exit 0 — a security-critical false negative.
        """
        env_file = tmp_path / ".env"
        real_key = "AKIA" + "ZZ7QF4N3XW2KLMNP"  # not the allowlisted AWS doc example
        env_file.write_bytes(b"FOO=bar\x00baz\nAWS_ACCESS_KEY_ID=" + real_key.encode() + b"\n")

        result = scanner.scan([env_file])

        rule_ids = {f.rule_id for f in result.findings}
        assert any("aws" in r.lower() for r in rule_ids), f"AWS key hidden by NUL byte: {rule_ids}"


class TestSkipClearFiles:
    """Tests for skip_clear_files feature."""

    def test_clear_files_scanned_by_default(self, tmp_path: Path):
        """Test that .clear files ARE scanned by default."""
        scanner = NativeScanner()
        clear_file = tmp_path / ".env.production.clear"
        clear_file.write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        assert result.files_scanned == 1
        aws_findings = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws_findings) >= 1
        # .clear files should not be flagged as unencrypted even if not in allowed list
        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 0

    def test_clear_files_skipped_when_enabled(self, tmp_path: Path):
        """Test that .clear files produce no findings when skip_clear_files=True."""
        scanner = NativeScanner(skip_clear_files=True)
        clear_file = tmp_path / ".env.production.clear"
        clear_file.write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        # File is processed but should produce no findings
        assert len(result.findings) == 0

    def test_skip_clear_does_not_affect_regular_env_files(self, tmp_path: Path):
        """Test that skip_clear_files doesn't affect regular .env files."""
        scanner = NativeScanner(skip_clear_files=True)
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://localhost/db\n")

        result = scanner.scan([tmp_path])

        # Regular .env file should still be scanned
        assert result.files_scanned == 1
        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 1

    def test_skip_clear_with_multiple_clear_extensions(self, tmp_path: Path):
        """Test that various .clear file patterns produce no findings."""
        scanner = NativeScanner(skip_clear_files=True)

        # Create various .clear file patterns with secrets
        (tmp_path / ".env.clear").write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / ".env.localenv.clear").write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / ".env.production.clear").write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / "config.clear").write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        # All .clear files should produce no findings
        assert len(result.findings) == 0

    def test_skip_clear_false_scans_all_clear_files(self, tmp_path: Path):
        """Test that skip_clear_files=False scans all .clear files."""
        scanner = NativeScanner(skip_clear_files=False)

        # Create .clear files with secrets
        (tmp_path / ".env.production.clear").write_text('AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n')

        result = scanner.scan([tmp_path])

        # .clear file should be scanned
        assert result.files_scanned == 1

    def test_is_clear_file_detection(self, tmp_path: Path):
        """Test the _is_clear_file method."""
        scanner = NativeScanner()

        # Should be detected as .clear files
        assert scanner._is_clear_file(Path(".env.clear")) is True
        assert scanner._is_clear_file(Path(".env.production.clear")) is True
        assert scanner._is_clear_file(Path("config.clear")) is True
        assert scanner._is_clear_file(Path("path/to/.env.localenv.clear")) is True

        # Should NOT be detected as .clear files
        assert scanner._is_clear_file(Path(".env")) is False
        assert scanner._is_clear_file(Path(".env.production")) is False
        assert scanner._is_clear_file(Path("config.py")) is False
        assert scanner._is_clear_file(Path(".env.secret")) is False

    def test_clear_files_not_flagged_as_unencrypted_when_in_allowed_list(self, tmp_path: Path):
        """Test that allowed .clear files are not flagged as unencrypted."""
        clear_file = tmp_path / ".env.production.clear"
        clear_file.write_text("DATABASE_URL=postgres://localhost/db\n")

        scanner = NativeScanner(allowed_clear_files=[str(clear_file)])

        result = scanner.scan([tmp_path])

        # Should be scanned but not flagged as unencrypted
        unencrypted_findings = [f for f in result.findings if f.rule_id == "unencrypted-env-file"]
        assert len(unencrypted_findings) == 0

    def test_path_qualified_clear_file_matches_with_windows_separators(self):
        """A path-qualified clear_file must match regardless of OS path separator.

        Regression for #413 (cluster K): ``_is_allowed_clear_file`` compared
        ``str(path)`` (backslashes on Windows) against ``f"/{allowed}"`` (literal
        forward slash), so a multi-segment ``clear_file`` (e.g. ``config/.env.public``)
        never matched on Windows and the intentionally-clear file was falsely
        reported as an unencrypted env-file finding.

        ``PureWindowsPath`` yields backslash separators on every platform, so this
        test reproduces the Windows path layout deterministically on macOS/Linux CI.
        """
        scanner = NativeScanner(allowed_clear_files=["config/.env.public"])

        # Simulate the Windows enumeration: a backslash-separated path string.
        windows_path = PureWindowsPath(r"C:\repo\config\.env.public")
        assert "\\" in str(windows_path)  # guard: really backslash-separated

        # The bare-filename branch must not rescue this — the allow entry is
        # path-qualified, so only the suffix branch can match it.
        assert scanner._is_allowed_clear_file(windows_path) is True  # type: ignore[arg-type]

        # A different path with the same basename must NOT match (suffix anchored).
        other = PureWindowsPath(r"C:\repo\other\.env.public")
        assert scanner._is_allowed_clear_file(other) is False  # type: ignore[arg-type]

    def test_path_qualified_clear_file_matches_with_posix_separators(self):
        """The POSIX path layout for a path-qualified clear_file still matches."""
        scanner = NativeScanner(allowed_clear_files=["config/.env.public"])

        match = Path("/repo/config/.env.public")
        assert scanner._is_allowed_clear_file(match) is True

        no_match = Path("/repo/other/.env.public")
        assert scanner._is_allowed_clear_file(no_match) is False

    def test_bare_filename_clear_file_matches_by_basename(self):
        """A bare-filename clear_file matches by basename in any directory.

        Covers the filename-only branch of ``_is_allowed_clear_file``: when the
        allow entry has no path segment, any file with that basename matches,
        regardless of the directory (or OS separator) it was enumerated under.
        """
        scanner = NativeScanner(allowed_clear_files=[".env.public"])

        # Matches in a nested POSIX directory by basename alone.
        assert scanner._is_allowed_clear_file(Path("/repo/config/.env.public")) is True
        # Matches under a Windows-style (backslash) directory layout too.
        windows_path = PureWindowsPath(r"C:\repo\config\.env.public")
        assert scanner._is_allowed_clear_file(windows_path) is True  # type: ignore[arg-type]
        # A different basename does not match.
        assert scanner._is_allowed_clear_file(Path("/repo/config/.env.secret")) is False


# Real, fully-formed GCP service-account JSON (synthetic key material). The
# "type" and "private_key" anchors land on different lines — the bug (#354) was
# that the per-line scan never saw both anchors together.
_GCP_SERVICE_ACCOUNT_JSON = """{
  "type": "service_account",
  "project_id": "demo-project",
  "private_key_id": "0123456789abcdef0123456789abcdef01234567",
  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\\n-----END PRIVATE KEY-----\\n",
  "client_email": "demo@demo-project.iam.gserviceaccount.com",
  "client_id": "123456789012345678901",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "https://oauth2.googleapis.com/token"
}
"""


class TestMultilineGcpServiceAccount:
    """#354 — multi-line GCP service-account JSON is detected via full-content pass."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    def test_multiline_gcp_service_account_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """A real multi-line service_account JSON file is flagged (true positive)."""
        sa = tmp_path / "service-account.json"
        sa.write_text(_GCP_SERVICE_ACCOUNT_JSON)

        result = scanner.scan([tmp_path])

        gcp = [f for f in result.findings if f.rule_id == "gcp-service-account"]
        assert len(gcp) >= 1
        assert gcp[0].severity == FindingSeverity.CRITICAL

    def test_ordinary_multiline_json_not_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """An ordinary multi-line JSON (no service_account/private_key) is NOT flagged."""
        ordinary = tmp_path / "config.json"
        ordinary.write_text(
            "{\n"
            '  "type": "config",\n'
            '  "name": "demo",\n'
            '  "values": [1, 2, 3],\n'
            '  "nested": {"a": "b", "c": "d"}\n'
            "}\n"
        )

        result = scanner.scan([tmp_path])

        gcp = [f for f in result.findings if f.rule_id == "gcp-service-account"]
        assert len(gcp) == 0


class TestKeywordGate:
    """#355 — broad/ambiguous prefix patterns require a context keyword."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    def test_twilio_sid_with_context_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """AC<32hex> with a 'twilio' keyword in the file is flagged (true positive)."""
        cfg = tmp_path / "twilio.env"
        # Built via concatenation so no complete AC<32hex> literal is committed
        # (GitHub push-protection flags real-looking secret literals in fixtures).
        fake_sid = "AC" + "0123456789abcdef" * 2
        cfg.write_text(f"# twilio credentials\nTWILIO_ACCOUNT_SID={fake_sid}\n")

        result = scanner.scan([tmp_path])

        sid = [f for f in result.findings if f.rule_id == "twilio-account-sid"]
        assert len(sid) >= 1

    def test_bare_ac_hex_without_keyword_not_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """A bare AC<32hex> CACHE_KEY with no twilio keyword is NOT flagged (FP killed)."""
        cfg = tmp_path / "cache.env"
        fake_sid = "AC" + "0123456789abcdef" * 2
        cfg.write_text(f"CACHE_KEY={fake_sid}\n")

        result = scanner.scan([tmp_path])

        sid = [f for f in result.findings if f.rule_id == "twilio-account-sid"]
        assert len(sid) == 0

    def test_mailchimp_keyword_still_catches_true_positive(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Another keyword-gated pattern (mailchimp) still catches its true positive."""
        cfg = tmp_path / "mailchimp.env"
        fake_key = "0123456789abcdef" * 2 + "-us21"
        cfg.write_text(f"# mailchimp api\nMAILCHIMP_KEY={fake_key}\n")

        result = scanner.scan([tmp_path])

        mc = [f for f in result.findings if f.rule_id == "mailchimp-api-key"]
        assert len(mc) >= 1

    def test_ec_pubkey_dropped_by_value_shape_under_api_key_var(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A bare EC public key under a non-dotenvx var (API_KEY=…) is dropped by
        value shape, not by var name or entropy (#370).

        This is the *load-bearing* test for the in-``_scan_patterns``
        ``_EC_PUBKEY_RE`` drop. The chain that makes the drop the **sole**
        suppressor here:

        * ``generic-api-key`` (``api[_-]?key`` … ``([a-zA-Z0-9_-]{20,})``) captures
          the value **bare** — its char class excludes ``"``, so the closing quote
          terminates the capture and group(1) is exactly the 66-hex pubkey.
        * ``generic-api-key`` carries **no entropy filter** (only ``generic-secret``
          does), so the value is *not* dropped by entropy.
        * ``API_KEY`` is **not** ``is_dotenvx_public_key_var``, so the var-name skip
          does not apply.

        Verified empirically: on ``origin/main`` (no ``_EC_PUBKEY_RE`` drop) this
        line is reported as ``generic-api-key``; with the drop it is suppressed.
        Revert the drop → this test fails; restore → it passes.
        """
        from envdrift.scanner.patterns import hash_secret

        # 66-hex compressed secp256k1 pubkey shape (03 + 64 hex) built via
        # concatenation so no realistic-looking secret literal is committed.
        pubkey = "03" + "12456789abcdef" + ("0123456789abcdef" * 3) + "01"
        assert len(pubkey) == 66
        cfg = tmp_path / "api.env"
        cfg.write_text(f'API_KEY="{pubkey}"\n')

        result = scanner.scan([tmp_path])

        # generic-api-key would otherwise flag the bare pubkey; the value-shape
        # drop is the only thing that suppresses it here.
        assert all(f.rule_id != "generic-api-key" for f in result.findings)
        assert all(f.secret_hash != hash_secret(pubkey) for f in result.findings)

    def test_low_entropy_pubkey_under_secret_var_dropped_by_entropy(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """A pubkey-shaped value under a ``secret`` var is dropped by the
        generic-secret entropy filter (entropy < 4.0), independent of #370.

        NOTE: this is *not* a test of the ``_EC_PUBKEY_RE`` drop. ``generic-secret``
        includes ``"`` in its char class, so ``SECRET="<pubkey>"`` captures
        ``<pubkey>"`` (with the quote) — which does *not* match the anchored
        ``_EC_PUBKEY_RE`` — and the entropy filter is what suppresses it. The
        value-shape drop is covered by
        ``test_ec_pubkey_dropped_by_value_shape_under_api_key_var`` above.
        """
        from envdrift.scanner.patterns import calculate_entropy, hash_secret

        pubkey = "03" + "f8a91b2c3d4e5f6a" * 4  # 66 hex, low symbol diversity
        # Entropy of the captured value (incl. trailing quote) is < 4.0, so the
        # generic-secret entropy filter — not the EC drop — discards it.
        assert calculate_entropy(pubkey + '"') < 4.0
        cfg = tmp_path / "pub.env"
        cfg.write_text(f'SECRET="{pubkey}"\n')

        result = scanner.scan([tmp_path])

        # The public-key-shaped value must not surface as a secret finding.
        assert all(f.secret_hash != hash_secret(pubkey) for f in result.findings)

    def test_distinctive_prefix_not_suppressed_without_context(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """AKIA… (require_keyword=False) is still flagged with no sibling context."""
        cfg = tmp_path / "lone.env"
        cfg.write_text("SOME_VALUE=AKIAIOSFODNN7EXAMPLE\n")

        result = scanner.scan([tmp_path])

        aws = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws) >= 1


class TestPerLineEncryptionSkipIsStructural:
    """#413 — the per-line encryption skip must be structure-aware.

    ``_is_encrypted_value_line`` previously returned True for ANY line containing
    the substring ``encrypted:`` or ``ENC[``, so a plaintext line that merely
    *mentions* those substrings was skipped wholesale and any real secret sitting
    on it was never reported. The skip is now anchored to a real dotenvx-encrypted
    value or a canonical ``ENC[AES256_GCM,`` envelope.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    def test_aws_key_on_bare_enc_line_is_reported(self, scanner: NativeScanner, tmp_path: Path):
        """A bare ``ENC[...]`` (not ``ENC[AES256_GCM,``) must not skip the line."""
        cfg = tmp_path / "app.conf"
        cfg.write_text("DATA=ENC[something] AKIAIOSFODNN7EXAMPLE\n")

        result = scanner.scan([cfg])

        aws = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws) >= 1, (
            "a real AWS key adjacent to a bare ENC[...] token must still be reported"
        )

    def test_aws_key_on_inline_encrypted_substring_line_is_reported(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """An inline ``encrypted:`` substring in a URL must not skip the line."""
        cfg = tmp_path / "url.conf"
        cfg.write_text("URL=https://example.com/encrypted:path?key=AKIAIOSFODNN7EXAMPLE\n")

        result = scanner.scan([cfg])

        aws = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws) >= 1, (
            "a real AWS key on a line whose value merely contains 'encrypted:' "
            "must still be reported"
        )

    def test_genuine_encrypted_value_lines_still_skipped(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """Real dotenvx / SOPS encrypted values are still skipped (no regression)."""
        cfg = tmp_path / ".env.production"
        cfg.write_text(
            "#/---[DOTENV_PUBLIC_KEY]---/\n"
            'DOTENV_PUBLIC_KEY="abc123"\n'
            'DATABASE_URL="encrypted:vault1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"\n'
            "API_KEY=ENC[AES256_GCM,data:xyz789,iv:a,tag:b,type:str]\n"
        )

        result = scanner.scan([cfg])

        assert result.findings == [], (
            f"genuinely-encrypted values must stay skipped, got: "
            f"{[f.rule_id for f in result.findings]}"
        )


class TestGenericSecretDottedValue:
    """#413 — generic-secret must not drop every value containing a '.'/'?'.

    The rule used to skip any captured value containing ``.`` or ``?`` to filter
    out code member-access (``config.Password``). That dropped real high-entropy
    dotted secrets. The skip now only fires for word-like member-access chains.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    def test_high_entropy_dotted_password_is_reported(self, scanner: NativeScanner, tmp_path: Path):
        """A dotted high-entropy password clears the entropy gate and is reported."""
        from envdrift.scanner.patterns import calculate_entropy

        secret = "Xk9.mQ2vLp8wRt4nZs6yBdFh"  # entropy ~4.585, contains a dot
        assert calculate_entropy(secret) >= 4.0
        cfg = tmp_path / "creds.conf"
        cfg.write_text(f"password={secret}\n")

        result = scanner.scan([cfg])

        generic = [f for f in result.findings if f.rule_id == "generic-secret"]
        assert len(generic) >= 1, (
            "a high-entropy dotted password must be reported as generic-secret, "
            f"got rules: {[f.rule_id for f in result.findings]}"
        )

    def test_code_member_access_still_dropped(self, scanner: NativeScanner, tmp_path: Path):
        """A dotted code member-access reference is still suppressed (no regression)."""
        cfg = tmp_path / "code.conf"
        # Word-like member-access chain; not a secret.
        cfg.write_text("password=config.Database.Password\n")

        result = scanner.scan([cfg])

        generic = [f for f in result.findings if f.rule_id == "generic-secret"]
        assert generic == [], (
            f"code member-access must not be flagged as generic-secret, got: "
            f"{[f.secret_preview for f in generic]}"
        )

    def test_dotted_secret_with_stray_vowel_segment_is_reported(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """#413 (cubic P2) — a noisy dotted segment with one stray vowel is still a secret.

        The member-access skip used a single-vowel test, so a high-entropy dotted
        value whose random segment happened to contain one vowel
        (``config.mQ2vLpaWRt4nZs6yBdFh``) was misclassified as code and silently
        skipped. The vowel-density rule now treats long vowel-sparse segments as
        secret noise, so it is reported.
        """
        from envdrift.scanner.patterns import calculate_entropy

        # 20-char random base62 segment with exactly one vowel ('a').
        secret = "config.mQ2vLpaWRt4nZs6yBdFh"
        assert calculate_entropy(secret) >= 4.0
        cfg = tmp_path / "stray.conf"
        cfg.write_text(f"password={secret}\n")

        result = scanner.scan([cfg])

        generic = [f for f in result.findings if f.rule_id == "generic-secret"]
        assert len(generic) >= 1, (
            "a high-entropy dotted secret whose noisy segment has a stray vowel "
            f"must still be reported, got rules: {[f.rule_id for f in result.findings]}"
        )


class TestMemberAccessHeuristic:
    """Unit coverage for the member-access code-vs-secret heuristic (#413)."""

    @pytest.mark.parametrize(
        "segment",
        [
            "ReadToken()",  # method call
            "env",  # short member (<=4 chars)
            "id",
            "Password",  # word-like, natural vowel density
            "apiKey",
            "Connection",
        ],
    )
    def test_segment_is_word_like_true(self, segment: str):
        from envdrift.scanner._native_filters import _segment_is_word_like

        assert _segment_is_word_like(segment) is True

    @pytest.mark.parametrize(
        "segment",
        [
            "mQ2vLpaWRt4nZs6yBdFh",  # 20 chars, 1 vowel -> secret noise
            "Xk9aZ2vqLp8wRt4nZs6",  # 19 chars, 1 vowel
            "mQ2vLp8wRt4nZs6yBdFh",  # 20 chars, 0 vowels
        ],
    )
    def test_segment_is_word_like_false(self, segment: str):
        from envdrift.scanner._native_filters import _segment_is_word_like

        assert _segment_is_word_like(segment) is False

    def test_looks_like_code_member_access_true_chain(self):
        from envdrift.scanner._native_filters import _looks_like_code_member_access

        assert _looks_like_code_member_access("config.Database.Password") is True
        assert _looks_like_code_member_access("handler.ReadToken()") is True
        assert _looks_like_code_member_access("obj?.Property") is True

    def test_looks_like_code_member_access_false_non_chain(self):
        from envdrift.scanner._native_filters import _looks_like_code_member_access

        # Not a member-access shape at all.
        assert _looks_like_code_member_access("justplain") is False
        # Member-access shape but a vowel-sparse noisy segment => real secret.
        assert _looks_like_code_member_access("config.mQ2vLpaWRt4nZs6yBdFh") is False


class TestLowercaseEntropyAssignment:
    """#369 — entropy assignment LHS accepts lower/mixed case var names."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner(check_entropy=True, entropy_threshold=4.0)

    def test_lowercase_api_key_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """lowercase api_key="<high entropy>" is flagged (was missed before #369)."""
        cfg = tmp_path / "config.py"
        cfg.write_text('api_key = "aB3xK9mN2pQ5vR8tY1wZ4cF7hJ0kL6"\n')

        result = scanner.scan([tmp_path])

        ent = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(ent) >= 1

    def test_uppercase_still_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """UPPERCASE var name still flagged (no regression)."""
        cfg = tmp_path / "config.py"
        cfg.write_text('API_KEY = "aB3xK9mN2pQ5vR8tY1wZ4cF7hJ0kL6"\n')

        result = scanner.scan([tmp_path])

        ent = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(ent) >= 1

    def test_ordinary_lowercase_config_not_flooded(self, scanner: NativeScanner, tmp_path: Path):
        """Ordinary low-entropy lowercase config is not flagged (no egregious FPs)."""
        cfg = tmp_path / "settings.py"
        cfg.write_text(
            "host = localhost\n"
            "port = 5432\n"
            "database_name = my_application_database\n"
            "log_level = information\n"
        )

        result = scanner.scan([tmp_path])

        ent = [f for f in result.findings if f.rule_id == "high-entropy-string"]
        assert len(ent) == 0


class TestEcPublicKeyDropped:
    """#370 — dotenvx EC compressed public keys are not flagged as secrets.

    These cases use the canonical ``DOTENV_PUBLIC_KEY`` var name, so suppression
    here flows through the var-name skip (``is_dotenvx_public_key_var``) and the
    hash-based ``ScanEngine._filter_public_keys`` path — *not* the in-scan
    ``_EC_PUBKEY_RE`` value-shape drop. The value-shape drop (which fires for a
    bare pubkey under an *unexpected* var name) is exercised load-bearingly by
    ``TestKeywordGate.test_ec_pubkey_dropped_by_value_shape_under_api_key_var``.
    """

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner(check_entropy=True, entropy_threshold=3.0)

    def test_ec_public_key_not_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """A 02/03 + 64-hex compressed EC public key is not flagged as a secret."""
        pub = "03" + "a1b2c3d4e5f6071829" * 3 + "a1b2c3d4e5"  # 66 hex chars
        assert len(pub) == 66
        cfg = tmp_path / ".env"
        cfg.write_text(f"DOTENV_PUBLIC_KEY={pub}\n")

        result = scanner.scan([tmp_path])

        # The pubkey value itself must not appear as any pattern/entropy finding.
        from envdrift.scanner.patterns import hash_secret

        pub_hash = hash_secret(pub)
        assert all(f.secret_hash != pub_hash for f in result.findings)

    def test_real_secret_next_to_pubkey_still_flagged(self, scanner: NativeScanner, tmp_path: Path):
        """A genuine AWS key sitting next to a public key is still flagged."""
        pub = "02" + "f0e1d2c3b4a5968778" * 3 + "f0e1d2c3b4"  # 66 hex chars
        assert len(pub) == 66
        cfg = tmp_path / ".env"
        cfg.write_text(f"DOTENV_PUBLIC_KEY={pub}\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")

        result = scanner.scan([tmp_path])

        aws = [f for f in result.findings if "aws" in f.rule_id.lower()]
        assert len(aws) >= 1


class TestEnvFileNamingShapes:
    """#477: trailing-``.env`` names are env files (policy + entropy coverage)."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    @pytest.mark.parametrize(
        "name", ["production.env", "database.env", "app.env", ".env", ".env.production"]
    )
    def test_env_file_shapes_recognized(self, scanner: NativeScanner, name: str):
        from envdrift.scanner.native import _is_env_file

        assert _is_env_file(name) is True
        assert scanner._is_env_file(Path(name)) is True

    @pytest.mark.parametrize("name", [".envrc", "env", "environment.py", "config.envy"])
    def test_non_env_names_not_recognized(self, scanner: NativeScanner, name: str):
        from envdrift.scanner.native import _is_env_file

        assert _is_env_file(name) is False
        assert scanner._is_env_file(Path(name)) is False

    def test_trailing_env_gets_unencrypted_policy(self, scanner: NativeScanner, tmp_path: Path):
        """A plaintext ``production.env`` is flagged unencrypted-env-file HIGH."""
        env_file = tmp_path / "production.env"
        env_file.write_text("DB_HOST=localhost\n")

        result = scanner.scan([env_file])

        rule_ids = {f.rule_id for f in result.findings}
        assert "unencrypted-env-file" in rule_ids

    def test_trailing_env_gets_entropy_scan(self, scanner: NativeScanner, tmp_path: Path):
        """A prefix-less high-entropy value in ``production.env`` is entropy-scanned."""
        secret = "Zx9Kq2Wm7" + "Lp4Rt8Nv6" + "Bs3Yd1Hf5Gj0Qc"  # 32-char base62
        env_file = tmp_path / "production.env"
        env_file.write_text(f"DB_CONN_VALUE={secret}\n")

        result = scanner.scan([env_file])

        rule_ids = {f.rule_id for f in result.findings}
        assert "high-entropy-string" in rule_ids


class TestRealSecretEnvNamesScanned:
    """#477: .env.local / .env.test are scanned; templates stay ignored."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    @pytest.mark.parametrize("name", [".env.local", ".env.test"])
    def test_env_local_and_test_scanned(self, scanner: NativeScanner, tmp_path: Path, name: str):
        env_file = tmp_path / name
        real_key = "AKIA" + "ZZ7QF4N3XW2KLMNP"
        env_file.write_text(f"AWS_ACCESS_KEY_ID={real_key}\n")

        result = scanner.scan([env_file])

        rule_ids = {f.rule_id for f in result.findings}
        assert "unencrypted-env-file" in rule_ids
        assert any("aws" in r for r in rule_ids)

    @pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template"])
    def test_env_templates_still_ignored(self, scanner: NativeScanner, tmp_path: Path, name: str):
        env_file = tmp_path / name
        env_file.write_text("API_KEY=your-api-key-here\n")

        result = scanner.scan([env_file])

        assert result.files_scanned == 0

    def test_config_and_lock_files_scanned_by_native(self, scanner: NativeScanner, tmp_path: Path):
        """pyproject.toml / lock files are no longer skipped wholesale by native."""
        token = "ghp_" + "0123456789" + "abcdefghijklmnopqrstuvwxyz"
        (tmp_path / "pyproject.toml").write_text(f'[tool.demo]\nrepo_token = "{token}"\n')
        (tmp_path / "package-lock.json").write_text(f'{{"token": "{token}"}}\n')

        result = scanner.scan([tmp_path])

        flagged = {f.file_path.name for f in result.findings if f.rule_id == "github-pat"}
        assert {"pyproject.toml", "package-lock.json"} <= flagged

    def test_go_test_binary_name_still_ignored(self, scanner: NativeScanner, tmp_path: Path):
        """The Go ``<pkg>.test`` ignore must not swallow ``.env.test``."""
        real_key = "AKIA" + "ZZ7QF4N3XW2KLMNP"
        go_binary_name = tmp_path / "pkg.test"
        go_binary_name.write_text(f"AWS_ACCESS_KEY_ID={real_key}\n")

        result = scanner.scan([tmp_path])

        assert result.files_scanned == 0

    def test_should_ignore_does_not_swallow_nested_env_test(self, scanner: NativeScanner):
        """#505: ``[!.]*.test`` must not ignore a NESTED ``.env.test`` via full-path match.

        ``fnmatch``'s ``*`` crosses ``/`` and the ``[!.]`` anchor only constrains the
        first character of the whole string, so matching the basename pattern against
        the full relative path let ``apps/web/.env.test`` (full of live secrets) be
        ignored while a top-level ``.env.test`` was correctly scanned.
        """
        base = Path("/repo")
        # Go test binaries stay ignored at any depth (basename match).
        assert scanner._should_ignore(Path("/repo/pkg.test"), base) is True
        assert scanner._should_ignore(Path("/repo/apps/web/pkg.test"), base) is True
        # Env files are never swallowed — top-level (already worked) or nested (the bug).
        assert scanner._should_ignore(Path("/repo/.env.test"), base) is False
        assert scanner._should_ignore(Path("/repo/apps/web/.env.test"), base) is False
        assert scanner._should_ignore(Path("/repo/config/.env.test"), base) is False


class TestUnicodeEncodedFiles:
    """#477: UTF-16/UTF-32/UTF-8-BOM env files are decoded, not skipped as binary."""

    @pytest.fixture
    def scanner(self) -> NativeScanner:
        return NativeScanner()

    _KEY = "AKIA" + "ZZ7QF4N3XW2KLMNP"

    @pytest.mark.parametrize(
        "encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-8-sig"]
    )
    def test_unicode_env_file_secret_detected(
        self, scanner: NativeScanner, tmp_path: Path, encoding: str
    ):
        env_file = tmp_path / ".env"
        env_file.write_text(f"AWS_ACCESS_KEY_ID={self._KEY}\n", encoding=encoding)

        result = scanner.scan([env_file])

        rule_ids = {f.rule_id for f in result.findings}
        assert any("aws" in r for r in rule_ids), f"{encoding} file skipped: {rule_ids}"

    def test_genuine_binary_still_skipped(self, scanner: NativeScanner, tmp_path: Path):
        """A real binary blob (NULs in both byte planes) is still skipped."""
        binary_file = tmp_path / "blob.dat"
        binary_file.write_bytes(bytes(range(8)) * 512 + b"AWS_ACCESS_KEY_ID=" + self._KEY.encode())

        result = scanner.scan([binary_file])

        assert len(result.findings) == 0

    def test_truncated_utf16_bom_is_still_decoded_not_skipped(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """#505: a BOM'd UTF-16 file with a bad/odd code unit is decoded, not skipped.

        Pre-fix the strict decode raised on the odd trailing byte, _decode_unicode_text
        returned None, and _looks_binary (True for ~50%-NUL UTF-16) made the scanner
        skip the whole file. With errors="replace" the BOM-identified text is decoded —
        the readable prefix survives — so a secret before the truncation is found.
        """
        from envdrift.scanner.native import _decode_unicode_text

        raw = b"\xff\xfe" + b"A\x00B\x00C"  # odd payload: last unit is truncated
        decoded = _decode_unicode_text(raw)
        assert decoded is not None, "BOM'd UTF-16 with a bad code unit was discarded"
        assert decoded.startswith("AB")

    def test_odd_length_utf16_env_file_secret_detected(
        self, scanner: NativeScanner, tmp_path: Path
    ):
        """#505: a UTF-16 env file whose byte length is odd is still scanned end to end."""
        env_file = tmp_path / ".env"
        body = f"AWS_ACCESS_KEY_ID={self._KEY}\n"
        # BOM-less UTF-16-LE payload plus a single stray byte -> odd total length,
        # which strict utf-16 decode rejects but the stride sniff tolerates.
        env_file.write_bytes(body.encode("utf-16-le") + b"\x00")

        result = scanner.scan([env_file])

        rule_ids = {f.rule_id for f in result.findings}
        assert any("aws" in r for r in rule_ids), f"odd-length UTF-16 file skipped: {rule_ids}"

    def test_stride_sniff_rejects_short_and_balanced_input(self):
        from envdrift.scanner.native import _sniff_utf16_stride

        assert _sniff_utf16_stride(b"A\x00B") is None  # too short
        assert _sniff_utf16_stride(b"\x00" * 16) is None  # NULs in both planes
        assert _sniff_utf16_stride(b"plain ascii text, no NUL bytes!") is None

    def test_stride_sniff_detects_both_endians(self):
        from envdrift.scanner.native import _sniff_utf16_stride

        text = "AWS_ACCESS_KEY_ID=value\n" * 4
        assert _sniff_utf16_stride(text.encode("utf-16-le")) == "utf-16-le"
        assert _sniff_utf16_stride(text.encode("utf-16-be")) == "utf-16-be"

    def test_stride_sniff_handles_odd_length_chunk(self):
        from envdrift.scanner.native import _sniff_utf16_stride

        raw = ("X=1\n" * 8).encode("utf-16-le") + b"Z"  # odd total length
        assert _sniff_utf16_stride(raw) == "utf-16-le"


class TestShouldIgnorePathResolution:
    """#477: dir-scoped ignores apply for relative / symlinked base paths."""

    def test_relative_base_applies_directory_patterns(self, tmp_path: Path, monkeypatch):
        """``scan([Path(".")])`` must ignore bin/** exactly like an absolute base."""
        scanner = NativeScanner()
        (tmp_path / "bin").mkdir()
        target = tmp_path / "bin" / "tool.cfg"
        target.write_text("X=1\n")
        monkeypatch.chdir(tmp_path)

        # Path() is the relative-cwd base exactly as ``guard .`` produces it.
        assert scanner._should_ignore(target.resolve(), Path()) is True

    def test_symlinked_base_applies_directory_patterns(self, tmp_path: Path):
        """A symlinked absolute base resolves to the physical path before matching."""
        real = tmp_path / "real"
        (real / "dist").mkdir(parents=True)
        target = (real / "dist" / "bundle.cfg").resolve()
        target.write_text("X=1\n")
        link = tmp_path / "link"
        try:
            link.symlink_to(real, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        scanner = NativeScanner()
        assert scanner._should_ignore(target, link) is True

    def test_outside_base_still_falls_back_to_full_path(self):
        """Files outside the base still match by filename via the fallback."""
        scanner = NativeScanner(ignore_patterns=["secret.txt"])
        assert scanner._should_ignore(Path("/outside/secret.txt"), Path("/base")) is True

    def test_a_symlink_loop_does_not_abort_the_scan(self, tmp_path: Path):
        """Before Python 3.13 ``Path.resolve()`` raises ``RuntimeError`` for a symlink loop.

        It escaped ``_should_ignore``, so one pair of tracked links to each other made the whole
        native scan fail with exit 5 ("Symlink loop") and no finding of the repository reported.
        """
        (tmp_path / "app.env").write_text(
            "GITHUB_TOKEN=" + "ghp_" + "SYNTHETIC0TEST0TOKEN0FOR0UNIT0TESTS0\n"
        )
        try:
            (tmp_path / "a").symlink_to("b")
            (tmp_path / "b").symlink_to("a")
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        result = NativeScanner().scan([tmp_path])

        assert result.error is None, result.error
        assert {finding.file_path.name for finding in result.findings} == {"app.env"}


class TestIgnorePathsBelowTheCwd:
    """#859: ``[guard] ignore_paths`` never match the directories above the cwd."""

    @staticmethod
    def _secret(path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"GITHUB_TOKEN={'ghp_' + 'SYNTHETIC0TEST0TOKEN0FOR0UNIT0TESTS0'}\n")
        return path

    def test_fallback_never_matches_the_absolute_path(self):
        """A file that cannot be placed below the scan path keeps only its name."""
        scanner = NativeScanner(additional_ignore_patterns=["**/build/**", "build"])
        assert scanner._should_ignore(Path("/ci/build/x/secret.txt"), Path("/base")) is False

    def test_symlinked_file_outside_the_scan_path_is_matched_where_it_was_found(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """A link in a checkout under ``build/`` was matched by its absolute path.

        Its target lies outside the scan path, so ``relative_to`` failed and
        ``build`` and ``**/build/**`` hid the secret behind it.
        """
        repo = tmp_path / "build" / "repo"
        target = self._secret(tmp_path / "shared" / "secret.txt")
        (repo / "proj").mkdir(parents=True)
        try:
            (repo / "proj" / "link.txt").symlink_to(target)
        except OSError as exc:  # Windows without the symlink privilege
            pytest.skip(f"cannot create a symlink here: {exc}")
        link = repo.resolve() / "proj" / "link.txt"
        monkeypatch.chdir(repo)

        hidden = NativeScanner(additional_ignore_patterns=["build", "**/build/**"])
        named = NativeScanner(additional_ignore_patterns=["proj/link.txt"])

        assert hidden._should_ignore(link, repo) is False
        assert named._should_ignore(link, repo) is True
        assert [f.file_path for f in hidden.scan([repo]).findings] == [link]

    def test_unresolvable_scan_path_is_matched_as_given(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        # Below tmp_path, which pytest resolves: a drive-less "/base" is no
        # absolute path on Windows, and resolving its files adds the drive.
        base = tmp_path / "base"
        real_resolve = Path.resolve

        def resolve(self: Path, strict: bool = False) -> Path:
            if self == base:
                raise OSError("permission denied")
            return real_resolve(self, strict)

        monkeypatch.setattr(Path, "resolve", resolve)
        scanner = NativeScanner()

        assert scanner._should_ignore(base / "node_modules" / "x.js", base) is True
        assert scanner._should_ignore(base / "src" / "x.js", base) is False

    def test_unresolvable_file_is_matched_where_it_was_found(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Never by its absolute path: a path-shaped default does not apply, as before."""
        base = tmp_path / "base"  # resolved, see test_unresolvable_scan_path_is_matched_as_given
        real_resolve = Path.resolve

        def resolve(self: Path, strict: bool = False) -> Path:
            if self.name == "x.js":
                raise OSError("permission denied")
            return real_resolve(self, strict)

        monkeypatch.setattr(Path, "resolve", resolve)
        found = base / "node_modules" / "x.js"

        assert NativeScanner()._should_ignore(found, base, base) is False
        scanner = NativeScanner(additional_ignore_patterns=["node_modules/*"])
        assert scanner._should_ignore(found, base, base) is True
        scanner = NativeScanner(additional_ignore_patterns=["**/base/**"])
        assert scanner._should_ignore(found, base, base) is False

    def test_cwd_can_be_given(self, tmp_path: Path):
        """``scan`` resolves the cwd once and hands it to every check."""
        cwd = tmp_path / "builds" / "repo"
        inside = self._secret(cwd / "app.env")
        scanner = NativeScanner(additional_ignore_patterns=["builds"])

        assert scanner._should_ignore(inside.resolve(), tmp_path, cwd.resolve()) is False
        assert scanner._should_ignore(inside.resolve(), tmp_path, tmp_path.resolve()) is True

    @pytest.mark.parametrize("pattern", ["builds", "builds/**", "repo"])
    def test_scan_path_above_the_cwd_matches_files_under_the_cwd_below_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str
    ):
        """``guard ../../..`` from ``builds/repo/proj``: the path below the scan
        path named ``builds`` and ``repo``, directories above the cwd.
        """
        cwd = tmp_path / "builds" / "repo" / "proj"
        inside = self._secret(cwd / "sub" / "app.env")
        outside = self._secret(tmp_path / "builds" / "repo" / "other" / "app.env")
        monkeypatch.chdir(cwd)
        scanner = NativeScanner(additional_ignore_patterns=[pattern])

        assert scanner._should_ignore(inside.resolve(), tmp_path) is False
        # Outside the cwd the path below the scan path is matched as before.
        assert scanner._should_ignore(outside.resolve(), tmp_path) is True
        assert {f.file_path for f in scanner.scan([tmp_path]).findings} == {inside.resolve()}

    def test_scan_path_above_the_cwd_still_matches_patterns_below_the_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        cwd = tmp_path / "builds" / "repo" / "proj"
        inside = self._secret(cwd / "sub" / "app.env")
        monkeypatch.chdir(cwd)

        for pattern in ("sub/*", "sub", "app.env"):
            scanner = NativeScanner(additional_ignore_patterns=[pattern])
            assert scanner._should_ignore(inside.resolve(), tmp_path) is True, pattern

    def test_built_in_patterns_still_match_below_the_scan_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """The defaults (``build/**``, ...) describe what is scanned, not the cwd."""
        cwd = tmp_path / "build" / "repo"
        inside = self._secret(cwd / "app.env")
        monkeypatch.chdir(cwd)

        assert NativeScanner()._should_ignore(inside.resolve(), tmp_path) is True
        assert NativeScanner()._should_ignore(inside.resolve(), cwd) is False

    @staticmethod
    def _link(link: Path, target: Path) -> None:
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(target)
        except OSError as exc:  # Windows without the symlink privilege
            pytest.skip(f"cannot create a symlink here: {exc}")

    @pytest.mark.parametrize("directory", ["build", "vendor", "node_modules/pkg", "dist"])
    def test_built_in_patterns_keep_scanning_a_link_to_a_file_elsewhere(
        self, tmp_path: Path, directory: str
    ):
        """A link inside ``vendor/`` to a file outside the scan path is scanned, as it was.

        Matched by its absolute path, no directory-scoped default ever applied
        to it, and no other scanner follows such a link.
        """
        target = self._secret(tmp_path / "shared" / "creds.env")
        repo = tmp_path / "repo"
        self._link(repo / directory / "link.env", target)
        link = repo.resolve() / directory / "link.env"

        assert NativeScanner()._should_ignore(link, repo) is False
        # A regular file there is skipped, as before.
        self._secret(repo / directory / "real.env")
        assert NativeScanner()._should_ignore(link.with_name("real.env"), repo) is True

    def test_built_in_patterns_match_a_link_to_a_file_elsewhere_by_name_and_directories(
        self, tmp_path: Path
    ):
        """Basename defaults still see the link's name and its directories below the scan path.

        Its absolute path is never matched, so a directory above the checkout
        named like a default (``x.egg``) does not hide it.
        """
        target = self._secret(tmp_path / "shared" / "creds.env")
        repo = tmp_path / "x.egg" / "repo"
        self._link(repo / "notes.md", target)
        self._link(repo / "pkg.egg" / "link.env", target)
        self._link(repo / "src" / "link.env", target)
        scanner = NativeScanner()

        assert scanner._should_ignore(repo.resolve() / "notes.md", repo) is True
        assert scanner._should_ignore(repo.resolve() / "pkg.egg" / "link.env", repo) is True
        assert scanner._should_ignore(repo.resolve() / "src" / "link.env", repo) is False

    @pytest.mark.parametrize("pattern", ["builds/**", "builds", "shared.txt"])
    def test_scan_path_above_the_cwd_matches_a_link_by_where_it_was_found(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str
    ):
        """``guard ../..`` from ``builds/repo``: a link to ``builds/shared.txt`` (#859).

        Its target is outside the cwd but below the scan path, and its path
        there named ``builds``, a directory above the cwd, so the link was
        skipped while ``guard .`` scanned it.
        """
        cwd = tmp_path / "builds" / "repo"
        target = self._secret(tmp_path / "builds" / "shared.txt")
        self._link(cwd / "proj" / "link.txt", target)
        link = cwd.resolve() / "proj" / "link.txt"
        monkeypatch.chdir(cwd)
        scanner = NativeScanner(additional_ignore_patterns=[pattern])

        assert scanner._should_ignore(link, tmp_path) is False
        assert scanner._should_ignore(link, cwd) is False
        assert NativeScanner(additional_ignore_patterns=["proj/*"])._should_ignore(link, tmp_path)

    def test_scan_path_above_the_cwd_matches_a_link_within_the_cwd_by_its_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """As ``guard .`` does: the target's path below the cwd when it is under it."""
        cwd = tmp_path / "builds" / "repo"
        target = self._secret(cwd / "real" / "app.env")
        self._link(cwd / "proj" / "link.env", target)
        link = cwd.resolve() / "proj" / "link.env"
        monkeypatch.chdir(cwd)

        for base in (tmp_path, cwd):
            assert NativeScanner(additional_ignore_patterns=["real/*"])._should_ignore(link, base)
            assert not NativeScanner(additional_ignore_patterns=["builds/**"])._should_ignore(
                link, base
            )

    @pytest.mark.parametrize("pattern", ["builds/**", "builds", "repo"])
    def test_scan_path_above_the_cwd_matches_a_link_outside_the_cwd_by_its_target_under_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str
    ):
        """``guard ../..`` from ``builds/repo``: ``builds/elsewhere/link.env`` -> ``real.env``.

        The link's real location is under the cwd, so it is named by that
        location below the cwd, as the scan engine names it. It was matched by
        its target's path below the scan path, ``builds/repo/real.env``, whose
        directories are above the cwd, so these patterns dropped the link.
        """
        cwd = tmp_path / "builds" / "repo"
        target = self._secret(cwd / "real.env")
        self._link(tmp_path / "builds" / "elsewhere" / "link.env", target)
        link = tmp_path.resolve() / "builds" / "elsewhere" / "link.env"
        monkeypatch.chdir(cwd)
        scanner = NativeScanner(additional_ignore_patterns=[pattern])

        assert scanner._should_ignore(link, tmp_path) is False
        assert NativeScanner(additional_ignore_patterns=["real.env"])._should_ignore(link, tmp_path)
        assert {f.file_path for f in scanner.scan([tmp_path]).findings} == {link, target.resolve()}

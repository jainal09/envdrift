"""Regression tests: `envdrift encrypt` gitignores the dotenvx `.env.keys`.

A new user who encrypts in a git repo must not be able to accidentally commit
the private decryption keys (which would defeat the encryption). Surfaced by
dogfooding the first-run flow.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

import envdrift.cli_commands.encryption as enc
from envdrift.cli_commands.encryption import _protect_private_keys
from tests.helpers import run_printed


def _git_init(path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)  # nosec B603, B607


class TestProtectPrivateKeys:
    """Tests for the .env.keys gitignore guard run after a successful encrypt."""

    def test_gitignores_env_keys_and_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _git_init(tmp_path)
        (tmp_path / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc123\n")
        monkeypatch.chdir(tmp_path)

        warnings: list[str] = []
        monkeypatch.setattr(enc, "print_warning", warnings.append)

        _protect_private_keys(Path(".env"))

        assert ".env.keys" in (tmp_path / ".gitignore").read_text()
        assert any("never commit your private keys" in w for w in warnings)

    def test_noop_when_no_env_keys(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """SOPS (and any flow without a .env.keys) leaves no .gitignore behind."""
        _git_init(tmp_path)
        monkeypatch.chdir(tmp_path)

        warnings: list[str] = []
        monkeypatch.setattr(enc, "print_warning", warnings.append)

        _protect_private_keys(Path(".env"))

        assert not (tmp_path / ".gitignore").exists()
        assert warnings == []

    def test_no_duplicate_or_warning_when_already_ignored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _git_init(tmp_path)
        (tmp_path / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        (tmp_path / ".gitignore").write_text(".env.keys\n")
        monkeypatch.chdir(tmp_path)

        warnings: list[str] = []
        monkeypatch.setattr(enc, "print_warning", warnings.append)

        _protect_private_keys(Path(".env"))

        # Already protected -> no duplicate entry and no (noisy) warning.
        assert (tmp_path / ".gitignore").read_text().count(".env.keys") == 1
        assert warnings == []


def _commit_keys(repo: Path) -> None:
    """``.env.keys`` committed in ``repo``, as a user did before envdrift ignored it."""
    (repo / ".env.keys").write_text("DOTENV_PRIVATE_KEY=old\n")
    for args in (["add", ".env.keys"], ["commit", "-q", "-m", "keys"]):
        subprocess.run(  # nosec B603, B607
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
            + ["-c", "commit.gpgsign=false", *args],
            cwd=repo,
            check=True,
        )


class TestKeysFileGitWouldStage:
    """The entry does not keep git from staging a key file it tracks or re-includes (#1057)."""

    @pytest.fixture
    def errors(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        printed: list[str] = []
        monkeypatch.setattr(enc, "print_error", printed.append)
        return printed

    def test_a_tracked_keys_file_is_not_called_protected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        _git_init(tmp_path)
        _commit_keys(tmp_path)
        monkeypatch.chdir(tmp_path)

        assert _protect_private_keys(Path(".env")) is False

        assert errors == [
            "git tracks .env.keys, which holds the private key, so .gitignore does not keep "
            "`git add .` from staging it, and the keys it held are in the history. Run "
            "`git --literal-pathspecs rm --cached -- .env.keys`, commit that, and rotate those keys."
        ]

    def test_a_re_included_keys_file_is_not_called_protected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        _git_init(tmp_path)
        (tmp_path / "config").mkdir()
        (tmp_path / "config" / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        (tmp_path / "config" / ".gitignore").write_text("!.env.keys\n")
        monkeypatch.chdir(tmp_path)

        assert _protect_private_keys(Path("config") / ".env") is False

        assert len(errors) == 1
        assert errors[0].startswith(
            f"git does not ignore {Path('config') / '.env.keys'}, which holds the private key: "
            "a rule in your git ignore files re-includes it"
        )

    def test_git_failing_to_answer_is_not_called_protected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        _git_init(tmp_path)
        (tmp_path / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        (tmp_path / ".gitignore").write_text(".env.keys\n")
        (tmp_path / ".git" / "index").write_bytes(b"not an index")
        monkeypatch.chdir(tmp_path)

        assert _protect_private_keys(Path(".env")) is False

        assert len(errors) == 1
        assert errors[0].startswith(
            "git could not say whether it ignores .env.keys (git check-ignore exited 128"
        )

    def test_git_unable_to_say_it_tracks_the_file_gets_both_causes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        from envdrift.utils.git import GitError

        _git_init(tmp_path)
        _commit_keys(tmp_path)
        monkeypatch.chdir(tmp_path)

        def cannot_tell(_path: Path) -> bool:
            raise GitError("git could not tell")

        monkeypatch.setattr(enc, "git_tracks", cannot_tell)

        assert _protect_private_keys(Path(".env")) is False

        assert errors == [
            "git does not ignore .env.keys, which holds the private key, so `git add .` would "
            "stage it: git tracks it, or a rule in your git ignore files re-includes it. If "
            "`git ls-files` lists it, run `git --literal-pathspecs rm --cached -- .env.keys` and rotate the keys it held."
        ]

    def test_encrypt_exits_1_after_writing_a_key_into_a_tracked_keys_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        """On the failure path too: dotenvx may have written a key before it failed."""
        import typer

        from envdrift.encryption.base import EncryptionResult

        class _Backend:
            name = "dotenvx"

            def __init__(self, success: bool) -> None:
                self.success = success

            def encrypt(self, env_file: Path, **_kwargs: object) -> EncryptionResult:
                (env_file.parent / ".env.keys").write_text("DOTENV_PRIVATE_KEY=new\n")
                return EncryptionResult(success=self.success, message="failed", file_path=env_file)

        _git_init(tmp_path)
        _commit_keys(tmp_path)
        monkeypatch.chdir(tmp_path)
        (tmp_path / ".env").write_text("API_KEY=x\n")

        for success in (True, False):
            errors.clear()
            with pytest.raises(typer.Exit) as exc:
                enc._encrypt_one_file(Path(".env"), _Backend(success), {}, smart_enabled=False)  # type: ignore[arg-type]

            assert exc.value.exit_code == 1
            assert any(error.startswith("git tracks .env.keys") for error in errors), errors


def _symlink(link: Path, target: Path) -> None:
    """``link``, a symlink to ``target``; the test is skipped where none can be made."""
    if sys.platform == "win32":
        pytest.skip("making a symlink needs privileges on Windows")
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")


def _stageable(repo: Path) -> list[str]:
    """What `git add -A` in ``repo`` would stage, by path (the user's global excludes aside)."""
    result = subprocess.run(  # nosec B603, B607
        ["git", "-c", "core.excludesfile=/dev/null", "add", "-A", "--dry-run"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.split("'")[1] for line in result.stdout.splitlines() if "'" in line]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(  # nosec B603, B607
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
        + ["-c", "commit.gpgsign=false", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


class TestSymlinkedKeysFile:
    """`git add .` stages a symlinked keys file as the link, and its target where that is.

    Only the target was gitignored and checked: the link was staged without a word, and
    in a clone without the target dotenvx writes a new keys file in the broken link's
    place, which `git commit -a` commits.
    """

    @pytest.fixture
    def errors(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        printed: list[str] = []
        monkeypatch.setattr(enc, "print_error", printed.append)
        return printed

    @pytest.fixture
    def repo(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        repo = tmp_path / "repo"
        repo.mkdir()
        _git_init(repo)
        monkeypatch.chdir(repo)
        return repo

    def test_a_link_to_a_keys_file_outside_the_repository_is_gitignored(
        self, repo: Path, tmp_path: Path
    ) -> None:
        shared = tmp_path / "shared"
        shared.mkdir()
        (shared / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(repo / ".env.keys", shared / ".env.keys")

        assert enc.protect_keys_file(Path(".env.keys")) is None

        assert (repo / ".gitignore").read_text().splitlines() == [".env.keys"]
        assert ".env.keys" not in _stageable(repo)
        assert (repo / ".env.keys").is_symlink()

    def test_a_link_and_its_target_in_the_repository_are_both_gitignored(self, repo: Path) -> None:
        (repo / "keys").mkdir()
        (repo / "keys" / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(repo / ".env.keys", Path("keys") / ".env.keys")

        assert enc.protect_keys_file(Path(".env.keys")) is None

        assert sorted((repo / ".gitignore").read_text().splitlines()) == [
            ".env.keys",
            "keys/.env.keys",
        ]
        assert _stageable(repo) == [".gitignore"]

    def test_a_tracked_target_is_named_and_untracked_where_git_finds_it(
        self, repo: Path, errors: list[str]
    ) -> None:
        """The error named the link, and its `git rm --cached -- .env.keys` matched nothing."""
        (repo / "keys").mkdir()
        (repo / "keys" / ".env.keys").write_text("DOTENV_PRIVATE_KEY=old\n")
        _git(repo, "add", "keys/.env.keys")
        _git(repo, "commit", "-q", "-m", "keys")
        _symlink(repo / ".env.keys", Path("keys") / ".env.keys")

        assert enc._protect_private_keys(Path(".env")) is False

        assert errors == [
            f"git tracks {Path('keys') / '.env.keys'}, which holds the private key (.env.keys "
            "leads to it through a symlink), so .gitignore does not keep `git add .` from "
            "staging it, and the keys it held are in the history. Run "
            "`git -C keys --literal-pathspecs rm --cached -- .env.keys`, commit that, and rotate those keys."
        ]

    def test_a_tracked_link_is_not_called_protected(
        self, repo: Path, tmp_path: Path, errors: list[str]
    ) -> None:
        shared = tmp_path / "shared"
        shared.mkdir()
        (shared / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(repo / ".env.keys", shared / ".env.keys")
        _git(repo, "add", ".env.keys")
        _git(repo, "commit", "-q", "-m", "link")

        assert enc._protect_private_keys(Path(".env")) is False

        assert errors == [
            "git tracks .env.keys, a symlink to the private-key file "
            f"{(shared / '.env.keys').resolve()}, so .gitignore does not keep `git add .` from "
            "staging it: in a clone without that file the link is broken, dotenvx writes a "
            "new private key in its place, and `git commit -a` commits it. Run "
            "`git --literal-pathspecs rm --cached -- .env.keys` and commit that."
        ]

    def test_a_link_a_rule_re_includes_is_not_called_protected(
        self, repo: Path, errors: list[str]
    ) -> None:
        (repo / "config").mkdir()
        (repo / "config" / ".gitignore").write_text("!.env.keys\n")
        (repo / "real.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(repo / "config" / ".env.keys", Path("..") / "real.keys")

        assert enc._protect_private_keys(Path("config") / ".env") is False

        link = Path("config") / ".env.keys"
        assert errors == [
            f"git does not ignore {link}, a symlink to the private-key file real.keys: a rule "
            "in your git ignore files re-includes it (a `!` pattern, for example), so "
            "`git add .` would stage it. Remove that rule or make it more specific."
        ]

    def test_git_failing_to_answer_for_the_link_is_not_called_protected(
        self, repo: Path, tmp_path: Path, errors: list[str]
    ) -> None:
        shared = tmp_path / "shared"
        shared.mkdir()
        (shared / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(repo / ".env.keys", shared / ".env.keys")
        (repo / ".git" / "index").write_bytes(b"not an index")

        assert enc._protect_private_keys(Path(".env")) is False

        assert len(errors) == 1
        assert errors[0].startswith(
            "git could not say whether it ignores .env.keys (git check-ignore exited 128"
        ), errors
        assert errors[0].endswith(
            f"), a symlink to the private-key file {(shared / '.env.keys').resolve()}, so "
            "envdrift cannot make sure `git add .` would not stage it. Never commit it."
        ), errors

    def test_git_unable_to_say_it_tracks_the_link_gets_both_causes(
        self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        from envdrift.utils.git import GitError

        shared = tmp_path / "shared"
        shared.mkdir()
        (shared / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(repo / ".env.keys", shared / ".env.keys")
        _git(repo, "add", ".env.keys")
        _git(repo, "commit", "-q", "-m", "link")

        def cannot_tell(_path: Path, **_kwargs: object) -> bool:
            raise GitError("git could not tell")

        monkeypatch.setattr(enc, "git_tracks", cannot_tell)

        assert enc._protect_private_keys(Path(".env")) is False

        assert errors == [
            "git does not ignore .env.keys, a symlink to the private-key file "
            f"{(shared / '.env.keys').resolve()}, so `git add .` would stage it: git tracks "
            "it, or a rule in your git ignore files re-includes it. If `git ls-files` lists "
            "it, run `git --literal-pathspecs rm --cached -- .env.keys` and commit that."
        ]


class TestKeysFileInASubmodule:
    """A keys file, or a link to one, that a submodule tracks is untracked in the submodule.

    git is asked in the submodule's repository whether it tracks the file. The
    `git rm --cached` the error gave ran in the superproject, where git refused it: the
    path is in a submodule, so the advice left the key tracked.
    """

    @pytest.fixture
    def errors(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        printed: list[str] = []
        monkeypatch.setattr(enc, "print_error", printed.append)
        return printed

    @pytest.fixture
    def upstream(self, tmp_path: Path) -> Path:
        upstream = tmp_path / "upstream"
        upstream.mkdir()
        _git_init(upstream)
        return upstream

    def _add_submodule(self, upstream: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """``upstream`` as the submodule ``sub`` of a superproject, the working directory."""
        superproject = upstream.parent / "super"
        superproject.mkdir()
        _git_init(superproject)
        allow_local = ("-c", "protocol.file.allow=always")  # git refuses a local one otherwise
        _git(superproject, *allow_local, "submodule", "add", "-q", str(upstream), "sub")
        _git(superproject, "commit", "-q", "-m", "submodule")
        monkeypatch.chdir(superproject)
        return superproject / "sub"

    def _tracked(self, repo: Path) -> list[str]:
        """The paths git tracks in ``repo``."""
        listed = subprocess.run(  # nosec B603, B607
            ["git", "ls-files"], cwd=repo, capture_output=True, text=True, check=True
        )
        return listed.stdout.splitlines()

    def _untrack(self, error: str, ends: str) -> subprocess.CompletedProcess[str]:
        """Run the `git rm --cached` that ``error`` gives, which ``ends`` follows, as printed."""
        untrack = re.search(rf"Run `(git [^`]*rm --cached -- [^`]+)`{ends}", error)
        assert untrack, error
        return run_printed(untrack.group(1), Path.cwd())

    def test_a_tracked_keys_file_is_untracked_in_the_submodule(
        self, upstream: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        _commit_keys(upstream)
        submodule = self._add_submodule(upstream, monkeypatch)

        assert _protect_private_keys(Path("sub") / ".env") is False

        assert len(errors) == 1
        assert errors[0].startswith(
            f"git tracks {Path('sub') / '.env.keys'}, which holds the private key"
        ), errors
        untracked = self._untrack(errors[0], ", commit that")
        assert untracked.returncode == 0, untracked.stderr
        assert (
            "Run `git -C sub --literal-pathspecs rm --cached -- .env.keys`, commit that"
            in errors[0]
        )
        assert ".env.keys" not in self._tracked(submodule)

    def test_a_tracked_link_is_untracked_in_the_submodule(
        self, upstream: Path, monkeypatch: pytest.MonkeyPatch, errors: list[str]
    ) -> None:
        """The command names the link, where git tracks it, not the file it points to."""
        shared = upstream.parent / "shared"
        shared.mkdir()
        (shared / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n")
        _symlink(upstream / ".env.keys", shared / ".env.keys")
        _git(upstream, "add", ".env.keys")
        _git(upstream, "commit", "-q", "-m", "link")
        submodule = self._add_submodule(upstream, monkeypatch)

        assert _protect_private_keys(Path("sub") / ".env") is False

        assert len(errors) == 1
        assert errors[0].startswith(
            f"git tracks {Path('sub') / '.env.keys'}, a symlink to the private-key file"
        ), errors
        untracked = self._untrack(errors[0], " and commit that")
        assert untracked.returncode == 0, untracked.stderr
        assert (
            "Run `git -C sub --literal-pathspecs rm --cached -- .env.keys` and commit that"
            in errors[0]
        )
        assert ".env.keys" not in self._tracked(submodule)
        assert (submodule / ".env.keys").is_symlink()

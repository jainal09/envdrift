"""Regression tests: `envdrift encrypt` gitignores the dotenvx `.env.keys`.

A new user who encrypts in a git repo must not be able to accidentally commit
the private decryption keys (which would defeat the encryption). Surfaced by
dogfooding the first-run flow.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import envdrift.cli_commands.encryption as enc
from envdrift.cli_commands.encryption import _protect_private_keys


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
            "`git rm --cached -- .env.keys`, commit that, and rotate those keys."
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
            "`git ls-files` lists it, run `git rm --cached -- .env.keys` and rotate the keys it held."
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

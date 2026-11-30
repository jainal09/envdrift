"""Unit tests for #1091: lock makes git ignore the keys file it writes or uses.

dotenvx writes a new private key to the mapping's keys file when the folder holds none,
and lock said the files were ready to commit while ``git add -A`` would stage the key.
lock now runs encrypt's check on each keys file: an entry goes in ``.gitignore``, and a
file git still would stage (it tracks it, or a rule re-includes it) fails the run.

The real ``lock`` CLI runs through ``CliRunner`` in a real git repository. The vault
loader and the encryption backend are stand-ins (the backend writes nothing), so the
keys file is written by the test as dotenvx would write it. The end-to-end versions,
with the real dotenvx binary, are in ``tests/integration/test_lock_outcome_e2e.py``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.encryption import EncryptionProvider
from envdrift.sync.config import ServiceMapping, SyncConfig
from tests.helpers import DummyEncryptionBackend, native_path

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

runner = CliRunner()


def _flat(output: str) -> str:
    return " ".join(output.split())


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603, B607
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
        + ["-c", "commit.gpgsign=false", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A git repo whose ``svc`` mapping holds a plaintext file and the key dotenvx wrote."""
    assert _git(tmp_path, "init", "-q").returncode == 0
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")
    (tmp_path / "svc" / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "ab" * 32 + "\n", encoding="utf-8"
    )
    config = SyncConfig(
        mappings=[ServiceMapping(secret_name="svc-key", folder_path=Path("svc"))],
        max_workers=1,
    )
    monkeypatch.setattr(
        "envdrift.cli_commands.sync.load_sync_config_and_client",
        lambda **_: (config, object(), "azure", "https://vault", None, None),
    )
    monkeypatch.setattr(
        "envdrift.cli_commands.encryption_helpers.resolve_encryption_backend",
        lambda _config_file: (DummyEncryptionBackend(), EncryptionProvider.DOTENVX, None),
    )
    monkeypatch.setattr("envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: [])
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_the_keys_file_is_gitignored(repo: Path) -> None:
    result = runner.invoke(app, ["lock", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 0, result.output
    assert "Added svc/.env.keys to .gitignore" in out
    assert "ready to commit" in out
    assert _git(repo, "check-ignore", "-q", "svc/.env.keys").returncode == 0


def test_a_tracked_keys_file_fails_the_run(repo: Path) -> None:
    assert _git(repo, "add", "svc/.env.keys").returncode == 0
    assert _git(repo, "commit", "-q", "-m", "keys").returncode == 0

    result = runner.invoke(app, ["lock", "--force"])

    out = _flat(result.output)
    keys = native_path("svc/.env.keys")  # the command names it unquoted on every platform
    assert result.exit_code == 1, result.output
    assert f"{keys} - error: git tracks {keys}, which holds the private key" in out
    assert f"Run `git rm --cached -- {keys}`, commit that, and rotate those keys." in out
    assert "Errors: 1" in out
    assert "ready to commit" not in out


def test_a_gitignore_that_cannot_be_read_fails_the_run(repo: Path) -> None:
    """A directory where .gitignore should be: the entry cannot be written."""
    (repo / ".gitignore").mkdir()

    result = runner.invoke(app, ["lock", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert f"Could not add {native_path('svc/.env.keys')} to .gitignore" in out
    assert "add it to .gitignore yourself and never commit it" in out
    assert "ready to commit" not in out


def test_check_writes_no_gitignore(repo: Path) -> None:
    """``--check`` is a dry run: it changes nothing, .gitignore included."""
    result = runner.invoke(app, ["lock", "--check"])

    assert result.exit_code == 1, result.output  # the file still needs encryption
    assert not (repo / ".gitignore").exists()


PARTIAL_CONFIG = """\
[partial_encryption]
enabled = true

[[partial_encryption.environments]]
name = "production"
clear_file = "partial/.env.production.clear"
secret_file = "partial/.env.production.secret"
combined_file = "partial/.env.production"
"""


@pytest.fixture
def partial_repo(repo: Path) -> Path:
    """``repo`` plus a partial-encryption environment in ``partial``, which holds no key."""
    (repo / "envdrift.toml").write_text(PARTIAL_CONFIG, encoding="utf-8")
    (repo / "partial").mkdir()
    (repo / "partial" / ".env.production.clear").write_text("PUBLIC_URL=x\n", encoding="utf-8")
    (repo / "partial" / ".env.production.secret").write_text("DB_PASSWORD=p\n", encoding="utf-8")
    return repo


@pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed")
def test_the_keys_file_of_a_partial_secret_file_is_gitignored(partial_repo: Path) -> None:
    """``--all`` encrypts the secret file with the real dotenvx, which writes a key beside it."""
    result = runner.invoke(app, ["lock", "--all", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 0, result.output
    assert (partial_repo / "partial" / ".env.keys").is_file()
    assert "Added partial/.env.keys to .gitignore" in out
    assert "ready to commit" in out
    assert _git(partial_repo, "check-ignore", "-q", "partial/.env.keys").returncode == 0


def test_check_all_writes_no_gitignore(partial_repo: Path) -> None:
    """``--all --check`` encrypts no secret file, so it has no keys file to gitignore."""
    (partial_repo / "partial" / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "cd" * 32 + "\n", encoding="utf-8"
    )

    result = runner.invoke(app, ["lock", "--all", "--check"])

    assert result.exit_code == 1, result.output  # both files still need encryption
    assert not (partial_repo / ".gitignore").exists()

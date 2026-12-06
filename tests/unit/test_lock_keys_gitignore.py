"""Unit tests for #1091: lock makes git ignore the keys file it writes or uses.

dotenvx writes a new private key to the mapping's keys file when the folder holds none,
and lock said the files were ready to commit while ``git add -A`` would stage the key.
lock now runs encrypt's check on each keys file: an entry goes in ``.gitignore``, and a
file git still would stage (it tracks it, or a rule re-includes it) fails the run.

The real ``lock`` CLI runs through ``CliRunner`` in a real git repository. The vault
loader and the encryption backend are stand-ins (the backend writes nothing), so the
keys file is written by the test as dotenvx would write it, or, for ``--sync-keys``, by
the real sync engine from an in-memory vault. The test that needs the real dotenvx
binary runs the same way in ``tests/integration/test_lock_keys_gitignore_e2e.py``. The
end-to-end versions, which run the CLI as a subprocess with the real dotenvx binary, are
in ``tests/integration/test_lock_outcome_e2e.py``.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.encryption import EncryptionProvider
from envdrift.sync.config import ServiceMapping, SyncConfig
from tests.helpers import DummyEncryptionBackend, native_path
from tests.lock_helpers import (
    KEY_NAME,
    PARTIAL_CONFIG,
    _flat,
    _git,
    _new_key,
    _Vault,
    partial_repo_fixture,  # noqa: F401  (fixture: partial_repo)
    repo_fixture,  # noqa: F401  (fixture: repo)
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

runner = CliRunner()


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
    keys = native_path("svc/.env.keys")
    assert result.exit_code == 1, result.output
    assert f"{keys} - error: git tracks {keys}, which holds the private key" in out
    # git runs in the file's folder, where it finds the repository that tracks the file.
    assert (
        "Run `git -C svc --literal-pathspecs rm --cached -- .env.keys`, commit that, and rotate "
        "those keys."
    ) in out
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


def test_check_all_writes_no_gitignore(partial_repo: Path) -> None:
    """``--all --check`` encrypts no secret file, so it has no keys file to gitignore."""
    (partial_repo / "partial" / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "cd" * 32 + "\n", encoding="utf-8"
    )

    result = runner.invoke(app, ["lock", "--all", "--check"])

    assert result.exit_code == 1, result.output  # both files still need encryption
    assert not (partial_repo / ".gitignore").exists()


class _InterruptedAt(dict):
    """A vault's secrets by name, but reading the one named ``name`` is interrupted, as by
    Ctrl-C while the vault answers."""

    def __init__(self, name: str, stored: dict[str, str]) -> None:
        super().__init__(stored)
        self.name = name

    def __getitem__(self, name: str) -> str:
        if name == self.name:
            raise KeyboardInterrupt
        return super().__getitem__(name)


@pytest.fixture
def sync_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A git repo of mapped folders, each with a plaintext file and no keys file, that
    ``lock --sync-keys`` syncs from the vault holding the secrets it is given."""

    def _use(stored: dict[str, str], folders: list[str]) -> Path:
        assert _git(tmp_path, "init", "-q").returncode == 0
        for folder in folders:
            (tmp_path / folder).mkdir()
            (tmp_path / folder / ".env.production").write_text(
                "API_TOKEN=plain\n", encoding="utf-8"
            )
        config = SyncConfig(
            mappings=[
                ServiceMapping(
                    secret_name=f"{folder}-key", folder_path=Path(folder), environment="production"
                )
                for folder in folders
            ],
            max_workers=1,
        )
        vault = _Vault(stored)
        monkeypatch.setattr(
            "envdrift.cli_commands.sync.load_sync_config_and_client",
            lambda **_: (config, vault, "hashicorp", "http://vault", None, None),
        )
        monkeypatch.setattr(
            "envdrift.cli_commands.encryption_helpers.resolve_encryption_backend",
            lambda _config_file: (DummyEncryptionBackend(), EncryptionProvider.DOTENVX, None),
        )
        monkeypatch.setattr(
            "envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: []
        )
        monkeypatch.chdir(tmp_path)
        return tmp_path

    return _use


class TestTheKeysFilesSyncKeysWrites:
    """``--sync-keys`` writes the vault key into a keys file before lock encrypts anything.

    lock made git ignore only the keys files of the env files it went on to lock. A keys
    file the sync wrote was left for ``git add .`` to stage when lock stopped before its
    encrypt step (a declined update, a key that failed to sync) or skipped the mapping's
    env file (a partial-encryption file without ``--all``).
    """

    def test_a_declined_update_gitignores_the_keys_file_sync_wrote(self, sync_repo) -> None:
        vault_key = _new_key()
        repo = sync_repo(
            {"new-key": f"{KEY_NAME}={vault_key}", "old-key": f"{KEY_NAME}={_new_key()}"},
            ["new", "old"],
        )
        (repo / "old" / ".env.keys").write_text(f"{KEY_NAME}={_new_key()}\n", encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys"], input="n\n")

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert (
            "The vault key update was declined for old (old-key): the local key differs from "
            "the vault key, so nothing was encrypted." in out
        )
        assert "Encrypting environment files" not in out
        assert vault_key in (repo / "new" / ".env.keys").read_text(encoding="utf-8")
        assert "Added new/.env.keys to .gitignore" in out
        assert _git(repo, "check-ignore", "-q", "new/.env.keys").returncode == 0

    def test_a_failed_sync_gitignores_the_keys_file_it_wrote(self, sync_repo) -> None:
        vault_key = _new_key()
        repo = sync_repo({"new-key": f"{KEY_NAME}={vault_key}"}, ["new", "gone"])

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert (
            "Cannot proceed with encryption due to key sync errors. Nothing was encrypted." in out
        )
        assert vault_key in (repo / "new" / ".env.keys").read_text(encoding="utf-8")
        assert "Added new/.env.keys to .gitignore" in out
        assert _git(repo, "check-ignore", "-q", "new/.env.keys").returncode == 0

    def test_an_interrupted_sync_gitignores_the_keys_file_it_wrote(self, sync_repo) -> None:
        """Ctrl-C while the sync fetches the second mapping's key, after it wrote the first.

        lock read the keys files the sync wrote from the result the sync returns, which an
        interrupted sync never does, so the first one was left for ``git add .`` to stage
        (CodeRabbit, PR #1107). A keys file the sync did not write gets no entry.
        """
        vault_key = _new_key()
        stored = _InterruptedAt("stop-key", {"new-key": f"{KEY_NAME}={vault_key}", "stop-key": ""})
        repo = sync_repo(stored, ["new", "stop"])

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 130, result.output  # 128 + SIGINT, as for any Ctrl-C
        assert vault_key in (repo / "new" / ".env.keys").read_text(encoding="utf-8")
        assert "Added new/.env.keys to .gitignore" in out
        assert _git(repo, "check-ignore", "-q", "new/.env.keys").returncode == 0
        assert not (repo / "stop" / ".env.keys").exists()
        assert "stop/" not in (repo / ".gitignore").read_text(encoding="utf-8")

    def test_a_skipped_partial_file_gitignores_the_keys_file_sync_wrote(self, sync_repo) -> None:
        """Without ``--all``, lock skips the mapping's file: it is a combined file."""
        vault_key = _new_key()
        repo = sync_repo({"svc-key": f"{KEY_NAME}={vault_key}"}, ["svc"])
        (repo / "envdrift.toml").write_text(
            PARTIAL_CONFIG.replace('"partial/', '"svc/'), encoding="utf-8"
        )

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 0, result.output
        assert "skipped (partial encryption combined file, use --all to include)" in out
        assert vault_key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
        assert "Added svc/.env.keys to .gitignore" in out
        assert _git(repo, "check-ignore", "-q", "svc/.env.keys").returncode == 0

    def test_check_sync_keys_writes_neither_keys_file_nor_gitignore(self, sync_repo) -> None:
        """``--check`` is a dry run even with ``--sync-keys`` (#1119): no keys file is written."""
        vault_key = _new_key()
        repo = sync_repo({"svc-key": f"{KEY_NAME}={vault_key}"}, ["svc"])
        gitignore = repo / ".gitignore"
        before = gitignore.read_bytes() if gitignore.exists() else None

        result = runner.invoke(app, ["lock", "--sync-keys", "--check"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "Key file does not exist" in out
        assert not (repo / "svc" / ".env.keys").exists()
        assert (gitignore.read_bytes() if gitignore.exists() else None) == before

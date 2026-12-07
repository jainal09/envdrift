"""Unit tests for #1096: ``sync`` and ``pull`` make git ignore the keys file they write.

``encrypt``, ``push`` and ``lock`` (#1091) make git ignore the keys file they write, but
``sync`` and ``pull`` wrote the vault key to the mapping's ``.env.keys`` and said they
succeeded while the next ``git add -A`` staged it. Both now run encrypt's check on each
keys file the key sync created or changed: an entry goes in ``.gitignore``, and a file git
would still stage (it tracks it, or a rule re-includes it) fails the command.

The real ``sync`` and ``pull`` CLI run through ``CliRunner`` in a real git repository, with
the real sync engine and an in-memory stand-in for the vault. The end-to-end versions, which
run the CLI as a subprocess that reads a HashiCorp Vault through hvac, are in
``tests/integration/test_sync_pull_keys_gitignore_e2e.py``.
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
from tests.lock_helpers import KEY_NAME, _flat, _git, _new_key, _Vault

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

runner = CliRunner()


class _InterruptedAt(dict):
    """A vault's secrets by name; reading the one named ``name`` is interrupted, as by Ctrl-C."""

    def __init__(self, name: str, stored: dict[str, str]) -> None:
        super().__init__(stored)
        self.name = name

    def __getitem__(self, name: str) -> str:
        if name == self.name:
            raise KeyboardInterrupt
        return super().__getitem__(name)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A git repo of mapped folders, each with a plaintext production env file and no keys
    file, that ``sync`` and ``pull`` sync from a vault holding the secrets it is given.

    Each folder's secret is named ``<folder>-key``. ``pull`` decrypts with a backend that
    records its calls and writes nothing.
    """

    def _use(stored: dict[str, str], folders: list[str]) -> tuple[Path, DummyEncryptionBackend]:
        assert _git(tmp_path, "init", "-q").returncode == 0
        for folder in folders:
            (tmp_path / folder).mkdir()
            (tmp_path / folder / ".env.production").write_text("DEBUG=0\n", encoding="utf-8")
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
        backend = DummyEncryptionBackend()
        monkeypatch.setattr(
            "envdrift.cli_commands.sync.load_sync_config_and_client",
            lambda **_: (config, vault, "hashicorp", "http://vault", None, None),
        )
        monkeypatch.setattr(
            "envdrift.cli_commands.encryption_helpers.resolve_encryption_backend",
            lambda _config_file: (backend, EncryptionProvider.DOTENVX, None),
        )
        monkeypatch.setattr(
            "envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: []
        )
        monkeypatch.chdir(tmp_path)
        return tmp_path, backend

    return _use


def _commit_keys(repo: Path, folder: str) -> None:
    """Commit ``<folder>/.env.keys`` holding a key the vault does not hold."""
    (repo / folder / ".env.keys").write_text(f"{KEY_NAME}={_new_key()}\n", encoding="utf-8")
    assert _git(repo, "add", "--force", f"{folder}/.env.keys").returncode == 0
    assert _git(repo, "commit", "-q", "-m", "keys").returncode == 0


@pytest.mark.parametrize(
    ("args", "done"),
    [
        (["sync", "--force"], "All services synced successfully"),
        (["pull", "--force"], "Setup complete!"),
    ],
    ids=["sync", "pull"],
)
def test_the_keys_file_it_writes_is_gitignored(project, args: list[str], done: str) -> None:
    vault_key = _new_key()
    repo, _ = project({"svc-key": f"{KEY_NAME}={vault_key}"}, ["svc"])

    result = runner.invoke(app, args)

    out = _flat(result.output)
    assert result.exit_code == 0, result.output
    assert vault_key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert "Added svc/.env.keys to .gitignore" in out  # the .gitignore entry: POSIX
    assert done in out
    assert _git(repo, "check-ignore", "-q", "svc/.env.keys").returncode == 0


def test_a_tracked_keys_file_fails_sync(project) -> None:
    repo, _ = project({"svc-key": f"{KEY_NAME}={_new_key()}"}, ["svc"])
    _commit_keys(repo, "svc")

    result = runner.invoke(app, ["sync", "--force"])

    out = _flat(result.output)
    keys = native_path("svc/.env.keys")
    assert result.exit_code == 1, result.output
    assert f"git tracks {keys}, which holds the private key" in out
    # git runs in the file's folder, where it finds the repository that tracks the file.
    assert (
        "Run `git -C svc --literal-pathspecs rm --cached -- .env.keys`, commit that, and rotate "
        "those keys."
    ) in out


def test_a_tracked_keys_file_stops_pull_before_it_decrypts(project) -> None:
    repo, backend = project({"svc-key": f"{KEY_NAME}={_new_key()}"}, ["svc"])
    _commit_keys(repo, "svc")

    result = runner.invoke(app, ["pull", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert f"git tracks {native_path('svc/.env.keys')}, which holds the private key" in out
    assert "Decrypting environment files" not in out
    assert "Setup complete" not in out
    assert backend.decrypt_calls == []


def test_a_gitignore_that_cannot_be_written_fails_sync(project) -> None:
    """A directory where .gitignore should be: the entry cannot be written."""
    repo, _ = project({"svc-key": f"{KEY_NAME}={_new_key()}"}, ["svc"])
    (repo / ".gitignore").mkdir()

    result = runner.invoke(app, ["sync", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert f"Could not add {native_path('svc/.env.keys')} to .gitignore" in out
    assert "add it to .gitignore yourself and never commit it" in out


@pytest.mark.parametrize("args", [["sync", "--ci"], ["pull", "--force"]], ids=["sync", "pull"])
def test_a_failed_sync_gitignores_the_keys_file_it_wrote(project, args: list[str]) -> None:
    """One mapping's secret is missing from the vault: its run fails, its key is ignored."""
    vault_key = _new_key()
    repo, _ = project({"new-key": f"{KEY_NAME}={vault_key}"}, ["new", "gone"])

    result = runner.invoke(app, args)

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert vault_key in (repo / "new" / ".env.keys").read_text(encoding="utf-8")
    assert "Added new/.env.keys to .gitignore" in out  # the .gitignore entry: POSIX
    assert _git(repo, "check-ignore", "-q", "new/.env.keys").returncode == 0


def test_an_interrupted_sync_gitignores_the_keys_file_it_wrote(project) -> None:
    """Ctrl-C while the sync fetches the second mapping's key, after it wrote the first.

    A keys file the sync did not write gets no entry.
    """
    vault_key = _new_key()
    stored = _InterruptedAt("stop-key", {"new-key": f"{KEY_NAME}={vault_key}", "stop-key": ""})
    repo, _ = project(stored, ["new", "stop"])

    result = runner.invoke(app, ["sync", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 130, result.output  # 128 + SIGINT, as for any Ctrl-C
    assert vault_key in (repo / "new" / ".env.keys").read_text(encoding="utf-8")
    assert "Added new/.env.keys to .gitignore" in out  # the .gitignore entry: POSIX
    assert _git(repo, "check-ignore", "-q", "new/.env.keys").returncode == 0
    assert "stop/" not in (repo / ".gitignore").read_text(encoding="utf-8")


def test_a_keys_file_sync_did_not_change_gets_no_entry(project) -> None:
    """The local key already is the vault's: sync wrote nothing, so it adds nothing."""
    vault_key = _new_key()
    repo, _ = project({"svc-key": f"{KEY_NAME}={vault_key}"}, ["svc"])
    (repo / "svc" / ".env.keys").write_text(f"{KEY_NAME}={vault_key}\n", encoding="utf-8")

    result = runner.invoke(app, ["sync", "--force"])

    assert result.exit_code == 0, result.output
    assert "Values match" in _flat(result.output)
    assert not (repo / ".gitignore").exists()


def test_sync_verify_writes_no_gitignore(project) -> None:
    """``--verify`` is a check: it changes nothing, .gitignore included."""
    repo, _ = project({"svc-key": f"{KEY_NAME}={_new_key()}"}, ["svc"])

    result = runner.invoke(app, ["sync", "--verify"])

    assert result.exit_code == 1, result.output  # the local keys file is missing
    assert not (repo / "svc" / ".env.keys").exists()
    assert not (repo / ".gitignore").exists()

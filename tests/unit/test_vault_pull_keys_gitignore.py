"""Unit tests for #1176: ``vault-pull`` makes git ignore the keys file it writes.

``sync`` and ``pull`` make git ignore the keys file they write the vault key to (#1096).
``vault-pull`` wrote it to ``<folder>/.env.keys`` and said it succeeded while the next
``git add -A`` staged the private key. It now runs the same check on a keys file it changed.

The real ``vault-pull`` CLI runs through ``CliRunner`` in a real git repository, with a
stand-in for the vault client and a decrypt backend that records its calls. The end-to-end
versions, which read a HashiCorp Vault through hvac, are in
``tests/integration/test_sync_pull_keys_gitignore_e2e.py``.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.encryption import EncryptionProvider
from envdrift.vault.base import SecretValue
from tests.helpers import DummyEncryptionBackend, native_path
from tests.lock_helpers import KEY_NAME, _flat, _git, _new_key

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

runner = CliRunner()
ARGS = ["vault-pull", "svc", "app-key", "-e", "production", "-p", "hashicorp"]
ARGS += ["--vault-url", "http://vault"]
KEYS = native_path("svc/.env.keys")


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A git repo with ``svc/.env.production``, and a vault whose ``app-key`` is the given key.

    The decrypt after the pull goes to a backend that records its calls and writes nothing.
    """

    def _use(vault_key: str) -> tuple[Path, DummyEncryptionBackend]:
        assert _git(tmp_path, "init", "-q").returncode == 0
        (tmp_path / "svc").mkdir()
        (tmp_path / "svc" / ".env.production").write_text("DEBUG=0\n", encoding="utf-8")
        client = MagicMock()
        client.get_secret.return_value = SecretValue("app-key", f"{KEY_NAME}={vault_key}")
        backend = DummyEncryptionBackend()
        monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_, **__: client)
        monkeypatch.setattr(
            "envdrift.cli_commands.encryption_helpers.resolve_encryption_backend",
            lambda _config_file: (backend, EncryptionProvider.DOTENVX, None),
        )
        monkeypatch.chdir(tmp_path)
        return tmp_path, backend

    return _use


def _commit_keys(repo: Path, text: str) -> None:
    """Commit ``svc/.env.keys`` holding ``text``."""
    (repo / "svc" / ".env.keys").write_text(text, encoding="utf-8")
    assert _git(repo, "add", "--force", "svc/.env.keys").returncode == 0
    assert _git(repo, "commit", "-q", "-m", "keys").returncode == 0


def test_the_keys_file_it_writes_is_gitignored_before_it_decrypts(project) -> None:
    vault_key = _new_key()
    repo, backend = project(vault_key)

    result = runner.invoke(app, ARGS)

    out = _flat(result.output)
    assert result.exit_code == 0, result.output
    assert vault_key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert "Added svc/.env.keys to .gitignore" in out  # the .gitignore entry: POSIX
    assert _git(repo, "check-ignore", "-q", "svc/.env.keys").returncode == 0
    assert len(backend.decrypt_calls) == 1


@pytest.mark.parametrize(
    "held", ["OTHER=1\n", f"{KEY_NAME}=<another key>\n"], ids=["new", "forced"]
)
def test_a_tracked_keys_file_stops_the_pull_before_it_decrypts(project, held: str) -> None:
    """An entry does not stop ``git add -A`` from staging a file git tracks."""
    vault_key = _new_key()
    repo, backend = project(vault_key)
    _commit_keys(repo, held.replace("<another key>", _new_key()))

    result = runner.invoke(app, [*ARGS, "--force"])

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert vault_key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert f"written to {KEYS}" in out
    assert f"git tracks {KEYS}, which holds the private key" in out
    assert (
        "Run `git -C svc --literal-pathspecs rm --cached -- .env.keys`, commit that, and rotate "
        "those keys."
    ) in out
    assert backend.decrypt_calls == []


def test_a_keys_file_a_negation_rule_reincludes_fails_the_pull(project) -> None:
    repo, backend = project(_new_key())
    (repo / "svc" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

    result = runner.invoke(app, ARGS)

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert f"git does not ignore {KEYS}, which holds the private key" in out
    assert "re-includes it" in out
    assert backend.decrypt_calls == []


def test_a_gitignore_that_cannot_be_written_fails_the_pull(project) -> None:
    repo, backend = project(_new_key())
    (repo / ".gitignore").mkdir()

    result = runner.invoke(app, ARGS)

    out = _flat(result.output)
    assert result.exit_code == 1, result.output
    assert f"Could not add {KEYS} to .gitignore" in out
    assert backend.decrypt_calls == []


def test_a_key_that_is_already_there_adds_no_entry(project) -> None:
    """The pull did not change the keys file, so what git does with it is not the pull's."""
    vault_key = _new_key()
    repo, backend = project(vault_key)
    _commit_keys(repo, f"{KEY_NAME}={vault_key}\n")

    result = runner.invoke(app, ARGS)

    assert result.exit_code == 0, result.output
    assert f"already in {KEYS}" in _flat(result.output)
    assert not (repo / ".gitignore").exists()
    assert len(backend.decrypt_calls) == 1


def test_a_tracked_keys_file_the_env_file_rename_changes_stops_the_pull(project) -> None:
    """``--env-file`` renames the key dotenvx named after the file, in the keys file too.

    The key was already there under its canonical name, so the pull wrote nothing and ran
    no check. The rename then changed the keys file git tracks, and the pull went on to
    decrypt. A keys file the pull changes this way is checked as one it writes the key to,
    and the env file's header is put back.
    """
    vault_key = _new_key()
    repo, backend = project(vault_key)
    custom = repo / "svc" / "custom.env"
    header = 'DOTENV_PUBLIC_KEY_CUSTOM="03abc"\nAPI_TOKEN=encrypted:QUJD\n'
    custom.write_text(header, encoding="utf-8")
    held = f"{KEY_NAME}={vault_key}\n# custom.env\nDOTENV_PRIVATE_KEY_CUSTOM={vault_key}\n"
    _commit_keys(repo, held)

    result = runner.invoke(app, [*ARGS, "--env-file", "custom.env"])

    out = _flat(result.output)
    assert f"already in {KEYS}" in out
    assert (repo / "svc" / ".env.keys").read_text(encoding="utf-8") != held, "nothing renamed"
    assert result.exit_code == 1, result.output
    assert f"git tracks {KEYS}, which holds the private key" in out
    assert backend.decrypt_calls == []
    assert custom.read_text(encoding="utf-8") == header


def test_a_refused_write_adds_no_entry(project) -> None:
    """Without ``--force`` a different local key is kept: nothing is written or ignored."""
    repo, backend = project(_new_key())
    (repo / "svc" / ".env.keys").write_text(f"{KEY_NAME}={_new_key()}\n", encoding="utf-8")

    result = runner.invoke(app, ARGS)

    assert result.exit_code == 1, result.output
    assert "Nothing was changed" in _flat(result.output)
    assert not (repo / ".gitignore").exists()
    assert backend.decrypt_calls == []

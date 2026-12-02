"""User story #1038 with the real dotenvx binary: an ephemeral mapping gets the vault key.

The real ``lock`` CLI and the real ``SyncEngine`` run through ``CliRunner`` on real
files in ``tmp_path``, and the real dotenvx binary encrypts and decrypts them; only the
vault client is replaced, by an in-memory stand-in. ``TestHeldKeyEncryptedFile`` checks
a mapping whose keys file holds its key instead: its encrypted file must decrypt with
that key. The tests of the story that need no binary are in
``tests/unit/test_lock_vault_keys.py``, and the fixtures and helpers both files use are
in ``tests/lock_helpers.py``. The end-to-end versions, which run the CLI as a subprocess
against the Vault container, are in ``tests/integration/test_lock_key_truth_e2e.py``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.lock_helpers import (
    KEY_NAME,
    VAULT_KEY,
    _flat,
    _new_key,
    _squeezed,
    _Vault,
    lock_project_fixture,  # noqa: F401  (fixture: lock_project)
)
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.integrations.dotenvx_keys import public_key_for, public_key_values, seed_public_key

runner = CliRunner()


def _encrypt_under(env_file: Path, key: str) -> None:
    """Encrypt ``env_file`` with ``key`` using the real dotenvx, leaving no keys file."""
    keys_file = env_file.parent / ".env.keys"
    text = env_file.read_text(encoding="utf-8")
    env_file.write_text(
        seed_public_key(text, env_file, keys_file, public_key_for(key)), encoding="utf-8"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_")}
    result = subprocess.run(  # nosec B603, B607
        ["dotenvx", "encrypt", "-f", env_file.name, "-fk", keys_file.name],
        cwd=env_file.parent,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert not keys_file.exists()


def _value_encrypted_under(folder: Path, key: str, name: str) -> str:
    """The ``name=encrypted:...`` line of a file in ``folder`` that dotenvx encrypted with ``key``."""
    folder.mkdir()
    other = folder / ".env.production"
    other.write_text(f"{name}=from-another-environment\n", encoding="utf-8")
    _encrypt_under(other, key)
    lines = other.read_text(encoding="utf-8").splitlines()
    return next(line for line in lines if line.startswith(f"{name}="))


needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="dotenvx binary not installed"
)


@pytest.mark.integration
@needs_dotenvx
class TestEphemeralLock:
    """#966: an ephemeral mapping is encrypted with the vault key, which never touches disk."""

    @pytest.mark.parametrize(("args", "answers"), [(["--force"], None), ([], "y\n")])
    def test_encrypts_with_the_vault_key_and_writes_no_keys_file(
        self, lock_project, args: list[str], answers: str | None
    ) -> None:
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        (svc / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys", *args], input=answers)

        out = _flat(result.output)
        assert result.exit_code == 0, result.output
        assert "will generate new key" not in out
        text = (svc / ".env.production").read_text(encoding="utf-8")
        assert "encrypted:" in text
        assert public_key_values(text) == [public_key_for(vault_key)]
        assert not (svc / ".env.keys").exists()

    def test_a_vault_value_dotenvx_cannot_use_encrypts_nothing(self, lock_project) -> None:
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={'f' * 64}"}), ephemeral=True)
        (svc / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "the vault key of svc-key is not a valid dotenvx key" in out
        assert (svc / ".env.production").read_text(encoding="utf-8") == "API_TOKEN=plain\n"
        assert not (svc / ".env.keys").exists()


@pytest.mark.integration
@needs_dotenvx
class TestEphemeralEncryptedFile:
    """#967: an ephemeral mapping's encrypted file must be the vault key's to count as locked."""

    def _header(self, key: str) -> str:
        return f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(key)}"\n'

    def test_a_file_under_another_key_is_an_error(self, lock_project) -> None:
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        text = self._header(_new_key()) + "API_TOKEN=encrypted:abc\n"
        (svc / ".env.production").write_text(text, encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "encrypted with another public key than the one of" in out
        assert "(the vault key, kept off disk by ephemeral_keys)" in out
        assert "already encrypted)" not in out
        assert (svc / ".env.production").read_text(encoding="utf-8") == text

    def test_ciphertext_without_a_public_key_is_an_error(self, lock_project) -> None:
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={_new_key()}"}), ephemeral=True)
        (svc / ".env.production").write_text("API_TOKEN=encrypted:abc\n", encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert f"holds encrypted values but no DOTENV_PUBLIC_KEY to check {KEY_NAME}" in out

    def test_a_stale_local_key_is_neither_re_labeled_nor_trusted(self, lock_project) -> None:
        """A local key under another name is not the vault's: no re-label writes it to disk."""
        old_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={_new_key()}"}), ephemeral=True)
        (svc / ".env.production").write_text(
            self._header(old_key) + "API_TOKEN=encrypted:abc\n", encoding="utf-8"
        )
        keys = f"DOTENV_PRIVATE_KEY_STAGING={old_key}\n"
        (svc / ".env.keys").write_text(keys, encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "re-labeled" not in out
        assert "encrypted with another public key" in out
        assert (svc / ".env.keys").read_text(encoding="utf-8") == keys

    def test_a_file_under_the_vault_key_is_already_encrypted(self, lock_project) -> None:
        """Ciphertext dotenvx produced with the vault key: every value decrypts with it."""
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        env_file = svc / ".env.production"
        env_file.write_text("API_TOKEN=plain\nDB_PASSWORD=secret\n", encoding="utf-8")
        _encrypt_under(env_file, vault_key)
        before = env_file.read_bytes()

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        assert result.exit_code == 0, result.output
        assert "skipped (already encrypted)" in _flat(result.output)
        assert env_file.read_bytes() == before

    @pytest.mark.parametrize("mode", ["--force", "--check"])
    @pytest.mark.parametrize("copied", [True, False], ids=["another-files-value", "not-ciphertext"])
    def test_a_value_the_vault_key_cannot_decrypt_is_an_error(
        self, lock_project, tmp_path: Path, mode: str, copied: bool
    ) -> None:
        """The header is the vault key's, so lock said "already encrypted" of any value."""
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        env_file = svc / ".env.production"
        env_file.write_text("OWN_TOKEN=plain\n", encoding="utf-8")
        _encrypt_under(env_file, vault_key)
        if copied:  # a value from another environment's file keeps that file's key
            value = _value_encrypted_under(tmp_path / "other", _new_key(), "API_TOKEN")
        else:
            value = "API_TOKEN=encrypted:abc"
        env_file.write_text(env_file.read_text(encoding="utf-8") + value + "\n", encoding="utf-8")
        before = env_file.read_bytes()

        result = runner.invoke(app, ["lock", "--sync-keys", mode])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{env_file} - error: {VAULT_KEY} cannot decrypt every value in it") in (
            _squeezed(result.output)
        )
        assert "could not decrypt API_TOKEN" in out
        assert "already encrypted)" not in out
        assert "Lock complete" not in out
        assert "Check complete" not in out
        assert env_file.read_bytes() == before
        assert not (svc / ".env.keys").exists()

    def _partially_encrypted(
        self, lock_project, folder: Path, vault_key: str, value_key: str
    ) -> Path:
        """A file of the vault key's with a value encrypted with ``value_key``, and one plain."""
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        env_file = svc / ".env.production"
        env_file.write_text("OWN_TOKEN=plain\n", encoding="utf-8")
        _encrypt_under(env_file, vault_key)
        value = _value_encrypted_under(folder, value_key, "API_TOKEN")
        env_file.write_text(
            env_file.read_text(encoding="utf-8") + value + "\nLEFT=plain\n", encoding="utf-8"
        )
        return env_file

    def test_a_partially_encrypted_file_is_checked_before_it_is_re_encrypted(
        self, lock_project, tmp_path: Path
    ) -> None:
        """Re-encrypting leaves the encrypted values as they are: lock said "encrypted"."""
        env_file = self._partially_encrypted(
            lock_project, tmp_path / "other", vault_key=_new_key(), value_key=_new_key()
        )
        before = env_file.read_bytes()

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert f"{VAULT_KEY} cannot decrypt every value in it" in out
        assert "could not decrypt API_TOKEN" in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before

    def test_a_partially_encrypted_file_under_the_vault_key_is_re_encrypted(
        self, lock_project, tmp_path: Path
    ) -> None:
        vault_key = _new_key()
        env_file = self._partially_encrypted(lock_project, tmp_path / "other", vault_key, vault_key)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        text = env_file.read_text(encoding="utf-8")
        assert result.exit_code == 0, result.output
        assert "LEFT=plain" not in text
        assert public_key_values(text) == [public_key_for(vault_key)]


@pytest.mark.integration
@needs_dotenvx
class TestEphemeralLeftoverKeysFile:
    """An ephemeral mapping encrypts with the vault key: a keys file left in its folder is not it.

    For a custom ``env_file`` or a plain ``.env``, lock renamed the key names in that file
    first, so an old generated key next to a different canonical one refused the file, and
    the vault key lock had fetched never encrypted it. dotenvx still reads and rewrites the
    keys file it is handed, though, and re-encodes one that is not UTF-8, so that one is
    refused before dotenvx runs.
    """

    GENERATED = {"custom.env": "DOTENV_PRIVATE_KEY_CUSTOMDEVELOPMENT", ".env": "DOTENV_PRIVATE_KEY"}

    @pytest.mark.parametrize("name", ["custom.env", ".env"])
    @pytest.mark.parametrize(
        ("args", "answers"), [(["--force"], None), ([], "y\n")], ids=["force", "interactive"]
    )
    def test_old_keys_there_do_not_stop_the_vault_key(
        self, lock_project, name: str, args: list[str], answers: str | None
    ) -> None:
        vault_key = _new_key()
        svc = lock_project(
            _Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True, env_file=name
        )
        (svc / name).write_text("API_TOKEN=plain\n", encoding="utf-8")
        # What dotenvx and an earlier, non-ephemeral sync left: neither is the vault key.
        keys = f"# {name}\n{self.GENERATED[name]}={_new_key()}\n{KEY_NAME}={_new_key()}\n"
        (svc / ".env.keys").write_text(keys, encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys", *args], input=answers)

        out = _flat(result.output)
        assert result.exit_code == 0, result.output
        assert "holds two different keys" not in out
        text = (svc / name).read_text(encoding="utf-8")
        assert "encrypted:" in text
        assert public_key_values(text) == [public_key_for(vault_key)]
        assert "DOTENV_PUBLIC_KEY_PRODUCTION=" in text  # the header still gets the canonical name
        assert (svc / ".env.keys").read_text(encoding="utf-8") == keys

    @pytest.mark.parametrize("name", ["custom.env", ".env.production"])
    def test_a_keys_file_that_is_not_utf8_is_refused_before_dotenvx_rewrites_it(
        self, lock_project, name: str
    ) -> None:
        """dotenvx 2.x rewrites its ``-fk`` file on every encrypt, and this one lossily."""
        svc = lock_project(
            _Vault({"svc-key": f"{KEY_NAME}={_new_key()}"}),
            ephemeral=True,
            env_file=name if name == "custom.env" else None,
        )
        (svc / name).write_text("API_TOKEN=plain\n", encoding="utf-8")
        keys = b"\xff\xfe not a keys file \x80\n"
        (svc / ".env.keys").write_bytes(keys)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "it is not valid UTF-8. Nothing was changed." in out
        assert (svc / name).read_text(encoding="utf-8") == "API_TOKEN=plain\n"
        assert (svc / ".env.keys").read_bytes() == keys


@pytest.mark.integration
@needs_dotenvx
class TestHeldKeyEncryptedFile:
    """A mapping whose keys file holds its key: an encrypted file must decrypt with that key."""

    def test_a_value_the_held_key_cannot_decrypt_is_an_error(
        self, lock_project, tmp_path: Path
    ) -> None:
        held_key, sibling_key = _new_key(), _new_key()
        svc = lock_project(_Vault({}))
        env_file = svc / ".env.production"
        env_file.write_text("OWN_TOKEN=plain\n", encoding="utf-8")
        _encrypt_under(env_file, held_key)
        (svc / ".env.keys").write_text(
            f"{KEY_NAME}={held_key}\nDOTENV_PRIVATE_KEY_STAGING={sibling_key}\n",
            encoding="utf-8",
        )
        value = _value_encrypted_under(tmp_path / "other", sibling_key, "API_TOKEN")
        env_file.write_text(env_file.read_text(encoding="utf-8") + value + "\n", encoding="utf-8")
        before = env_file.read_bytes()

        result = runner.invoke(app, ["lock", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert f"{KEY_NAME} in" in out and "cannot decrypt every value in it" in out
        assert "already encrypted)" not in out
        assert env_file.read_bytes() == before

    def test_a_partially_encrypted_file_with_an_undecryptable_value_is_an_error(
        self, lock_project, tmp_path: Path
    ) -> None:
        held_key = _new_key()
        svc = lock_project(_Vault({}))
        env_file = svc / ".env.production"
        env_file.write_text("OWN_TOKEN=plain\n", encoding="utf-8")
        _encrypt_under(env_file, held_key)
        (svc / ".env.keys").write_text(f"{KEY_NAME}={held_key}\n", encoding="utf-8")
        value = _value_encrypted_under(tmp_path / "other", _new_key(), "API_TOKEN")
        env_file.write_text(
            env_file.read_text(encoding="utf-8") + value + "\nLEFT=plain\n",
            encoding="utf-8",
        )
        before = env_file.read_bytes()

        for args in (["lock", "--check"], ["lock", "--force"]):
            result = runner.invoke(app, args)
            out = _flat(result.output)
            assert result.exit_code == 1, result.output
            assert "cannot decrypt every value in it" in out
            assert "already encrypted)" not in out
            assert "+ " not in out
            assert env_file.read_bytes() == before

"""Unit tests for user story #1038: ``lock --sync-keys`` encrypts only with the vault's key.

The real ``lock`` CLI and the real ``SyncEngine`` run through ``CliRunner`` on real
files in ``tmp_path``; only the vault client is replaced, by an in-memory stand-in. The
end-to-end versions, against the real dotenvx binary and the Vault container, are in
``tests/integration/test_lock_key_truth_e2e.py``.
"""

from __future__ import annotations

import secrets
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.integrations.dotenvx_keys import private_key_scalar, public_key_for, public_key_values
from envdrift.output.rich import console, print_sync_result
from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.result import ServiceSyncResult, SyncAction, SyncResult
from envdrift.vault.base import SecretNotFoundError, SecretValue

runner = CliRunner()
KEY_NAME = "DOTENV_PRIVATE_KEY_PRODUCTION"


def _flat(output: str) -> str:
    return " ".join(output.split())


def _new_key() -> str:
    while True:
        key = secrets.token_hex(32)
        if private_key_scalar(key) is not None:
            return key


class _Vault:
    """An in-memory vault holding ``secrets`` by name."""

    def __init__(self, stored: dict[str, str]) -> None:
        self.stored = stored

    def ensure_authenticated(self) -> None:
        return None

    def get_secret(self, name: str) -> SecretValue:
        if name not in self.stored:
            raise SecretNotFoundError(name)
        return SecretValue(name=name, value=self.stored[name])


@pytest.fixture
def lock_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point ``lock`` at one mapping of ``svc`` and the in-memory vault it is given."""

    def _use(vault: _Vault, *, ephemeral: bool = False, env_file: str | None = None) -> Path:
        (tmp_path / "svc").mkdir(exist_ok=True)
        config = SyncConfig(
            mappings=[
                ServiceMapping(
                    secret_name="svc-key",
                    folder_path=tmp_path / "svc",
                    environment="production",
                    env_file=Path(env_file) if env_file else None,
                )
            ],
            ephemeral_keys=ephemeral,
            max_workers=1,
        )
        monkeypatch.setattr(
            "envdrift.cli_commands.sync.load_sync_config_and_client",
            lambda **_: (config, vault, "hashicorp", "http://vault", None, None),
        )
        monkeypatch.setattr(
            "envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: []
        )
        monkeypatch.chdir(tmp_path)
        return tmp_path / "svc"

    return _use


class TestDeclinedKeyUpdate:
    """#959: a declined vault key update is not a reason to encrypt with the local key."""

    def test_lock_stops_before_encrypting(self, lock_project) -> None:
        local_key, vault_key = _new_key(), _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}))
        (svc / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")
        (svc / ".env.keys").write_text(f"{KEY_NAME}={local_key}\n", encoding="utf-8")

        result = runner.invoke(app, ["lock", "--sync-keys"], input="n\ny\n")

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "The vault key update was declined for" in out
        assert "(svc-key): the local key differs from the vault key, so nothing was" in out
        assert "Encrypting environment files" not in out
        assert (svc / ".env.production").read_text(encoding="utf-8") == "API_TOKEN=plain\n"
        assert local_key in (svc / ".env.keys").read_text(encoding="utf-8")

    def test_engine_marks_only_the_declined_row(self, tmp_path: Path) -> None:
        from envdrift.sync.engine import SyncEngine

        for name in ("declined", "matching"):
            (tmp_path / name).mkdir()
            (tmp_path / name / ".env.production").write_text("A=1\n", encoding="utf-8")
        shared = _new_key()
        (tmp_path / "declined" / ".env.keys").write_text(
            f"{KEY_NAME}={_new_key()}\n", encoding="utf-8"
        )
        (tmp_path / "matching" / ".env.keys").write_text(f"{KEY_NAME}={shared}\n", encoding="utf-8")
        vault = _Vault({"d": f"{KEY_NAME}={_new_key()}", "m": f"{KEY_NAME}={shared}"})
        config = SyncConfig(
            mappings=[
                ServiceMapping(secret_name="d", folder_path=tmp_path / "declined"),
                ServiceMapping(secret_name="m", folder_path=tmp_path / "matching"),
            ]
        )

        result = SyncEngine(config, vault, prompt_callback=lambda _msg: False).sync_all()  # type: ignore[arg-type]

        assert [row.action for row in result.services] == [SyncAction.SKIPPED] * 2
        assert [row.update_declined for row in result.services] == [True, False]
        assert result.declined_count == 1

    def test_sync_summary_does_not_claim_every_service_synced(self) -> None:
        result = SyncResult(
            services=[
                ServiceSyncResult(
                    secret_name="svc-key",
                    folder_path=Path("svc"),
                    action=SyncAction.SKIPPED,
                    message="Update skipped by user",
                    update_declined=True,
                )
            ]
        )

        with console.capture() as capture:
            print_sync_result(result)

        out = _flat(capture.get())
        assert "1 update(s) declined: the local key was kept" in out
        assert "All services synced successfully" not in out


needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="dotenvx binary not installed"
)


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
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        (svc / ".env.production").write_text(
            self._header(vault_key) + "API_TOKEN=encrypted:abc\n", encoding="utf-8"
        )

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        assert result.exit_code == 0, result.output
        assert "skipped (already encrypted)" in _flat(result.output)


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

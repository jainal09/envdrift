"""Tests for user story #1038: ``lock --sync-keys`` encrypts only with the vault's key.

The real ``lock`` CLI and the real ``SyncEngine`` run through ``CliRunner`` on real
files in ``tmp_path``; only the vault client is replaced, by an in-memory stand-in, and
``TestEphemeralDecryptionCheck`` runs ``DotenvxStandIn`` in place of the dotenvx binary.
The tests that need the real binary run the same way in
``tests/integration/test_lock_ephemeral_keys_e2e.py``. The end-to-end versions, which
run the CLI as a subprocess against the real dotenvx binary and the Vault container,
are in ``tests/integration/test_lock_key_truth_e2e.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.integrations.dotenvx import DotenvxNotFoundError, DotenvxWrapper
from envdrift.integrations.dotenvx_keys import public_key_for
from envdrift.output.rich import console, print_sync_result
from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.result import ServiceSyncResult, SyncAction, SyncResult
from tests.helpers import DotenvxStandIn
from tests.lock_helpers import (
    KEY_NAME,
    VAULT_KEY,
    _flat,
    _new_key,
    _squeezed,
    _Vault,
    lock_project_fixture,  # noqa: F401  (fixture: lock_project)
)

runner = CliRunner()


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

    def test_a_decline_is_reported_next_to_another_service_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The error line took the decline line's place, and the run named no decline."""
        for name in ("declined", "missing"):
            (tmp_path / name).mkdir()
            (tmp_path / name / ".env.production").write_text("A=1\n", encoding="utf-8")
        (tmp_path / "declined" / ".env.keys").write_text(
            f"{KEY_NAME}={_new_key()}\n", encoding="utf-8"
        )
        config = SyncConfig(
            mappings=[
                ServiceMapping(secret_name="d", folder_path=tmp_path / "declined"),
                ServiceMapping(secret_name="m", folder_path=tmp_path / "missing"),
            ],
            max_workers=1,
        )
        vault = _Vault({"d": f"{KEY_NAME}={_new_key()}"})  # no "m": that service fails
        monkeypatch.setattr(
            "envdrift.cli_commands.sync.load_sync_config_and_client",
            lambda **_: (config, vault, "hashicorp", "http://vault", None, None),
        )
        monkeypatch.setattr(
            "envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: []
        )
        monkeypatch.chdir(tmp_path)

        result = runner.invoke(app, ["lock", "--sync-keys"], input="n\n")

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "Sync completed with errors" in out
        assert "1 update(s) declined: the local key was kept" in out
        assert "All services synced successfully" not in out
        assert "Encrypting environment files" not in out


class TestEphemeralDecryptionCheck:
    """#967: lock decrypts an ephemeral mapping's encrypted values with the vault key alone.

    ``DotenvxStandIn`` runs in place of the dotenvx binary, so these need none; the classes
    in ``tests/integration/test_lock_ephemeral_keys_e2e.py`` run the real one.
    """

    def _locked_file(self, lock_project, vault_key: str, extra: str = "") -> Path:
        """An ephemeral mapping's file, whose header and one encrypted value are the vault key's."""
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        env_file = svc / ".env.production"
        env_file.write_text(
            f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(vault_key)}"\n'
            f"API_TOKEN=encrypted:abc\n{extra}",
            encoding="utf-8",
        )
        return env_file

    def test_dotenvx_gets_the_vault_key_and_no_other(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """dotenvx 2.x decrypts with any key it finds: an exported one, or a keys file's."""
        vault_key = _new_key()
        env_file = self._locked_file(lock_project, vault_key)
        (env_file.parent / ".env.keys").write_text(f"{KEY_NAME}={_new_key()}\n", encoding="utf-8")
        monkeypatch.setenv("DOTENV_PRIVATE_KEY_STAGING", _new_key())
        monkeypatch.setenv("DOTENV_KEY", "dotenv://:key_0123@dotenvx.com/vault/.env.vault")
        dotenvx = DotenvxStandIn().install(monkeypatch)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        assert result.exit_code == 0, result.output
        assert "skipped (already encrypted)" in _flat(result.output)
        assert len(dotenvx.runs) == 1
        run = dotenvx.runs[0]
        assert [name for name in run.env if name.startswith("DOTENV_PRIVATE_KEY")] == [KEY_NAME]
        assert run.env[KEY_NAME] == vault_key
        assert "DOTENV_KEY" not in run.env
        assert run.keys is None  # the keys file dotenvx was pointed at does not exist
        assert run.cwd is not None
        assert env_file.parent not in (run.cwd, *run.cwd.parents)
        assert "encrypted:abc" in run.copy

    def test_a_value_the_vault_key_does_not_decrypt_is_an_error(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_file = self._locked_file(lock_project, _new_key())
        before = env_file.read_bytes()
        failed = "[DECRYPTION_FAILED] could not decrypt API_TOKEN"
        DotenvxStandIn(returncode=1, stderr=failed).install(monkeypatch)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{env_file} - error: {VAULT_KEY} cannot decrypt every value in it") in (
            _squeezed(result.output)
        )
        assert "could not decrypt API_TOKEN" in out
        assert "Replace each value it cannot decrypt with its plaintext, then lock again" in out
        assert "already encrypted)" not in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before

    def test_a_check_dotenvx_cannot_make_fails_the_file(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Fail closed: values nothing decrypted are not reported as the vault key's."""
        env_file = self._locked_file(lock_project, _new_key())
        DotenvxStandIn().install(monkeypatch)

        def vanished(_self: DotenvxWrapper, *_args: object, **_kwargs: object) -> None:
            raise DotenvxNotFoundError("dotenvx binary not found: [Errno 2] No such file")

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", vanished)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{env_file} - error: could not check that {VAULT_KEY}") in (
            _squeezed(result.output)
        )
        assert "decrypts every value in it: dotenvx binary not found" in out
        assert "already encrypted)" not in out
        assert "Lock complete" not in out

    def test_a_partially_encrypted_file_is_not_re_encrypted_around_such_a_value(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_file = self._locked_file(lock_project, _new_key(), extra="LEFT=plain\n")
        before = env_file.read_bytes()
        failed = "[DECRYPTION_FAILED] could not decrypt API_TOKEN"
        DotenvxStandIn(returncode=1, stderr=failed).install(monkeypatch)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert f"{VAULT_KEY} cannot decrypt every value in it" in out
        assert "re-encrypting" not in out
        assert env_file.read_bytes() == before

    def test_a_file_with_no_encrypted_value_needs_no_check(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A header and ``_PLAIN`` keys only: nothing to decrypt, so dotenvx is not run."""
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}), ephemeral=True)
        (svc / ".env.production").write_text(
            f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(vault_key)}"\nNOTE_PLAIN=hello\n',
            encoding="utf-8",
        )
        dotenvx = DotenvxStandIn().install(monkeypatch)

        result = runner.invoke(app, ["lock", "--sync-keys", "--force"])

        assert result.exit_code == 0, result.output
        assert "skipped (already encrypted)" in _flat(result.output)
        assert dotenvx.runs == []


class TestHeldKeyDecryptionCheck:
    """#1116: lock decrypts a non-ephemeral mapping's encrypted values with its held key alone."""

    def _locked_file(self, lock_project, held_key: str, extra: str = "") -> Path:
        svc = lock_project(_Vault({}))
        env_file = svc / ".env.production"
        env_file.write_text(
            f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(held_key)}"\n'
            f"API_TOKEN=encrypted:abc\n{extra}",
            encoding="utf-8",
        )
        (svc / ".env.keys").write_text(f"{KEY_NAME}={held_key}\n", encoding="utf-8")
        return env_file

    def test_dotenvx_gets_the_held_key_and_no_other(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        held_key, other_key = _new_key(), _new_key()
        env_file = self._locked_file(lock_project, held_key)
        (env_file.parent / ".env.keys").write_text(
            f"{KEY_NAME}={held_key}\nDOTENV_PRIVATE_KEY_STAGING={other_key}\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("DOTENV_PRIVATE_KEY_STAGING", other_key)
        monkeypatch.setenv("DOTENV_KEY", "dotenv://:key_0123@dotenvx.com/vault/.env.vault")
        dotenvx = DotenvxStandIn().install(monkeypatch)

        result = runner.invoke(app, ["lock", "--force"])

        assert result.exit_code == 0, result.output
        assert "skipped (already encrypted)" in _flat(result.output)
        assert len(dotenvx.runs) == 1
        run = dotenvx.runs[0]
        assert [name for name in run.env if name.startswith("DOTENV_PRIVATE_KEY")] == [KEY_NAME]
        assert run.env[KEY_NAME] == held_key
        assert "DOTENV_KEY" not in run.env
        assert run.keys is None
        assert run.cwd is not None
        assert env_file.parent not in (run.cwd, *run.cwd.parents)

    def test_a_value_the_held_key_does_not_decrypt_is_an_error(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_file = self._locked_file(lock_project, _new_key())
        keys_file = env_file.parent / ".env.keys"
        before = env_file.read_bytes()
        failed = "[DECRYPTION_FAILED] could not decrypt API_TOKEN"
        DotenvxStandIn(returncode=1, stderr=failed).install(monkeypatch)

        result = runner.invoke(app, ["lock", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(
            f"{env_file} - error: {KEY_NAME} in {keys_file} cannot decrypt every value in it"
        ) in _squeezed(result.output)
        assert "could not decrypt API_TOKEN" in out
        assert "Replace each value it cannot decrypt with its plaintext, then lock again" in out
        assert "already encrypted)" not in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before

    def test_a_check_dotenvx_cannot_make_fails_the_file(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_file = self._locked_file(lock_project, _new_key())
        keys_file = env_file.parent / ".env.keys"
        DotenvxStandIn().install(monkeypatch)

        def vanished(_self: DotenvxWrapper, *_args: object, **_kwargs: object) -> None:
            raise DotenvxNotFoundError("dotenvx binary not found: [Errno 2] No such file")

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", vanished)

        result = runner.invoke(app, ["lock", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{env_file} - error: could not check that {KEY_NAME} in {keys_file}") in (
            _squeezed(result.output)
        )
        assert "decrypts every value in it: dotenvx binary not found" in out
        assert "already encrypted)" not in out

    def test_a_partially_encrypted_file_is_not_re_encrypted_around_such_a_value(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_file = self._locked_file(lock_project, _new_key(), extra="LEFT=plain\n")
        keys_file = env_file.parent / ".env.keys"
        before = env_file.read_bytes()
        failed = "[DECRYPTION_FAILED] could not decrypt API_TOKEN"
        DotenvxStandIn(returncode=1, stderr=failed).install(monkeypatch)

        result = runner.invoke(app, ["lock", "--force"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{KEY_NAME} in {keys_file} cannot decrypt every value in it") in (
            _squeezed(result.output)
        )
        assert "re-encrypting" not in out
        assert env_file.read_bytes() == before


class TestLockCheckSyncKeysDryRun:
    """#1119: ``lock --check --sync-keys`` verifies against vault without writing keys files."""

    def test_missing_keys_file_is_reported_without_creating_it(self, lock_project) -> None:
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}))
        (svc / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")

        result = runner.invoke(app, ["lock", "--check", "--sync-keys"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "Key file does not exist" in out
        assert "Key verification failed." in out
        assert not (svc / ".env.keys").exists()

    @pytest.mark.parametrize("extra_args", [[], ["--force"]], ids=["interactive", "force"])
    def test_mismatched_local_key_is_reported_without_prompting_or_overwriting(
        self, lock_project, extra_args: list[str]
    ) -> None:
        local_key, vault_key = _new_key(), _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}))
        (svc / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")
        keys_file = svc / ".env.keys"
        keys_file.write_text(f"{KEY_NAME}={local_key}\n", encoding="utf-8")
        before = keys_file.read_bytes()

        result = runner.invoke(app, ["lock", "--check", "--sync-keys", *extra_args])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "Local value differs from vault" in out
        assert "Update local file with vault value?" not in out
        assert keys_file.read_bytes() == before
        assert list(svc.glob(".env.keys.backup.*")) == []

    def test_matching_local_key_checks_files_without_touching_keys_file(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}))
        (svc / ".env.production").write_text(
            f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(vault_key)}"\n'
            "API_TOKEN=encrypted:abc\n",
            encoding="utf-8",
        )
        keys_file = svc / ".env.keys"
        keys_file.write_text(f"{KEY_NAME}={vault_key}\n", encoding="utf-8")
        before = keys_file.read_bytes()
        DotenvxStandIn().install(monkeypatch)

        result = runner.invoke(app, ["lock", "--check", "--sync-keys"])

        out = _flat(result.output)
        assert result.exit_code == 0, result.output
        assert "Values match - no update needed" in out
        assert "Check complete! All files are already encrypted." in out
        assert keys_file.read_bytes() == before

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
    """#967, #1116: lock decrypts encrypted values with the expected key alone.

    ``DotenvxStandIn`` runs in place of the dotenvx binary, so these need none; the classes
    in ``tests/integration/test_lock_ephemeral_keys_e2e.py`` run the real one.
    """

    @staticmethod
    def _locked_case(
        lock_project, key: str, *, ephemeral: bool, extra: str = ""
    ) -> tuple[Path, list[str], str]:
        vault = _Vault({"svc-key": f"{KEY_NAME}={key}"} if ephemeral else {})
        svc = lock_project(vault, ephemeral=ephemeral)
        env_file = svc / ".env.production"
        env_file.write_text(
            f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(key)}"\n'
            f"API_TOKEN=encrypted:abc\n{extra}",
            encoding="utf-8",
        )
        if not ephemeral:
            (svc / ".env.keys").write_text(f"{KEY_NAME}={key}\n", encoding="utf-8")
        args = ["lock", "--sync-keys", "--force"] if ephemeral else ["lock", "--force"]
        holder = VAULT_KEY if ephemeral else f"{KEY_NAME} in {svc / '.env.keys'}"
        return env_file, args, holder

    @pytest.mark.parametrize("ephemeral", [True, False], ids=["ephemeral", "held-key"])
    def test_dotenvx_gets_the_expected_key_and_no_other(
        self, lock_project, monkeypatch: pytest.MonkeyPatch, ephemeral: bool
    ) -> None:
        """dotenvx 2.x decrypts with any key it finds: an exported one, or a keys file's."""
        key, decoy = _new_key(), _new_key()
        env_file, args, _ = self._locked_case(lock_project, key, ephemeral=ephemeral)
        first_line = f"{KEY_NAME}={decoy}\n" if ephemeral else f"{KEY_NAME}={key}\n"
        (env_file.parent / ".env.keys").write_text(
            f"{first_line}DOTENV_PRIVATE_KEY_STAGING={decoy}\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("DOTENV_PRIVATE_KEY_STAGING", decoy)
        monkeypatch.setenv("DOTENV_KEY", "dotenv://:key_0123@dotenvx.com/vault/.env.vault")
        dotenvx = DotenvxStandIn().install(monkeypatch)

        result = runner.invoke(app, args)

        assert result.exit_code == 0, result.output
        assert "skipped (already encrypted)" in _flat(result.output)
        assert len(dotenvx.runs) == 1
        run = dotenvx.runs[0]
        assert [name for name in run.env if name.startswith("DOTENV_PRIVATE_KEY")] == [KEY_NAME]
        assert run.env[KEY_NAME] == key
        assert "DOTENV_KEY" not in run.env
        assert run.keys is None  # the keys file dotenvx was pointed at does not exist
        assert run.cwd is not None
        assert env_file.parent not in (run.cwd, *run.cwd.parents)
        assert "encrypted:abc" in run.copy

    @pytest.mark.parametrize("ephemeral", [True, False], ids=["ephemeral", "held-key"])
    def test_a_value_the_key_does_not_decrypt_is_an_error(
        self, lock_project, monkeypatch: pytest.MonkeyPatch, ephemeral: bool
    ) -> None:
        env_file, args, holder = self._locked_case(lock_project, _new_key(), ephemeral=ephemeral)
        before = env_file.read_bytes()
        failed = "[DECRYPTION_FAILED] could not decrypt API_TOKEN"
        DotenvxStandIn(returncode=1, stderr=failed).install(monkeypatch)

        result = runner.invoke(app, args)

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{env_file} - error: {holder} cannot decrypt every value in it") in (
            _squeezed(result.output)
        )
        assert "could not decrypt API_TOKEN" in out
        assert "Replace each value it cannot decrypt with its plaintext, then lock again" in out
        assert "already encrypted)" not in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before

    @pytest.mark.parametrize("ephemeral", [True, False], ids=["ephemeral", "held-key"])
    def test_a_check_dotenvx_cannot_make_fails_the_file(
        self, lock_project, monkeypatch: pytest.MonkeyPatch, ephemeral: bool
    ) -> None:
        """Fail closed: values nothing decrypted are not reported as the held key's."""
        env_file, args, holder = self._locked_case(lock_project, _new_key(), ephemeral=ephemeral)
        DotenvxStandIn().install(monkeypatch)

        def vanished(_self: DotenvxWrapper, *_args: object, **_kwargs: object) -> None:
            raise DotenvxNotFoundError("dotenvx binary not found: [Errno 2] No such file")

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", vanished)

        result = runner.invoke(app, args)

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{env_file} - error: could not check that {holder}") in (
            _squeezed(result.output)
        )
        assert "decrypts every value in it: dotenvx binary not found" in out
        assert "already encrypted)" not in out
        assert "Lock complete" not in out

    @pytest.mark.parametrize("ephemeral", [True, False], ids=["ephemeral", "held-key"])
    def test_a_partially_encrypted_file_is_not_re_encrypted_around_such_a_value(
        self, lock_project, monkeypatch: pytest.MonkeyPatch, ephemeral: bool
    ) -> None:
        env_file, args, holder = self._locked_case(
            lock_project, _new_key(), ephemeral=ephemeral, extra="LEFT=plain\n"
        )
        before = env_file.read_bytes()
        failed = "[DECRYPTION_FAILED] could not decrypt API_TOKEN"
        DotenvxStandIn(returncode=1, stderr=failed).install(monkeypatch)

        result = runner.invoke(app, args)

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert _squeezed(f"{holder} cannot decrypt every value in it") in _squeezed(result.output)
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


class TestHeldKeyEncryptedFile:
    """Held-key checks and custom-filename header preservation across lock modes."""

    @staticmethod
    def _setup_held_key_service(
        lock_project,
        monkeypatch: pytest.MonkeyPatch,
        *,
        header_key: str,
        keys_body: str,
        env_filename: str = "custom.env",
        public_key_name: str = "DOTENV_PUBLIC_KEY_CUSTOMDEVELOPMENT",
        extra: str = "",
        decrypt_fails: bool = False,
    ) -> tuple[Path, Path, DotenvxStandIn]:
        custom = env_filename if env_filename != ".env.production" else None
        svc = lock_project(_Vault({}), env_file=custom)
        env_file = svc / env_filename
        env_file.write_text(
            "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/\n"
            "#/            public-key encryption for .env files          /\n"
            "#/       [how it works](https://dotenvx.com/encryption)     /\n"
            "#/----------------------------------------------------------/\n"
            f'{public_key_name}="{public_key_for(header_key)}"\n\n'
            f"# {env_filename}\n"
            f"API_TOKEN=encrypted:abc\n{extra}",
            encoding="utf-8",
        )
        keys_file = svc / ".env.keys"
        keys_file.write_text(keys_body, encoding="utf-8")
        stand_in = (
            DotenvxStandIn(returncode=1, stderr="[DECRYPTION_FAILED] could not decrypt API_TOKEN")
            if decrypt_fails
            else DotenvxStandIn()
        )
        return env_file, keys_file, stand_in.install(monkeypatch)

    @pytest.mark.parametrize(
        ("args", "stdin", "expected_snippets"),
        [
            (["lock"], "n\n", ("skipped (user declined)",)),
            (
                ["lock", "--force"],
                None,
                ("encrypted with another public key", "Nothing was changed."),
            ),
        ],
        ids=["decline", "force"],
    )
    def test_partial_custom_file_with_another_header_preserves_header(
        self,
        lock_project,
        monkeypatch: pytest.MonkeyPatch,
        args: list[str],
        stdin: str | None,
        expected_snippets: tuple[str, ...],
    ) -> None:
        env_file, keys_file, dotenvx = self._setup_held_key_service(
            lock_project,
            monkeypatch,
            header_key=_new_key(),
            keys_body=f"{KEY_NAME}={_new_key()}\n",
            extra="NEW_TOKEN=plain-new\n",
            decrypt_fails=True,
        )
        before = (env_file.read_bytes(), keys_file.read_bytes())

        result = runner.invoke(app, args, input=stdin)

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        for snippet in expected_snippets:
            assert snippet in out
        assert (env_file.read_bytes(), keys_file.read_bytes()) == before
        assert b"DOTENV_PUBLIC_KEY_CUSTOMDEVELOPMENT" in env_file.read_bytes()
        assert dotenvx.runs == []

    @pytest.mark.parametrize("mode_flag", ["--check", "--force"], ids=["check", "force"])
    @pytest.mark.parametrize(
        ("bad_keys", "expected_problem"),
        [
            ("two", f"holds 2 different keys under {KEY_NAME}"),
            ("invalid", "is not a valid dotenvx key"),
        ],
        ids=["two-keys", "invalid-key"],
    )
    def test_partial_file_with_unusable_key_store_fails_closed(
        self,
        lock_project,
        monkeypatch: pytest.MonkeyPatch,
        mode_flag: str,
        bad_keys: str,
        expected_problem: str,
    ) -> None:
        header_key = _new_key()
        keys_body = (
            f"{KEY_NAME}={header_key}\n{KEY_NAME}={_new_key()}\n"
            if bad_keys == "two"
            else f"{KEY_NAME}=not-a-valid-hex-key\n"
        )
        env_file, keys_file, dotenvx = self._setup_held_key_service(
            lock_project,
            monkeypatch,
            header_key=header_key,
            keys_body=keys_body,
            env_filename=".env.production",
            public_key_name="DOTENV_PUBLIC_KEY_PRODUCTION",
            extra="LEFT=plain\n",
        )
        before = (env_file.read_bytes(), keys_file.read_bytes())

        result = runner.invoke(app, ["lock", mode_flag])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert KEY_NAME in out
        assert expected_problem in out
        assert "would re-encrypt" not in out
        assert (env_file.read_bytes(), keys_file.read_bytes()) == before
        assert dotenvx.runs == []

    def test_lock_check_succeeds_for_mapped_custom_filename(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        held_key = _new_key()
        env_file, keys_file, dotenvx = self._setup_held_key_service(
            lock_project,
            monkeypatch,
            header_key=held_key,
            keys_body=f"{KEY_NAME}={held_key}\n",
        )
        before = (env_file.read_bytes(), keys_file.read_bytes())
        custom_key_name = "DOTENV_PRIVATE_KEY_CUSTOMDEVELOPMENT"

        def check_custom_key(
            _self: DotenvxWrapper,
            args: list[str],
            env: dict[str, str] | None,
            cwd: Path | str | None,
        ):
            if not env or env.get(custom_key_name) != held_key:
                dotenvx.returncode = 1
                dotenvx.stderr = (
                    f"[MISSING_PRIVATE_KEY] could not decrypt API_TOKEN using '{custom_key_name}='"
                )
            return dotenvx(args, env, cwd)

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", check_custom_key)

        result = runner.invoke(app, ["lock", "--check"])

        out = _flat(result.output)
        assert result.exit_code == 0, result.output
        assert "Check complete! All files are already encrypted." in out
        assert len(dotenvx.runs) == 1
        private_env = {
            name: value
            for name, value in dotenvx.runs[0].env.items()
            if name.startswith("DOTENV_PRIVATE_KEY")
        }
        assert private_env == {KEY_NAME: held_key, custom_key_name: held_key}
        assert (env_file.read_bytes(), keys_file.read_bytes()) == before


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

    @pytest.mark.parametrize("flag", ["--check", "--force"])
    def test_relabel_fails_closed_before_writing_when_candidate_key_cannot_decrypt(
        self, lock_project, monkeypatch: pytest.MonkeyPatch, flag: str
    ) -> None:
        """``lock`` and ``lock --check`` verify relabel key decryption before planning/writing."""
        staging_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={staging_key}"}))
        env_file = svc / ".env.production"
        env_file.write_text(
            f'DOTENV_PUBLIC_KEY_STAGING="{public_key_for(staging_key)}"\n'
            "API_TOKEN=encrypted:foreign_ciphertext\n",
            encoding="utf-8",
        )
        keys_file = svc / ".env.keys"
        keys_file.write_text(f"DOTENV_PRIVATE_KEY_STAGING={staging_key}\n", encoding="utf-8")
        env_before = env_file.read_bytes()
        keys_before = keys_file.read_bytes()
        DotenvxStandIn(returncode=1, stderr="DECRYPTION_FAILED").install(monkeypatch)

        result = runner.invoke(app, ["lock", flag])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "DOTENV_PRIVATE_KEY_STAGING" in out
        assert "cannot decrypt every value in it" in out
        assert "would re-key" not in out
        assert "key re-labeled" not in out
        assert env_file.read_bytes() == env_before
        assert keys_file.read_bytes() == keys_before

    def test_lock_decryption_timeout_reports_could_not_check_instead_of_wrong_key(
        self, lock_project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``TimeoutExpired`` wrapped in ``DotenvxError`` says the check could not run."""
        import subprocess

        from envdrift.integrations.dotenvx import DotenvxError, DotenvxWrapper

        vault_key = _new_key()
        svc = lock_project(_Vault({"svc-key": f"{KEY_NAME}={vault_key}"}))
        (svc / ".env.production").write_text(
            f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(vault_key)}"\n'
            "API_TOKEN=encrypted:abc\n",
            encoding="utf-8",
        )
        (svc / ".env.keys").write_text(f"{KEY_NAME}={vault_key}\n", encoding="utf-8")

        def timeout_check(*_args, **_kwargs):
            err = DotenvxError("dotenvx decryption timed out after 60s")
            err.__cause__ = subprocess.TimeoutExpired(cmd=["dotenvx"], timeout=60)
            raise err

        DotenvxStandIn().install(monkeypatch)
        monkeypatch.setattr(DotenvxWrapper, "check_decryption", timeout_check)

        result = runner.invoke(app, ["lock", "--check"])

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "could not check that DOTENV_PRIVATE_KEY_PRODUCTION" in out
        assert "Fix that, then lock again" in out
        assert "Replace each value it cannot decrypt" not in out

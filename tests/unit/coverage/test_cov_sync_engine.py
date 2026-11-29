"""Coverage-focused tests for envdrift.sync.engine.

These tests target previously-uncovered branches in SyncEngine:
schema validation in sync_all, env-file auto-detection, the
folder-does-not-exist branches, the interactive prompt path,
the generic-exception handler, decryption-test edge cases, and the
default interactive prompt.
"""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path
from textwrap import dedent
from unittest.mock import MagicMock

import pytest

from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.engine import SyncEngine, SyncMode
from envdrift.sync.result import DecryptionTestResult, SyncAction
from envdrift.vault.base import SecretValue, VaultClient
from tests.helpers import DotenvxStandIn


@pytest.fixture
def mock_vault_client() -> MagicMock:
    """Create a mock vault client that is authenticated."""
    client = MagicMock(spec=VaultClient)
    client.is_authenticated.return_value = True
    return client


def _make_service(tmp_path: Path, *, env_name: str = ".env.production") -> Path:
    """Create a service dir with an encrypted-looking env file."""
    service_dir = tmp_path / "service"
    service_dir.mkdir()
    (service_dir / env_name).write_text("DB_URL=encrypted:xyz\n")
    return service_dir


class TestSyncAllSchemaValidation:
    """sync_all should run schema validation when enabled (lines 78-80)."""

    def test_sync_all_runs_schema_validation(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="secret")

        service_dir = tmp_path / "service"
        service_dir.mkdir()
        (service_dir / ".env.production").write_text("NAME=envdrift\n")
        (service_dir / "service_settings.py").write_text(
            dedent(
                """
                from pydantic_settings import BaseSettings

                class Settings(BaseSettings):
                    NAME: str
                """
            ).lstrip()
        )

        progress_msgs: list[str] = []
        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        config = SyncConfig(mappings=[mapping])
        engine = SyncEngine(
            config=config,
            vault_client=mock_vault_client,
            mode=SyncMode(
                validate_schema=True,
                schema_path="service_settings:Settings",
                service_dir=service_dir,
            ),
            progress_callback=progress_msgs.append,
        )

        result = engine.sync_all()

        assert result.services[0].schema_valid is True
        assert any("Validating schema" in m for m in progress_msgs)


class TestAutoDetectEnvFile:
    """A .env.<env> matching the mapping's environment drives the key name."""

    def test_uses_detected_env_file_for_key_name(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        """A .env.<env> matching the mapping env drives the key name written."""
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="secret")

        service_dir = tmp_path / "service"
        service_dir.mkdir()
        # .env.staging matches the mapping's environment ("staging"), so it is
        # resolved via the exact-match path and its suffix drives the key name.
        (service_dir / ".env.staging").write_text("DB_URL=encrypted:xyz\n")

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir, environment="staging")
        config = SyncConfig(mappings=[mapping])
        engine = SyncEngine(config=config, vault_client=mock_vault_client)

        result = engine.sync_all()

        assert result.services[0].action == SyncAction.CREATED
        # Detected environment "staging" should drive the key name written.
        content = (service_dir / ".env.keys").read_text()
        assert "DOTENV_PRIVATE_KEY_STAGING=secret" in content

    def test_lone_other_env_file_is_skipped_not_synced(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        """Regression for #395: a production mapping must not sync a lone .env.staging.

        With no .env.production (and no custom match) but a single .env.staging,
        the engine previously fell through to detection and synced staging under
        DOTENV_PRIVATE_KEY_STAGING. It must now SKIP and write no .env.keys.
        """
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="secret")

        service_dir = tmp_path / "service"
        service_dir.mkdir()
        # No .env.production; only a single .env.staging for a *different* env.
        (service_dir / ".env.staging").write_text("DB_URL=encrypted:xyz\n")

        # No environment -> effective_environment defaults to "production".
        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        config = SyncConfig(mappings=[mapping])
        engine = SyncEngine(config=config, vault_client=mock_vault_client)

        result = engine.sync_all()

        assert result.services[0].action == SyncAction.SKIPPED
        # The staging key must never be written for a production mapping.
        assert not (service_dir / ".env.keys").exists()


class TestFolderDoesNotExist:
    """Folder-missing branches (lines 126-135)."""

    @staticmethod
    def _patch_folder_missing(monkeypatch: pytest.MonkeyPatch, service_dir: Path) -> None:
        """Make only `service_dir.exists()` report False; everything else real."""
        real_exists = Path.exists

        def fake_exists(self: Path) -> bool:
            if self == service_dir:
                return False
            return real_exists(self)

        monkeypatch.setattr("envdrift.sync.engine.Path.exists", fake_exists)

    def test_verify_only_errors_when_folder_missing(
        self, mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="secret")

        service_dir = tmp_path / "service"
        service_dir.mkdir()
        (service_dir / ".env.production").write_text("DB_URL=encrypted:xyz\n")

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(verify_only=True),
        )

        # env_file.exists() stays True; only the folder check returns False.
        self._patch_folder_missing(monkeypatch, service_dir)
        result = engine.sync_all()

        assert result.services[0].action == SyncAction.ERROR
        assert "Folder does not exist" in result.services[0].message

    def test_creates_folder_when_missing(
        self, mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Non-verify mode creates the missing folder (line 135)."""
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="secret")

        service_dir = tmp_path / "service"
        service_dir.mkdir()
        (service_dir / ".env.production").write_text("DB_URL=encrypted:xyz\n")

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(config=SyncConfig(mappings=[mapping]), vault_client=mock_vault_client)

        ensure_called: list[Path] = []
        self._patch_folder_missing(monkeypatch, service_dir)
        monkeypatch.setattr(
            "envdrift.sync.engine.ensure_directory",
            lambda path: ensure_called.append(path),
        )
        result = engine.sync_all()

        # ensure_directory must have been invoked for the missing folder.
        assert ensure_called == [service_dir]
        assert result.services[0].action == SyncAction.CREATED


class TestPromptCallbackPath:
    """Interactive prompt path on mismatch (lines 190-197, 213)."""

    def test_prompt_accepts_update(self, mock_vault_client: MagicMock, tmp_path: Path) -> None:
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="new_secret")
        service_dir = _make_service(tmp_path)
        (service_dir / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=old_secret\n")

        received: list[str] = []

        def prompt(msg: str) -> bool:
            received.append(msg)
            return True

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            prompt_callback=prompt,
        )
        result = engine.sync_all()

        assert result.services[0].action == SyncAction.UPDATED
        # The prompt message should be built from the secret name + previews.
        assert received
        assert "Value mismatch for k" in received[0]
        assert "new_secret" in (service_dir / ".env.keys").read_text()

    def test_prompt_message_redacts_realistic_secrets(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        """Regression for #348 (leak surface #2): the interactive-overwrite prompt
        message must never contain plaintext of the local or vault secret value.

        Drives the real ``SyncEngine`` mismatch -> ``prompt_callback`` path with
        distinct, realistic 64-hex secrets (so the old ``value[:32]`` behavior
        would leak a 32-char window) and asserts that no substantial window of
        either raw secret reaches the prompt, while the redacted marker does.
        """
        # Distinct, realistic 64-hex secrets (resemble real dotenvx private keys).
        vault_value = "a" + "0123456789abcdef" * 4  # 65 chars, well over 32
        local_value = "b" + "fedcba9876543210" * 4
        assert vault_value != local_value
        assert len(vault_value) > 32 and len(local_value) > 32

        mock_vault_client.get_secret.return_value = SecretValue(name="k", value=vault_value)
        service_dir = _make_service(tmp_path)
        (service_dir / ".env.keys").write_text(f"DOTENV_PRIVATE_KEY_PRODUCTION={local_value}\n")

        received: list[str] = []

        def prompt(msg: str) -> bool:
            received.append(msg)
            return False  # decline, so we don't mutate the file under test

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            prompt_callback=prompt,
        )
        result = engine.sync_all()

        assert result.services[0].action == SyncAction.SKIPPED
        assert received, "prompt_callback was never invoked on the mismatch path"
        msg = received[0]

        # No substantial window (>= 8 consecutive chars) of either raw secret may
        # appear in the prompt message. Sliding-window check catches the old
        # ``value[:32]`` leak as well as any partial-prefix leak.
        window = 8
        for raw, label in ((vault_value, "vault"), (local_value, "local")):
            for i in range(len(raw) - window + 1):
                chunk = raw[i : i + window]
                assert chunk not in msg, (
                    f"{label} secret window {chunk!r} leaked into prompt message: {msg!r}"
                )

        # The redacted discriminator MUST be present for both previews.
        from envdrift.sync.operations import redact_value

        local_redacted = redact_value(local_value)
        vault_redacted = redact_value(vault_value)
        assert local_redacted is not None and vault_redacted is not None
        assert local_redacted in msg
        assert vault_redacted in msg
        assert "<redacted len=" in msg

    def test_prompt_declines_update_is_skipped(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        mock_vault_client.get_secret.return_value = SecretValue(name="k", value="new_secret")
        service_dir = _make_service(tmp_path)
        (service_dir / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=old_secret\n")

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            prompt_callback=lambda _msg: False,
        )
        result = engine.sync_all()

        assert result.services[0].action == SyncAction.SKIPPED
        assert "Update skipped by user" in result.services[0].message
        # File must remain untouched.
        assert "old_secret" in (service_dir / ".env.keys").read_text()


class TestGenericExceptionHandler:
    """Unexpected (non-vault) exceptions become ERROR results (lines 238-239)."""

    def test_unexpected_error_is_captured(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        # get_secret raises a plain RuntimeError, which is neither
        # SecretNotFoundError nor VaultError.
        mock_vault_client.get_secret.side_effect = RuntimeError("boom unexpected")

        service_dir = _make_service(tmp_path)
        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(config=SyncConfig(mappings=[mapping]), vault_client=mock_vault_client)
        result = engine.sync_all()

        assert result.services[0].action == SyncAction.ERROR
        assert result.services[0].message == "Unexpected error"
        assert "boom unexpected" in (result.services[0].error or "")


class TestDecryptionTestEdgeCases:
    """Edge cases in _test_decryption (lines 312, 342-356)."""

    def _encrypted_mapping(self, tmp_path: Path) -> ServiceMapping:
        env_file = tmp_path / ".env.production"
        env_file.write_text('DOTENV_PUBLIC_KEY="abc"\nSECRET="encrypted:xyz"\n')
        return ServiceMapping(secret_name="k", folder_path=tmp_path, environment="production")

    def test_failed_when_dotenvx_not_installed(
        self, mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No dotenvx tests no key: a failed check, not a skip --ci passes (#1089)."""
        from envdrift.integrations.dotenvx import DotenvxNotFoundError, DotenvxWrapper

        mapping = self._encrypted_mapping(tmp_path)

        def not_found(_self: DotenvxWrapper) -> Path:
            raise DotenvxNotFoundError("dotenvx not found")

        monkeypatch.setattr(DotenvxWrapper, "_find_binary", not_found)

        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(),
        )
        assert engine._test_decryption(mapping) == DecryptionTestResult.FAILED

    def test_passing_check_never_reencrypts(
        self, mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A passing check makes exactly ONE dotenvx call — no re-encrypt stage (#473).

        The old in-place roundtrip needed a second `dotenvx encrypt` run to undo
        its own decrypt of the live file. The temp-copy check never modifies the
        live file, so there is nothing to re-encrypt.
        """
        mapping = self._encrypted_mapping(tmp_path)
        env_file = tmp_path / ".env.production"
        original = env_file.read_text()
        dotenvx = DotenvxStandIn().install(monkeypatch)

        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(),
        )
        result = engine._test_decryption(mapping)

        assert result == DecryptionTestResult.PASSED
        assert len(dotenvx.runs) == 1
        assert dotenvx.runs[0].args[0] == "decrypt"
        # Live file untouched, no backup byproduct.
        assert env_file.read_text() == original
        assert not env_file.with_suffix(".backup_decryption_test").exists()

    def test_failed_on_file_not_found(
        self, mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """dotenvx gone missing during the run -> FAILED: no key was tested (#1089)."""
        from envdrift.integrations.dotenvx import DotenvxNotFoundError, DotenvxWrapper

        mapping = self._encrypted_mapping(tmp_path)
        DotenvxStandIn().install(monkeypatch)

        def vanished(
            _self: DotenvxWrapper, *_a: object, **_k: object
        ) -> subprocess.CompletedProcess[bytes]:
            raise DotenvxNotFoundError("dotenvx vanished")

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", vanished)

        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(),
        )
        result = engine._test_decryption(mapping)

        assert result == DecryptionTestResult.FAILED
        assert not (tmp_path / ".env.production").with_suffix(".backup_decryption_test").exists()

    def test_failed_on_generic_exception_file_untouched(
        self,
        mock_vault_client: MagicMock,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A generic exception during run -> FAILED, logged, with the live file untouched."""
        from envdrift.integrations.dotenvx import DotenvxWrapper

        mapping = self._encrypted_mapping(tmp_path)
        env_file = tmp_path / ".env.production"
        original = env_file.read_text()
        DotenvxStandIn().install(monkeypatch)

        def raise_runtime(
            _self: DotenvxWrapper, *_a: object, **_k: object
        ) -> subprocess.CompletedProcess[bytes]:
            raise RuntimeError("unexpected decrypt failure")

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", raise_runtime)

        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(),
        )
        with caplog.at_level(logging.WARNING, logger="envdrift.sync.engine"):
            result = engine._test_decryption(mapping)

        assert result == DecryptionTestResult.FAILED
        assert env_file.read_text() == original
        # An infrastructure failure is logged with its cause, never swallowed.
        assert any(
            "failed unexpectedly" in record.message and record.exc_info for record in caplog.records
        )


class TestValidateSchema:
    """_validate_schema branches (lines 363-364, 394-395)."""

    def test_validates_nothing_when_no_schema_path(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        """No schema is not a pass: nothing was validated (#958)."""
        service_dir = tmp_path / "service"
        service_dir.mkdir()
        (service_dir / ".env.production").write_text("NAME=x\n")

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(validate_schema=True, schema_path=None),
        )
        assert engine._validate_schema(mapping) is None

    def test_returns_false_on_schema_load_error(
        self, mock_vault_client: MagicMock, tmp_path: Path
    ) -> None:
        """A bad/unresolvable schema path causes the exception branch -> False."""
        service_dir = tmp_path / "service"
        service_dir.mkdir()
        (service_dir / ".env.production").write_text("NAME=x\n")

        mapping = ServiceMapping(secret_name="k", folder_path=service_dir)
        engine = SyncEngine(
            config=SyncConfig(mappings=[mapping]),
            vault_client=mock_vault_client,
            mode=SyncMode(
                validate_schema=True,
                schema_path="does_not_exist_module:Missing",
                service_dir=service_dir,
            ),
        )
        assert engine._validate_schema(mapping) is False


class TestDefaultPrompt:
    """_default_prompt reads from stdin (lines 405-406)."""

    @pytest.mark.parametrize(
        ("answer", "expected"),
        [("y", True), ("yes", True), ("n", False), ("", False), ("nope", False)],
    )
    def test_default_prompt_parses_input(
        self, monkeypatch: pytest.MonkeyPatch, answer: str, expected: bool
    ) -> None:
        monkeypatch.setattr("builtins.input", lambda _prompt: answer)
        assert SyncEngine._default_prompt("Update?") is expected

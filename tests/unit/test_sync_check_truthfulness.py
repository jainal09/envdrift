"""sync's checks pass only when they really checked (user story #1039).

The commands run for real against a real sync engine and real files; only the
vault is a stand-in. The integration twin, ``test_sync_check_truthfulness_e2e``,
runs the CLI against the HashiCorp Vault container and the real dotenvx.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from textwrap import dedent
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.integrations.dotenvx import DotenvxNotFoundError, DotenvxWrapper
from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.engine import SyncEngine, SyncMode
from envdrift.sync.result import DecryptionTestResult, ServiceSyncResult, SyncAction, SyncResult
from envdrift.vault.base import SecretNotFoundError, SecretValue
from tests.helpers import DotenvxStandIn, native_path

runner = CliRunner()

PRODUCTION = "DOTENV_PRIVATE_KEY_PRODUCTION"
_LOCAL_KEY = "1" * 64
_VAULT_KEY = "2" * 64


class _Vault:
    """A vault holding ``DOTENV_PRIVATE_KEY_<ENV>=<key>`` secrets."""

    def __init__(self, secrets: dict[str, str]) -> None:
        self._secrets = secrets
        self.asked: list[str] = []

    def authenticate(self) -> None:
        return None

    def ensure_authenticated(self) -> None:
        return None

    def is_authenticated(self) -> bool:
        return True

    def get_secret(self, name: str) -> SecretValue:
        self.asked.append(name)
        if name not in self._secrets:
            raise SecretNotFoundError(f"Secret '{name}' not found")
        return SecretValue(name=name, value=self._secrets[name])


@pytest.fixture
def vault() -> _Vault:
    return _Vault({"app-key": f"{PRODUCTION}={_VAULT_KEY}"})


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vault: _Vault) -> Path:
    """A project with one mapping, ``svc`` / production, whose vault holds ``_VAULT_KEY``."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_a, **_k: vault)
    (tmp_path / "envdrift.toml").write_text(
        '[vault]\nprovider = "aws"\n\n[vault.aws]\nregion = "us-east-1"\n\n'
        "[vault.sync]\n\n[[vault.sync.mappings]]\n"
        f'secret_name = "app-key"\nfolder_path = {json.dumps("svc")}\n'
        'environment = "production"\n',
        encoding="utf-8",
    )
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")
    return tmp_path


def _sync(*args: str):
    """Run ``sync``; return the result and its output as words, the panel's borders dropped."""
    result = runner.invoke(app, ["sync", "-c", "envdrift.toml", *args], env={"COLUMNS": "250"})
    return result, " ".join(result.output.replace("│", " ").split())


# --- #944: --ci cannot prompt, so a key it does not update is an error ----------------


def _mismatch_engine(tmp_path: Path, mode: SyncMode, prompts: list[str]) -> SyncEngine:
    (tmp_path / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")
    (tmp_path / ".env.keys").write_text(f"{PRODUCTION}={_LOCAL_KEY}\n", encoding="utf-8")
    client = MagicMock()
    client.get_secret.return_value = SecretValue(name="app-key", value=_VAULT_KEY)
    mapping = ServiceMapping(secret_name="app-key", folder_path=tmp_path, environment="production")

    def prompt(message: str) -> bool:
        prompts.append(message)
        return False

    return SyncEngine(
        config=SyncConfig(mappings=[mapping]),
        vault_client=client,
        mode=mode,
        prompt_callback=prompt,
    )


def test_a_mismatch_a_run_cannot_prompt_about_is_an_error(tmp_path: Path) -> None:
    """Nothing can confirm the update, so the stale key stays and the row is an error."""
    prompts: list[str] = []
    engine = _mismatch_engine(tmp_path, SyncMode(interactive=False), prompts)

    service = engine.sync_all().services[0]

    assert service.action == SyncAction.ERROR
    assert service.error is not None
    assert "differs from vault and was not updated" in service.error
    assert "--force" in service.error
    assert prompts == []
    assert (tmp_path / ".env.keys").read_text(encoding="utf-8") == f"{PRODUCTION}={_LOCAL_KEY}\n"


def test_force_still_installs_the_vault_key_in_a_run_that_cannot_prompt(tmp_path: Path) -> None:
    prompts: list[str] = []
    engine = _mismatch_engine(tmp_path, SyncMode(force_update=True, interactive=False), prompts)

    service = engine.sync_all().services[0]

    assert service.action == SyncAction.UPDATED
    assert prompts == []
    assert f"{PRODUCTION}={_VAULT_KEY}" in (tmp_path / ".env.keys").read_text(encoding="utf-8")


def test_sync_ci_fails_on_a_local_key_it_did_not_update(project: Path) -> None:
    """The #944 repro: under --ci the stale key stayed and the run exited 0."""
    keys_file = project / "svc" / ".env.keys"
    keys_file.write_text(f"{PRODUCTION}={_LOCAL_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci")

    assert result.exit_code == 1, result.output
    assert "Mode: CI" in out
    assert "Local value differs from vault and was not updated" in out
    assert "Errors: 1" in out
    assert "Sync completed with errors" in out
    assert "All services synced successfully" not in out
    assert keys_file.read_text(encoding="utf-8") == f"{PRODUCTION}={_LOCAL_KEY}\n"


def test_sync_ci_force_updates_the_stale_key_and_passes(project: Path) -> None:
    keys_file = project / "svc" / ".env.keys"
    keys_file.write_text(f"{PRODUCTION}={_LOCAL_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci", "--force")

    assert result.exit_code == 0, result.output
    assert "All services synced successfully" in out
    assert f"{PRODUCTION}={_VAULT_KEY}" in keys_file.read_text(encoding="utf-8")


def test_sync_ci_passes_a_key_that_matches_the_vault(project: Path) -> None:
    (project / "svc" / ".env.keys").write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci")

    assert result.exit_code == 0, result.output
    assert "All services synced successfully" in out


# --- #944: a failed schema validation is an error --------------------------------------


def _schema(project: Path, module: str) -> str:
    (project / "svc" / f"{module}.py").write_text(
        dedent(
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                REQUIRED_VAR: str
            """
        ).lstrip(),
        encoding="utf-8",
    )
    return f"{module}:Settings"


def test_sync_ci_fails_on_a_file_that_fails_schema_validation(project: Path) -> None:
    """The #944 repro: ``Schema: invalid`` and still ``All services synced successfully``."""
    schema = _schema(project, "g4_invalid_settings")

    result, out = _sync(
        "--force", "--ci", "--validate-schema", "--schema", schema, "--service-dir", "svc"
    )

    assert result.exit_code == 1, result.output
    assert "Schema: invalid" in out
    assert "Schema Validation: Valid: 0 Invalid: 1" in out
    assert "Sync completed with errors" in out
    assert "All services synced successfully" not in out


def test_sync_ci_passes_a_file_that_passes_schema_validation(project: Path) -> None:
    schema = _schema(project, "g4_valid_settings")
    env_file = project / "svc" / ".env.production"
    env_file.write_text("REQUIRED_VAR=set\n", encoding="utf-8")

    result, out = _sync(
        "--force", "--ci", "--validate-schema", "--schema", schema, "--service-dir", "svc"
    )

    assert result.exit_code == 0, result.output
    assert "Schema: valid" in out
    assert "Schema Validation: Valid: 1 Invalid: 0" in out
    assert "All services synced successfully" in out


@pytest.mark.parametrize(("schema_valid", "errors"), [(False, True), (True, False), (None, False)])
def test_a_failed_schema_validation_counts_as_an_error(
    schema_valid: bool | None, errors: bool
) -> None:
    result = SyncResult(
        services=[
            ServiceSyncResult(
                secret_name="app-key",
                folder_path=Path("svc"),
                action=SyncAction.CREATED,
                message="Created new .env.keys file",
                schema_valid=schema_valid,
            )
        ]
    )

    assert result.has_errors is errors
    assert result.exit_code == (1 if errors else 0)


# --- #958: a schema check that validated nothing is not reported as valid ----------------


def test_validate_schema_without_a_schema_is_refused_before_anything_runs(
    project: Path, vault: _Vault
) -> None:
    """The #958 repro: no --schema, and every mapping read "Schema: valid"."""
    result, out = _sync("--force", "--ci", "--validate-schema")

    assert result.exit_code == 1, result.output
    assert "--validate-schema requires --schema" in out
    assert "Schema: valid" not in out
    assert vault.asked == []
    assert not (project / "svc" / ".env.keys").exists()


@pytest.mark.parametrize(
    ("env_files", "reason"),
    [
        ([], "no env file found"),
        # Two candidates for the production mapping: sync cannot tell which one it is.
        (["api.env.production", "web.env.production"], "several env files found"),
    ],
    ids=["no-env-file", "several-env-files"],
)
def test_a_mapping_with_no_env_file_to_validate_is_reported_not_validated(
    project: Path, env_files: list[str], reason: str
) -> None:
    """The #958 repro: a mapping whose env file is not found was reported valid."""
    (project / "svc" / ".env.production").unlink()
    for name in env_files:
        (project / "svc" / name).write_text("API_TOKEN=value\n", encoding="utf-8")
    schema = _schema(project, f"g4_unchecked_settings_{len(env_files)}")

    result, out = _sync(
        "--force", "--ci", "--validate-schema", "--schema", schema, "--service-dir", "svc"
    )

    assert result.exit_code == 0, result.output
    assert "Schema: valid" not in out
    assert f"Schema: not validated ({reason})" in out
    assert "Schema Validation: Valid: 0 Invalid: 0 Not validated: 1" in out


@pytest.mark.parametrize("given", ["module", "empty"])
def test_a_schema_without_validate_schema_is_refused_before_anything_runs(
    project: Path, vault: _Vault, given: str
) -> None:
    """The #1088 repro: ``--schema`` alone synced, validated nothing and said nothing.

    The env file fails the schema, so the run passed a check it never ran. An empty
    ``--schema ""`` passed the check, for it is false.
    """
    schema = _schema(project, "g4_unused_settings") if given == "module" else ""

    result, out = _sync("--force", "--ci", "--schema", schema, "--service-dir", "svc")

    assert result.exit_code == 1, result.output
    assert "--schema is used only with --validate-schema" in out
    assert "All services synced successfully" not in out
    assert vault.asked == []
    assert not (project / "svc" / ".env.keys").exists()


def test_the_engine_reports_a_schema_check_with_no_schema_as_not_validated(
    tmp_path: Path,
) -> None:
    (tmp_path / ".env.production").write_text("NAME=x\n", encoding="utf-8")
    client = MagicMock()
    client.get_secret.return_value = SecretValue(name="app-key", value=_VAULT_KEY)
    mapping = ServiceMapping(secret_name="app-key", folder_path=tmp_path, environment="production")
    engine = SyncEngine(
        config=SyncConfig(mappings=[mapping]),
        vault_client=client,
        mode=SyncMode(force_update=True, validate_schema=True, schema_path=None),
    )

    service = engine.sync_all().services[0]

    assert service.schema_valid is None
    assert service.schema_skip_reason == "no schema given"


# --- #1087: a skipped mapping says why it was skipped -----------------------------------


@pytest.mark.parametrize(
    ("env_files", "reason"),
    [
        ([], "No .env.production file found - skipping"),
        (
            ["api.env.production", "web.env.production"],
            "Multiple env files found - skipping (set environment or env_file in the mapping)",
        ),
    ],
    ids=["no-env-file", "several-env-files"],
)
def test_a_mapping_sync_could_not_check_says_why_it_was_skipped(
    project: Path, env_files: list[str], reason: str
) -> None:
    """The #1087 repro: the row read only ``= svc (...) - skipped``."""
    (project / "svc" / ".env.production").unlink()
    for name in env_files:
        (project / "svc" / name).write_text("API_TOKEN=value\n", encoding="utf-8")

    result, out = _sync("--force")

    assert result.exit_code == 0, result.output
    assert f"= svc (app-key, env: production) - skipped {reason}" in out
    assert not (project / "svc" / ".env.keys").exists()


def test_a_mapping_whose_key_matches_says_it_needed_nothing(project: Path) -> None:
    keys_file = project / "svc" / ".env.keys"
    keys_file.write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")

    result, out = _sync("--force")

    assert result.exit_code == 0, result.output
    assert "= svc (app-key, env: production) - skipped Values match - no update needed" in out


# --- #1089: a decryption check that could not run dotenvx fails --------------------------


class _VaultThatOutlivesDotenvx(_Vault):
    """The vault stand-in, which deletes ``binary`` as sync fetches the mapping's key.

    That is after sync checked at start-up that dotenvx is installed, and before it tests
    the mapping's key with it.
    """

    def __init__(self, secrets: dict[str, str], binary: Path) -> None:
        super().__init__(secrets)
        self.binary = binary

    def get_secret(self, name: str) -> SecretValue:
        self.binary.unlink(missing_ok=True)
        return super().get_secret(name)


def test_sync_ci_fails_a_decryption_check_that_could_not_run_dotenvx(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The #1089 repro: dotenvx was removed mid-run, so the mapping's key was never tested.

    The row read "Decryption: skipped (no encrypted file)", and --ci exited 0. dotenvx is a
    file on PATH, the only one envdrift can find; it is removed before it would ever run.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    binary = bin_dir / ("dotenvx.exe" if os.name == "nt" else "dotenvx")
    binary.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    binary.chmod(0o755)
    path = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    others = [d for d in path if shutil.which("dotenvx", path=d) is None]
    monkeypatch.setenv("PATH", os.pathsep.join([str(bin_dir), *others]))
    monkeypatch.setattr("envdrift.integrations.dotenvx.get_dotenvx_path", lambda: binary)
    vault = _VaultThatOutlivesDotenvx({"app-key": f"{PRODUCTION}={_VAULT_KEY}"}, binary)
    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_a, **_k: vault)
    (project / "svc" / ".env.production").write_text(
        'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n', encoding="utf-8"
    )
    (project / "svc" / ".env.keys").write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci", "--check-decryption")

    assert vault.asked == ["app-key"]
    assert not binary.exists()
    assert result.exit_code == 1, result.output
    assert "Decryption: FAILED dotenvx cannot be found, so no key was tried" in out  # #1192
    assert "Decryption Tests: Passed: 0 Failed: 1" in out
    assert "Sync completed with errors" in out
    assert "skipped (no encrypted file)" not in out


# --- #1192: a failed decryption check says why ------------------------------------------


def test_sync_says_why_dotenvx_did_not_decrypt_the_file(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row read a bare "Decryption: FAILED" whatever stopped the check (#1192).

    dotenvx is a stand-in that fails as the real one does; everything around it runs for
    real. The cause is on the row, so --ci shows it too, and it names the user's file.
    """
    DotenvxStandIn(returncode=1, stderr="[TAG] could not decrypt API_TOKEN").install(monkeypatch)
    (project / "svc" / ".env.production").write_text(
        'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n', encoding="utf-8"
    )
    (project / "svc" / ".env.keys").write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci", "--check-decryption")

    env_file = native_path("svc/.env.production")
    assert result.exit_code == 1, result.output
    assert "Decryption: FAILED" in out
    assert f"{env_file}: dotenvx decryption failed: [TAG] could not decrypt API_TOKEN" in out
    assert "envdrift-check-decryption" not in out


def test_sync_withholds_the_start_of_the_key_that_dotenvx_quotes(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """dotenvx before 2.x quotes the first characters of a private key it could not use.

    The row shows dotenvx's own error (#1192), so with such a dotenvx on PATH they reached
    the terminal and the CI log. Any leading part of the key under test is taken out.
    """
    quoted = f"[WRONG_PRIVATE_KEY] private key '{_VAULT_KEY[:7]}' does not match the file"
    DotenvxStandIn(returncode=1, stderr=quoted).install(monkeypatch)
    (project / "svc" / ".env.production").write_text(
        'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n', encoding="utf-8"
    )
    (project / "svc" / ".env.keys").write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci", "--check-decryption")

    assert result.exit_code == 1, result.output
    assert "private key '[key withheld]' does not match the file" in out
    assert _VAULT_KEY[:6] not in result.output


_ENCRYPTED = b'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n'


def test_sync_says_that_a_file_that_is_not_utf8_stopped_the_check(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Latin-1 byte in a comment: the right key was never tried, and the row said nothing."""
    dotenvx = DotenvxStandIn().install(monkeypatch)
    (project / "svc" / ".env.production").write_bytes(b"# caf\xe9\n" + _ENCRYPTED)
    (project / "svc" / ".env.keys").write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")

    result, out = _sync("--ci", "--check-decryption")

    env_file = native_path("svc/.env.production")
    assert result.exit_code == 1, result.output
    assert f"Decryption: FAILED {env_file} is not UTF-8 text, so no key was tried" in out
    assert dotenvx.runs == []


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs a file its owner cannot read: not Windows, not root",
)
def test_sync_says_that_a_file_it_cannot_read_stopped_the_check(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dotenvx = DotenvxStandIn().install(monkeypatch)
    env_file = project / "svc" / ".env.production"
    env_file.write_bytes(_ENCRYPTED)
    (project / "svc" / ".env.keys").write_text(f"{PRODUCTION}={_VAULT_KEY}\n", encoding="utf-8")
    env_file.chmod(0o000)

    try:
        result, out = _sync("--ci", "--check-decryption")
    finally:
        env_file.chmod(0o600)

    assert result.exit_code == 1, result.output
    assert "Decryption: FAILED svc/.env.production cannot be read (Permission denied)" in out
    assert dotenvx.runs == []


@pytest.mark.parametrize(
    ("raised", "keys_value", "reason"),
    [
        (
            DotenvxNotFoundError("dotenvx vanished"),
            _VAULT_KEY,
            "dotenvx cannot be found, so no key was tried",
        ),
        (
            RuntimeError(f"read {_VAULT_KEY}"),
            _VAULT_KEY,
            "{file}: the check could not run (RuntimeError), so no key was tried",
        ),
        (
            None,
            f"{_LOCAL_KEY},{_VAULT_KEY}",
            f"{PRODUCTION} holds more than one key, so there is no one key to try",
        ),
    ],
    ids=["dotenvx-gone-mid-check", "unexpected-error", "two-keys"],
)
def test_the_row_says_what_kept_the_check_from_trying_the_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raised: Exception | None,
    keys_value: str,
    reason: str,
) -> None:
    """Each way the check ends before dotenvx tries the key puts its reason on the row.

    The reason holds no key, whatever the error that stopped the check says.
    """
    env_file = tmp_path / ".env.production"
    env_file.write_bytes(_ENCRYPTED)
    (tmp_path / ".env.keys").write_text(f"{PRODUCTION}={keys_value}\n", encoding="utf-8")
    DotenvxStandIn().install(monkeypatch)
    if raised is not None:

        def stopped(_self: DotenvxWrapper, *_a: object, **_k: object) -> None:
            raise raised

        monkeypatch.setattr(DotenvxWrapper, "_run_raw", stopped)
    mapping = ServiceMapping(secret_name="app-key", folder_path=tmp_path, environment="production")
    engine = SyncEngine(
        config=SyncConfig(mappings=[mapping]), vault_client=MagicMock(), mode=SyncMode()
    )
    row = ServiceSyncResult("app-key", tmp_path, SyncAction.SKIPPED, "")

    assert engine._test_decryption(mapping, None, row) == DecryptionTestResult.FAILED
    assert row.decryption_error == reason.format(file=env_file)

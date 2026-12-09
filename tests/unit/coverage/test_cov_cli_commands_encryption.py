"""Coverage-focused tests for envdrift.cli_commands.encryption.

These target previously-uncovered branches: config-loading error handling,
schema-load failures, SOPS encrypt kwargs, encrypt/decrypt failure paths,
and vault-verification edge cases.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.cli_commands.encryption import (
    _load_encryption_config,
    _resolve_config_path,
    _verify_decryption_with_vault,
)
from envdrift.config import EncryptionConfig, EnvdriftConfig
from envdrift.core.schema import SchemaLoadError
from envdrift.encryption.base import (
    EncryptionNotFoundError,
    EncryptionResult,
)
from envdrift.integrations.dotenvx import DotenvxError
from tests.helpers import DummyEncryptionBackend

runner = CliRunner()

ENC_MOD = "envdrift.cli_commands.encryption"


def _no_hook_errors(monkeypatch):
    """Patch the git-hook check so command flow continues uninterrupted."""
    monkeypatch.setattr(
        "envdrift.integrations.hook_check.ensure_git_hook_setup",
        lambda *a, **k: [],
    )


# --------------------------------------------------------------------------
# _load_encryption_config  (lines 43-44)
# --------------------------------------------------------------------------


def test_load_encryption_config_errors_when_config_vanishes(monkeypatch, tmp_path: Path):
    """A ConfigNotFoundError during load (find/load TOCTOU race) aborts cleanly.

    Pre-#491 this warned and silently continued with default settings; an
    existing-but-unloadable config must now exit 1. The race is real here: the
    discovered path never exists, so the real load_config raises.
    """
    import typer

    cfg_path = tmp_path / "envdrift.toml"  # never created

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))
    monkeypatch.setattr("envdrift.config.find_config", lambda *a, **k: cfg_path)

    with pytest.raises(typer.Exit) as exc_info:
        _load_encryption_config()

    assert exc_info.value.exit_code == 1
    assert any("not found" in e for e in errors)


def test_load_encryption_config_no_config_file(monkeypatch):
    """When no config file is found, defaults are returned without warnings."""
    monkeypatch.setattr("envdrift.config.find_config", lambda *a, **k: None)

    config, returned_path = _load_encryption_config()

    assert isinstance(config, EnvdriftConfig)
    assert returned_path is None


# --------------------------------------------------------------------------
# _resolve_config_path  (line 56)
# --------------------------------------------------------------------------


def test_resolve_config_path_absolute_value_returned_as_is(tmp_path: Path):
    """An absolute value should be returned untouched even with a config_path."""
    config_path = tmp_path / "envdrift.toml"
    abs_value = (tmp_path / "keys" / "age.key").resolve()

    result = _resolve_config_path(config_path, abs_value)

    assert result == abs_value


def test_resolve_config_path_no_config_path_returns_plain_path(tmp_path: Path):
    """Without a config_path the value is wrapped in a Path and returned."""
    rel = "secrets/age.key"
    result = _resolve_config_path(None, rel)

    assert result == Path(rel)


def test_resolve_config_path_none_value_returns_none(tmp_path: Path):
    """A falsy value yields None."""
    assert _resolve_config_path(tmp_path, None) is None


# --------------------------------------------------------------------------
# encrypt_cmd: schema loading failure (lines 213-218)
# --------------------------------------------------------------------------


def test_encrypt_check_schema_load_error_fails(monkeypatch, tmp_path: Path):
    """A SchemaLoadError fails --check: it cannot tell which values are sensitive (#951)."""
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=plain-secret-value\n")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    class FailingLoader:
        def load(self, _schema, _service_dir):
            raise SchemaLoadError("cannot import settings")

        def extract_metadata(self, _cls):  # pragma: no cover - not reached
            return None

    monkeypatch.setattr(f"{ENC_MOD}.SchemaLoader", FailingLoader)

    result = runner.invoke(
        app,
        ["encrypt", str(env_file), "--check", "--schema", "app.settings:Settings"],
    )

    assert result.exit_code == 1, result.output
    assert "[ERROR] Could not load schema" in " ".join(result.output.split())
    # The check stopped before it reported on the file.
    assert "Encryption Status" not in result.output


def test_encrypt_schema_load_error_only_warns_when_encrypting(monkeypatch, tmp_path: Path):
    """Encryption does not consult the schema, so its load failure stays a warning."""
    from envdrift.cli_commands.encryption import _load_schema_metadata

    class FailingLoader:
        def load(self, _schema, _service_dir):
            raise SchemaLoadError("cannot import settings")

    monkeypatch.setattr(f"{ENC_MOD}.SchemaLoader", FailingLoader)

    assert _load_schema_metadata("app.settings:Settings", tmp_path, check=False) is None


def test_encrypt_check_schema_load_success(monkeypatch, tmp_path: Path):
    """A successful schema load reaches extract_metadata (lines 215-216)."""
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=plain-secret-value\n")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    calls: dict[str, Any] = {}

    class OkLoader:
        def load(self, schema, service_dir):
            calls["load"] = (schema, service_dir)
            return object()

        def extract_metadata(self, cls):
            calls["extract"] = cls
            return None

    monkeypatch.setattr(f"{ENC_MOD}.SchemaLoader", OkLoader)

    runner.invoke(
        app,
        ["encrypt", str(env_file), "--check", "--schema", "app.settings:Settings"],
    )

    # Without -d the schema is imported from the current directory, as validate does (#951).
    assert calls["load"] == ("app.settings:Settings", Path.cwd())
    assert "extract" in calls


# --------------------------------------------------------------------------
# encrypt_cmd: SOPS encrypt kwargs (lines 266, 268, 270) + result failure
# --------------------------------------------------------------------------


def _sops_config() -> EnvdriftConfig:
    return EnvdriftConfig(
        encryption=EncryptionConfig(
            backend="sops",
            sops_kms_arn="arn:aws:kms:us-east-1:111:key/abc",
            sops_gcp_kms="projects/p/locations/l/keyRings/r/cryptoKeys/k",
            sops_azure_kv="https://kv.vault.azure.net/keys/k/v",
        )
    )


def test_encrypt_sops_passes_all_kms_kwargs(monkeypatch, tmp_path: Path):
    """SOPS backend forwards kms_arn, gcp_kms and azure_kv from config."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("API_KEY=plain\n")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(
        f"{ENC_MOD}._load_encryption_config",
        lambda: (_sops_config(), None),
    )

    dummy = DummyEncryptionBackend(name="sops")
    monkeypatch.setattr(
        f"{ENC_MOD}.get_encryption_backend",
        lambda *a, **k: dummy,
    )

    result = runner.invoke(app, ["encrypt", str(env_file), "--backend", "sops"])

    assert result.exit_code == 0
    assert dummy.encrypt_kwargs, "encrypt should have been called"
    kwargs = dummy.encrypt_kwargs[0]
    assert kwargs["kms_arn"] == "arn:aws:kms:us-east-1:111:key/abc"
    assert kwargs["gcp_kms"] == "projects/p/locations/l/keyRings/r/cryptoKeys/k"
    assert kwargs["azure_kv"] == "https://kv.vault.azure.net/keys/k/v"


def test_encrypt_result_failure_exits_nonzero(monkeypatch, tmp_path: Path):
    """A non-success EncryptionResult prints the message and exits 1 (289-290)."""
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=plain\n")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    class FailingBackend(DummyEncryptionBackend):
        def encrypt(self, env_file, **kwargs):  # type: ignore[override]
            return EncryptionResult(
                success=False, message="boom-encrypt-failed", file_path=Path(env_file)
            )

    monkeypatch.setattr(
        f"{ENC_MOD}.get_encryption_backend",
        lambda *a, **k: FailingBackend(),
    )

    result = runner.invoke(app, ["encrypt", str(env_file)])

    assert result.exit_code == 1
    assert "boom-encrypt-failed" in result.output


def test_encrypt_not_found_error_exits_nonzero(monkeypatch, tmp_path: Path):
    """EncryptionNotFoundError raised during encryption exits 1 (293-294)."""
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=plain\n")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    class MissingToolBackend(DummyEncryptionBackend):
        def encrypt(self, env_file, **kwargs):  # type: ignore[override]
            raise EncryptionNotFoundError("dotenvx binary missing")

    monkeypatch.setattr(
        f"{ENC_MOD}.get_encryption_backend",
        lambda *a, **k: MissingToolBackend(),
    )

    result = runner.invoke(app, ["encrypt", str(env_file)])

    assert result.exit_code == 1
    assert "dotenvx binary missing" in result.output


# --------------------------------------------------------------------------
# _verify_decryption_with_vault edge cases
# --------------------------------------------------------------------------


class _Vault:
    def __init__(self, secret):
        self._secret = secret

    def ensure_authenticated(self) -> None:
        return None

    def get_secret(self, name: str):
        return self._secret


def test_verify_vault_hashicorp_passes_url(monkeypatch, tmp_path: Path):
    """HashiCorp provider forwards url kwarg to the vault client (line 344)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    captured: dict[str, Any] = {}

    def fake_get_vault_client(provider, **kwargs):
        captured["provider"] = provider
        captured["kwargs"] = kwargs
        return _Vault(SimpleNamespace(value="DOTENV_PRIVATE_KEY_PRODUCTION=vault-key"))

    monkeypatch.setattr("envdrift.vault.get_vault_client", fake_get_vault_client)
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.is_installed",
        lambda self: True,
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.check_decryption",
        lambda *_, **__: 1,  # one encrypted value decrypted
    )

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="hashicorp",
        vault_url="https://vault.example.com:8200",
        region=None,
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is True
    assert captured["provider"] == "hashicorp"
    assert captured["kwargs"]["url"] == "https://vault.example.com:8200"


def test_verify_vault_empty_secret_returns_false(monkeypatch, tmp_path: Path):
    """An empty SecretValue.value should report the secret as empty (358-359)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda *_, **__: _Vault(SimpleNamespace(value="")),
    )

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="missing-key",
        ci=True,
    )

    assert result is False
    assert any("is empty in vault" in e for e in errors)


def test_verify_vault_non_str_secret_is_stringified(monkeypatch, tmp_path: Path):
    """A secret without .value that is not a str is coerced via str() (line 368)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    class RawSecret:
        """Truthy object with no .value attribute and a str() override."""

        def __str__(self) -> str:
            return "DOTENV_PRIVATE_KEY_PRODUCTION=coerced-key"

        def __bool__(self) -> bool:
            return True

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda *_, **__: _Vault(RawSecret()),
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.is_installed",
        lambda self: True,
    )

    captured: dict[str, Any] = {}

    def fake_check(self, env_path, env_keys_file=None, env=None, cwd=None):
        captured["env"] = env
        return 1  # one encrypted value decrypted

    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.check_decryption",
        fake_check,
    )

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="raw-key",
        ci=True,
    )

    assert result is True
    assert captured["env"]["DOTENV_PRIVATE_KEY_PRODUCTION"] == "coerced-key"


def _capture_verify_vault_env(
    monkeypatch, tmp_path: Path, vault_value: str, filename: str = ".env.production"
) -> dict[str, Any]:
    """Run _verify_decryption_with_vault with a stubbed vault/dotenvx, capture the env.

    Returns a dict with ``result`` (bool) and ``env`` (the environment passed to
    the dotenvx check).
    """
    env_file = tmp_path / filename
    env_file.write_text("SECRET=encrypted:abc", encoding="utf-8")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda *_, **__: _Vault(SimpleNamespace(value=vault_value)),
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.is_installed",
        lambda self: True,
    )

    captured: dict[str, Any] = {}

    def fake_check(self, env_path, env_keys_file=None, env=None, cwd=None):
        captured["env"] = env
        return 1  # one encrypted value decrypted

    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.check_decryption",
        fake_check,
    )

    captured["result"] = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )
    return captured


def test_verify_vault_quoted_vault_value_is_normalized(monkeypatch, tmp_path: Path):
    """#473: the quoted dotenvx `.env.keys` line format must be dequoted.

    The vault commonly stores the literal keys-file line
    DOTENV_PRIVATE_KEY_PRODUCTION="<hex>" (the format lock --verify-vault and
    sync already normalize). The raw split("=", 1) kept the quotes, dotenvx got
    an invalid key, and a CORRECT vault key reported "CANNOT decrypt".
    """
    captured = _capture_verify_vault_env(
        monkeypatch, tmp_path, 'DOTENV_PRIVATE_KEY_PRODUCTION="vault-key-hex"'
    )

    assert captured["result"] is True
    assert captured["env"]["DOTENV_PRIVATE_KEY_PRODUCTION"] == "vault-key-hex"


def test_verify_vault_lowercase_suffix_var_name_uppercased(monkeypatch, tmp_path: Path):
    """#473: dotenvx looks up the UPPERCASED env var; match its casing."""
    captured = _capture_verify_vault_env(
        monkeypatch, tmp_path, "DOTENV_PRIVATE_KEY_production=vault-key-hex"
    )

    assert captured["result"] is True
    assert captured["env"]["DOTENV_PRIVATE_KEY_PRODUCTION"] == "vault-key-hex"


def test_verify_vault_suffixless_prefix_keeps_var_name(monkeypatch, tmp_path: Path):
    """The suffix-less DOTENV_PRIVATE_KEY=<key> format (plain .env) still works."""
    captured = _capture_verify_vault_env(
        monkeypatch, tmp_path, 'DOTENV_PRIVATE_KEY="vault-key-hex"'
    )

    assert captured["result"] is True
    assert captured["env"]["DOTENV_PRIVATE_KEY"] == "vault-key-hex"


def test_verify_vault_raw_value_staging_file_targets_staging_var(monkeypatch, tmp_path: Path):
    """#473: a bare vault value for .env.staging must set DOTENV_PRIVATE_KEY_STAGING.

    Path(".env.staging").stem is ".env" (stem strips only the LAST suffix), so
    the old derivation collapsed every .env.<env> file to the PRODUCTION
    default: dotenvx looked up DOTENV_PRIVATE_KEY_STAGING, found nothing, and
    a CORRECT bare staging key was reported "CANNOT decrypt" with destructive
    git-restore advice.
    """
    captured = _capture_verify_vault_env(
        monkeypatch, tmp_path, "raw-key-hex", filename=".env.staging"
    )

    assert captured["result"] is True
    assert captured["env"]["DOTENV_PRIVATE_KEY_STAGING"] == "raw-key-hex"
    assert "DOTENV_PRIVATE_KEY_PRODUCTION" not in captured["env"]


def test_verify_vault_raw_value_plain_env_file_targets_suffixless_var(monkeypatch, tmp_path: Path):
    """#473: a bare vault value for a plain .env file must set DOTENV_PRIVATE_KEY."""
    captured = _capture_verify_vault_env(monkeypatch, tmp_path, "raw-key-hex", filename=".env")

    assert captured["result"] is True
    assert captured["env"]["DOTENV_PRIVATE_KEY"] == "raw-key-hex"
    assert "DOTENV_PRIVATE_KEY_PRODUCTION" not in captured["env"]


def test_verify_vault_dotenvx_not_installed_returns_false(monkeypatch, tmp_path: Path):
    """If dotenvx is not installed verification cannot proceed (381-382)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda *_, **__: _Vault(SimpleNamespace(value="DOTENV_PRIVATE_KEY_PRODUCTION=k")),
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.is_installed",
        lambda self: False,
    )

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("dotenvx is not installed" in e for e in errors)


def test_verify_vault_raw_key_env_name_matches_dotenvx(monkeypatch, tmp_path: Path):
    """A raw vault key is injected under the name dotenvx derives from the filename (N1).

    The pinned dotenvx names ``.env..local``'s key ``DOTENV_PRIVATE_KEY__LOCAL``
    (the empty part between the dots counts as one of its two parts), so the
    old envdrift-only rule that stripped the underscore named another key.
    """
    env_file = tmp_path / ".env..local"
    env_file.write_text("SECRET=encrypted:abc")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda *_, **__: _Vault("rawkeyvalue"),
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.is_installed",
        lambda self: True,
    )

    captured: dict[str, Any] = {}

    def fake_check(self, env_path, env_keys_file=None, env=None, cwd=None):
        captured["env"] = env
        return 1  # one encrypted value decrypted

    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.check_decryption",
        fake_check,
    )

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="raw-key",
        ci=True,
    )

    assert result is True
    # Exactly one DOTENV_PRIVATE_KEY_* var, named as dotenvx names the file.
    key_vars = [k for k in captured["env"] if k.startswith("DOTENV_PRIVATE_KEY_")]
    assert key_vars == ["DOTENV_PRIVATE_KEY__LOCAL"]


def test_verify_vault_failure_includes_region(monkeypatch, tmp_path: Path):
    """AWS failure guidance includes the --region flag (line 442)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda *_, **__: _Vault(SimpleNamespace(value="DOTENV_PRIVATE_KEY_PRODUCTION=vault-key")),
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.is_installed",
        lambda self: True,
    )
    monkeypatch.setattr(
        "envdrift.integrations.dotenvx.DotenvxWrapper.check_decryption",
        lambda *_, **__: (_ for _ in ()).throw(DotenvxError("bad key")),
    )

    printed: list[str] = []
    monkeypatch.setattr(
        "envdrift.output.rich.console.print",
        lambda msg="", *a, **k: printed.append(str(msg)),
    )

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="eu-west-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert "--region eu-west-1" in " ".join(printed)


def test_verify_vault_secret_not_found(monkeypatch, tmp_path: Path):
    """SecretNotFoundError yields a clear error and False (450-452)."""
    from envdrift.vault.base import SecretNotFoundError

    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    class MissingVault:
        # Mirrors AWSSecretsManagerClient: the region the client was
        # constructed with is what the not-found message must name.
        def __init__(self, region: str | None = None) -> None:
            self.region = region

        def ensure_authenticated(self) -> None:
            return None

        def get_secret(self, name: str):
            raise SecretNotFoundError("nope")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda _provider, **kwargs: MissingVault(region=kwargs.get("region")),
    )

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("not found in vault" in e for e in errors)
    # #487: the AWS not-found message names the region that was searched.
    assert any("(region us-east-1)" in e for e in errors)


def test_verify_vault_not_found_names_explicit_region(monkeypatch, tmp_path: Path):
    """#487: with --region given, the not-found message names that region."""
    from envdrift.vault.base import SecretNotFoundError

    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    class MissingVault:
        def __init__(self, region: str | None = None) -> None:
            self.region = region

        def ensure_authenticated(self) -> None:
            return None

        def get_secret(self, name: str):
            raise SecretNotFoundError("nope")

    monkeypatch.setattr(
        "envdrift.vault.get_vault_client",
        lambda _provider, **kwargs: MissingVault(region=kwargs.get("region")),
    )

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="eu-west-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("(region eu-west-1)" in e for e in errors), errors


def test_verify_vault_not_found_region_comes_from_client(monkeypatch, tmp_path: Path):
    """Regression (#530 review): the not-found note must name the CLIENT's
    effective region, not a second hardcoded ``region or "us-east-1"`` that
    could silently drift from the client-construction default (e.g. if the
    client ever starts honoring AWS_DEFAULT_REGION)."""
    from envdrift.vault.base import SecretNotFoundError

    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    class MissingVault:
        # Deliberately reports a region that differs from both the CLI arg
        # (None) and the construction fallback, as a client resolving the
        # region itself would.
        region = "ap-south-1"

        def ensure_authenticated(self) -> None:
            return None

        def get_secret(self, name: str):
            raise SecretNotFoundError("nope")

    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_, **__: MissingVault())

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region=None,
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("(region ap-south-1)" in e for e in errors), errors
    assert not any("us-east-1" in e for e in errors), errors


def test_verify_vault_vault_error(monkeypatch, tmp_path: Path):
    """A generic VaultError is reported and returns False (453-455)."""
    from envdrift.vault.base import VaultError

    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    class BrokenVault:
        def ensure_authenticated(self) -> None:
            raise VaultError("auth failed")

        def get_secret(self, name: str):  # pragma: no cover - not reached
            return None

    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_, **__: BrokenVault())

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("Vault error" in e for e in errors)


def test_verify_vault_import_error(monkeypatch, tmp_path: Path):
    """An ImportError from the vault layer is handled (456-458)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    def _raise(*_a, **_k):
        raise ImportError("missing sdk")

    monkeypatch.setattr("envdrift.vault.get_vault_client", _raise)

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg, **_kw: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("Import error" in e for e in errors)


def test_verify_vault_unexpected_error(monkeypatch, tmp_path: Path):
    """An unexpected exception is logged and returns False (459-465)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    def _raise(*_a, **_k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr("envdrift.vault.get_vault_client", _raise)

    errors: list[str] = []
    monkeypatch.setattr(f"{ENC_MOD}.print_error", lambda msg: errors.append(str(msg)))

    result = _verify_decryption_with_vault(
        env_file=env_file,
        provider="aws",
        vault_url=None,
        region="us-east-1",
        project_id=None,
        secret_name="dotenv-key",
        ci=True,
    )

    assert result is False
    assert any("Unexpected error during vault verification" in e for e in errors)


# --------------------------------------------------------------------------
# decrypt_cmd: verify-vault validation + decrypt failures
# --------------------------------------------------------------------------


def test_decrypt_verify_vault_azure_requires_url(monkeypatch, tmp_path: Path):
    """Azure verify-vault without --vault-url exits 1 (604-605)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    result = runner.invoke(
        app,
        [
            "decrypt",
            str(env_file),
            "--backend",
            "dotenvx",
            "--verify-vault",
            "--provider",
            "azure",
            "--secret",
            "dotenv-key",
        ],
    )

    assert result.exit_code == 1
    assert "requires --vault-url" in result.output


def test_decrypt_verify_vault_failure_exits_nonzero(monkeypatch, tmp_path: Path):
    """When vault verification fails, decrypt exits 1 (line 621)."""
    env_file = tmp_path / ".env.production"
    env_file.write_text("SECRET=encrypted:abc")

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))
    monkeypatch.setattr(
        f"{ENC_MOD}._verify_decryption_with_vault",
        lambda *a, **k: False,
    )

    result = runner.invoke(
        app,
        [
            "decrypt",
            str(env_file),
            "--backend",
            "dotenvx",
            "--verify-vault",
            "--provider",
            "aws",
            "--secret",
            "dotenv-key",
        ],
    )

    assert result.exit_code == 1


def test_decrypt_result_failure_exits_nonzero(monkeypatch, tmp_path: Path):
    """A non-success decrypt result prints message and exits 1 (651-652)."""
    env_file = tmp_path / ".env"
    env_file.write_text('SECRET="encrypted:abc"\n')

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    class FailingBackend(DummyEncryptionBackend):
        def decrypt(self, env_file, **kwargs):  # type: ignore[override]
            return EncryptionResult(
                success=False, message="boom-decrypt-failed", file_path=Path(env_file)
            )

    monkeypatch.setattr(
        f"{ENC_MOD}.get_encryption_backend",
        lambda *a, **k: FailingBackend(),
    )

    result = runner.invoke(app, ["decrypt", str(env_file), "--backend", "dotenvx"])

    assert result.exit_code == 1
    assert "boom-decrypt-failed" in result.output


def test_decrypt_not_found_error_exits_nonzero(monkeypatch, tmp_path: Path):
    """EncryptionNotFoundError during decrypt exits 1 (655-656)."""
    env_file = tmp_path / ".env"
    env_file.write_text('SECRET="encrypted:abc"\n')

    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    class MissingToolBackend(DummyEncryptionBackend):
        def decrypt(self, env_file, **kwargs):  # type: ignore[override]
            raise EncryptionNotFoundError("dotenvx binary missing")

    monkeypatch.setattr(
        f"{ENC_MOD}.get_encryption_backend",
        lambda *a, **k: MissingToolBackend(),
    )

    result = runner.invoke(app, ["decrypt", str(env_file), "--backend", "dotenvx"])

    assert result.exit_code == 1
    assert "dotenvx binary missing" in result.output


def test_decrypt_noop_reports_nothing_to_decrypt(monkeypatch, tmp_path):
    """#443: the CLI prints an honest no-op (not 'Decrypted') when changed=False."""
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=plainvalue\n")
    _no_hook_errors(monkeypatch)
    monkeypatch.setattr(f"{ENC_MOD}._load_encryption_config", lambda: (EnvdriftConfig(), None))

    class NoopBackend(DummyEncryptionBackend):
        def decrypt(self, env_file, **kwargs):  # type: ignore[override]
            return EncryptionResult(
                success=True,
                changed=False,
                message=f"Nothing to decrypt: {env_file} has no encrypted values.",
                file_path=Path(env_file),
            )

    monkeypatch.setattr(f"{ENC_MOD}.get_encryption_backend", lambda *a, **k: NoopBackend())

    result = runner.invoke(app, ["decrypt", str(env_file), "--backend", "dotenvx"])

    assert result.exit_code == 0, result.output
    # Normalise whitespace: Rich may soft-wrap the long tmp path in the message.
    assert "nothing to decrypt" in " ".join(result.output.lower().split())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))

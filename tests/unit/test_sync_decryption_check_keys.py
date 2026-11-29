"""What the --check-decryption check hands dotenvx, and what it logs (#968, #1054).

The check decrypts the ciphertexts alone, so dotenvx evaluates no value (#1054). An ephemeral
mapping is tested with the one key its vault value holds (#968), and the warning for a vault
value of several keys names the mapping's folder, never anything read from the secret.
"""

from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.engine import SyncEngine, SyncMode
from envdrift.sync.result import DecryptionTestResult, SyncAction
from envdrift.vault.base import SecretValue, VaultClient
from tests.helpers import DotenvxStandIn


@pytest.fixture
def mock_vault_client() -> MagicMock:
    """An authenticated vault client; each test sets what it returns."""
    client = MagicMock(spec=VaultClient)
    client.is_authenticated.return_value = True
    return client


def test_decryption_test_hands_dotenvx_the_ciphertexts_alone(
    mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """dotenvx never reads the file's plaintext values, so it evaluates none (#1054).

    ``dotenvx decrypt`` of a full copy ran each value as ``dotenvx run`` loads
    it, ``$(command)`` included. The copy it gets holds the public key and the
    ciphertext, single-quoted under a made-up name, and nothing else.
    """
    mapping = ServiceMapping(secret_name="test-key", folder_path=tmp_path, environment="production")
    (tmp_path / ".env.production").write_text(
        'DOTENV_PUBLIC_KEY="abc"\nPLAIN=$(touch MARKER)\nSECRET="encrypted:xyz"\n',
        encoding="utf-8",
    )
    dotenvx = DotenvxStandIn().install(monkeypatch)
    engine = SyncEngine(
        config=SyncConfig(mappings=[mapping]), vault_client=mock_vault_client, mode=SyncMode()
    )

    assert engine._test_decryption(mapping) == DecryptionTestResult.PASSED
    (run,) = dotenvx.runs
    assert "--stdout" in run.args
    copy = run.copy
    assert "$(touch MARKER)" not in copy
    assert "PLAIN" not in copy and "SECRET" not in copy
    assert "='encrypted:xyz'" in copy
    assert 'DOTENV_PUBLIC_KEY="abc"' in copy


def test_ephemeral_mode_tests_decryption_with_the_vault_key(
    mock_vault_client: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ephemeral mapping is tested with the vault key, which is never written (#968).

    The check used to skip ephemeral mappings and record no result, so
    ``sync --ci --check-decryption`` passed a file no vault key decrypts.
    """
    vault_key = "c" * 64
    mock_vault_client.get_secret.return_value = SecretValue(name="test-key", value=vault_key)

    service_dir = tmp_path / "service"
    service_dir.mkdir()
    (service_dir / ".env.production").write_text(
        'DOTENV_PUBLIC_KEY="xyz"\nSECRET="encrypted:abc"\n'
    )
    monkeypatch.setenv("DOTENV_PRIVATE_KEY_STAGING", "stray-shell-key")
    dotenvx = DotenvxStandIn().install(monkeypatch)

    config = SyncConfig(
        mappings=[
            ServiceMapping(secret_name="test-key", folder_path=service_dir),
        ],
        ephemeral_keys=True,
    )

    engine = SyncEngine(
        config=config,
        vault_client=mock_vault_client,
        mode=SyncMode(check_decryption=True),  # Enable decryption test
    )
    result = engine.sync_all()

    assert result.services[0].action == SyncAction.EPHEMERAL
    assert result.services[0].decryption_result == DecryptionTestResult.PASSED
    (run,) = dotenvx.runs
    # dotenvx got the vault key, and only it, through its environment.
    assert run.keys is None
    assert {k: v for k, v in run.env.items() if k.startswith("DOTENV_PRIVATE_KEY")} == {
        "DOTENV_PRIVATE_KEY_PRODUCTION": vault_key
    }
    assert not (service_dir / ".env.keys").exists()


@pytest.mark.parametrize(
    ("vault_value", "runs"),
    [("c" * 64 + "," + "d" * 64, 0), ("not-a-key", 1)],
    ids=["key-ring", "no-usable-key"],
)
def test_ephemeral_mode_fails_a_vault_value_that_is_no_one_key(
    mock_vault_client: MagicMock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    vault_value: str,
    runs: int,
) -> None:
    """Two keys are no one key to test, and no key decrypts nothing: both fail."""
    mock_vault_client.get_secret.return_value = SecretValue(name="test-key", value=vault_value)
    service_dir = tmp_path / "service"
    service_dir.mkdir()
    (service_dir / ".env.production").write_text('DOTENV_PUBLIC_KEY="xyz"\nS="encrypted:abc"\n')
    dotenvx = DotenvxStandIn(returncode=1, stderr="[DECRYPTION_FAILED]").install(monkeypatch)
    engine = SyncEngine(
        config=SyncConfig(
            mappings=[ServiceMapping(secret_name="test-key", folder_path=service_dir)],
            ephemeral_keys=True,
        ),
        vault_client=mock_vault_client,
        mode=SyncMode(check_decryption=True),
    )

    result = engine.sync_all()

    assert result.services[0].decryption_result == DecryptionTestResult.FAILED
    assert len(dotenvx.runs) == runs
    assert all(not any(k.startswith("DOTENV_PRIVATE_KEY") for k in run.env) for run in dotenvx.runs)


def test_the_key_ring_warning_names_the_folder_not_the_secret(
    mock_vault_client: MagicMock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The warning for a vault value of two keys logs nothing read from the secret.

    It named the vault secret, which code scanning reports as sensitive data
    logged in clear text; the mapping's folder says which mapping it is.
    """
    keys = ["c" * 64, "d" * 64]
    mock_vault_client.get_secret.return_value = SecretValue(name="prod-key", value=",".join(keys))
    service_dir = tmp_path / "service"
    service_dir.mkdir()
    (service_dir / ".env.production").write_text('DOTENV_PUBLIC_KEY="xyz"\nS="encrypted:abc"\n')
    DotenvxStandIn().install(monkeypatch)
    engine = SyncEngine(
        config=SyncConfig(
            mappings=[ServiceMapping(secret_name="prod-key", folder_path=service_dir)],
            ephemeral_keys=True,
        ),
        vault_client=mock_vault_client,
        mode=SyncMode(check_decryption=True),
    )

    with caplog.at_level(logging.WARNING, logger="envdrift.sync.engine"):
        result = engine.sync_all()

    assert result.services[0].decryption_result == DecryptionTestResult.FAILED
    (warning,) = [r.getMessage() for r in caplog.records if "holds 2 keys" in r.getMessage()]
    assert f"the vault for {service_dir}" in warning
    assert "prod-key" not in warning
    assert not any(key in warning for key in keys)

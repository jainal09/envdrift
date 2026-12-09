"""sync --check-decryption tests one key, never a key ring of two (#938).

dotenvx splits a value on "," into a key ring and decrypts with any of its
keys, so a first value of two keys could pass a check meant for one of them.
These run the real dotenvx binary on a file it encrypted itself.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from tests.helpers import DOTENVX_KEY_PAIRS, dotenvx_only_in_a_virtual_environment
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.engine import SyncEngine, SyncMode
from envdrift.sync.result import DecryptionTestResult
from envdrift.vault.base import SecretValue

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
]

PRODUCTION = "DOTENV_PRIVATE_KEY_PRODUCTION"


def test_sync_check_decryption_runs_a_dotenvx_only_the_virtual_environment_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check found dotenvx in the virtual environment, but sync refused to start (#1100).

    The start-up check looked on PATH alone, while the check itself looks in envdrift's
    virtual environment first, where envdrift installs dotenvx. So sync said "dotenvx is
    not installed" and exited 1 for a key the check could test. Only the vault is a
    stand-in: the file is encrypted and decrypted by the real dotenvx.
    """
    key, public = DOTENVX_KEY_PAIRS[0]
    folder = tmp_path / "svc"
    folder.mkdir()
    env_file = folder / ".env.production"
    env_file.write_text(f'DOTENV_PUBLIC_KEY_PRODUCTION="{public}"\nSECRET=hello\n')
    (folder / ".env.keys").write_text(f"{PRODUCTION}={key}\n")
    encrypted = subprocess.run(
        [shutil.which("dotenvx") or "dotenvx", "encrypt", "-f", env_file.name],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    assert "SECRET=encrypted:" in env_file.read_text()
    (tmp_path / "envdrift.toml").write_text(
        '[vault]\nprovider = "aws"\n\n[vault.aws]\nregion = "us-east-1"\n\n'
        '[vault.sync]\n\n[[vault.sync.mappings]]\nsecret_name = "app-key"\n'
        'folder_path = "svc"\nenvironment = "production"\n'
    )
    vault = MagicMock()
    vault.get_secret.return_value = SecretValue(name="app-key", value=f"{PRODUCTION}={key}")
    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_a, **_k: vault)
    monkeypatch.chdir(tmp_path)
    for name, value in dotenvx_only_in_a_virtual_environment(tmp_path / "venv").items():
        monkeypatch.setenv(name, value)
    assert shutil.which("dotenvx") is None

    result = CliRunner().invoke(
        app,
        ["sync", "-c", "envdrift.toml", "--check-decryption", "--force", "--ci"],
        env={"COLUMNS": "250"},
    )

    out = " ".join(result.output.replace("│", " ").split())
    assert result.exit_code == 0, out
    assert "dotenvx is not installed" not in out
    assert "Decryption: PASSED" in out
    assert "Passed: 1" in out


def test_sync_decryption_check_does_not_pass_through_a_second_key_of_a_ring(
    tmp_path: Path,
) -> None:
    """A first value "K1,K2" hands dotenvx both keys, so K2 could pass a check of K1.

    The file is encrypted under K2. K1 alone fails the check and K2 alone
    passes it; the key ring of both must fail, not pass through K2. So must a
    quoted value whose first line is K1 and whose second line names K2: dotenvx
    reads it as K1 alone, but staged without its quotes it was two keys.
    """
    (k1, _), (k2, k2_public) = DOTENVX_KEY_PAIRS[0], DOTENVX_KEY_PAIRS[1]
    env_file = tmp_path / ".env.production"
    env_file.write_text(f'DOTENV_PUBLIC_KEY_PRODUCTION="{k2_public}"\nSECRET=hello\n')
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text(f"{PRODUCTION}={k2}\n")
    dotenvx = shutil.which("dotenvx") or "dotenvx"
    encrypted = subprocess.run(
        [dotenvx, "encrypt", "-f", env_file.name],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    mapping = ServiceMapping(secret_name="k", folder_path=tmp_path, environment="production")
    engine = SyncEngine(
        config=SyncConfig(mappings=[mapping]), vault_client=MagicMock(), mode=SyncMode()
    )

    verdicts = {}
    quoted_lines = f'"{k1}\nDOTENV_PRIVATE_KEY_STAGING={k2}"'
    cases = (("K1", k1), ("K2", k2), ("ring", f"{k1},{k2}"), ("quoted lines", quoted_lines))
    for label, held in cases:
        keys_file.write_text(f"{PRODUCTION}={held}\n")
        verdicts[label] = engine._test_decryption(mapping)

    assert verdicts == {
        "K1": DecryptionTestResult.FAILED,
        "K2": DecryptionTestResult.PASSED,
        "ring": DecryptionTestResult.FAILED,
        "quoted lines": DecryptionTestResult.FAILED,
    }


def test_sync_decryption_check_never_runs_a_command_a_value_holds(tmp_path: Path) -> None:
    """``dotenvx decrypt`` of a full copy ran each value as ``dotenvx run`` loads it (#1054).

    So a ``$(command)`` in an encrypted value ran on the machine of whoever ran
    ``sync --check-decryption``, and so did one in a value added in plaintext since.
    The check must still pass with the right key, and run neither.
    """
    key, public = DOTENVX_KEY_PAIRS[0]
    encrypted_marker = tmp_path / "ENCRYPTED_MARKER"
    plain_marker = tmp_path / "PLAIN_MARKER"
    folder = tmp_path / "svc"
    folder.mkdir()
    env_file = folder / ".env.production"
    env_file.write_text(
        f'DOTENV_PUBLIC_KEY_PRODUCTION="{public}"\nCMD=$(echo x > {encrypted_marker})\n'
    )
    (folder / ".env.keys").write_text(f"{PRODUCTION}={key}\n")
    dotenvx = shutil.which("dotenvx") or "dotenvx"
    encrypted = subprocess.run(
        [dotenvx, "encrypt", "-f", env_file.name, "-fk", ".env.keys"],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    assert "encrypted:" in env_file.read_text() and "echo x" not in env_file.read_text()
    with env_file.open("a") as file:
        file.write(f"LATER=$(echo x > {plain_marker})\n")
    before = env_file.read_bytes()
    mapping = ServiceMapping(secret_name="k", folder_path=folder, environment="production")
    engine = SyncEngine(
        config=SyncConfig(mappings=[mapping]), vault_client=MagicMock(), mode=SyncMode()
    )

    assert engine._test_decryption(mapping) == DecryptionTestResult.PASSED
    assert not encrypted_marker.exists()
    assert not plain_marker.exists()
    assert env_file.read_bytes() == before


@pytest.mark.parametrize(
    ("which_key", "verdict"),
    [(0, DecryptionTestResult.PASSED), (1, DecryptionTestResult.FAILED)],
    ids=["its-key-passes", "another-key-fails"],
)
def test_an_ephemeral_plain_env_mapping_is_tested_with_the_vault_key(
    tmp_path: Path, which_key: int, verdict: DecryptionTestResult
) -> None:
    """A plain ``.env`` names its key bare, yet the vault key decrypts it (#968, #1015).

    The check hands dotenvx the vault key as ``DOTENV_PRIVATE_KEY_PRODUCTION``, the name
    the mapping's environment gives it, while dotenvx encrypted this file under a bare
    ``DOTENV_PUBLIC_KEY``. dotenvx 2.x reads any ``DOTENV_PRIVATE_KEY*`` variable, so the
    file's own key passes, and a key from another pair fails.
    """
    key, public = DOTENVX_KEY_PAIRS[0]
    env_file = tmp_path / ".env"
    env_file.write_text(f'DOTENV_PUBLIC_KEY="{public}"\nSECRET=hello\n')
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text(f"DOTENV_PRIVATE_KEY={key}\n")
    dotenvx = shutil.which("dotenvx") or "dotenvx"
    encrypted = subprocess.run(
        [dotenvx, "encrypt", "-f", env_file.name],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    assert "SECRET=encrypted:" in env_file.read_text()
    keys_file.unlink()  # an ephemeral mapping keeps no keys file
    vault = MagicMock()
    vault.get_secret.return_value = SecretValue(
        name="k", value=f"{PRODUCTION}={DOTENVX_KEY_PAIRS[which_key][0]}"
    )
    mapping = ServiceMapping(secret_name="k", folder_path=tmp_path, environment="production")
    engine = SyncEngine(
        config=SyncConfig(mappings=[mapping], ephemeral_keys=True),
        vault_client=vault,
        mode=SyncMode(check_decryption=True),
    )

    (service,) = engine.sync_all().services

    assert service.decryption_result == verdict
    assert not keys_file.exists()

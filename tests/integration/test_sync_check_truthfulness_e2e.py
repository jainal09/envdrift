"""sync's checks pass only when they really checked (user story #1039), end to end.

So do the ``lock`` and ``vault-push`` steps a check depends on: a plain ``.env``
mapping's key is pushed and verified (#1015). Each test drives the real
``envdrift`` CLI as a subprocess against the live
HashiCorp Vault container (``tests/docker-compose.test.yml``), with the real
dotenvx binary where a file is encrypted or decrypted. Every vault path lives
under a unique per-test prefix and is deleted afterwards.
"""

from __future__ import annotations

import contextlib
import importlib.util
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Generator
from dataclasses import dataclass
from pathlib import Path
from textwrap import dedent
from typing import Any

import pytest
from tests.helpers import DOTENVX_KEY_PAIRS, dotenvx_only_in_a_virtual_environment
from tests.integration.conftest import VAULT_ROOT_TOKEN

pytestmark = [
    pytest.mark.integration,
    pytest.mark.vault,
    pytest.mark.skipif(importlib.util.find_spec("hvac") is None, reason="hvac not installed"),
]

needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="dotenvx binary not installed"
)

PRODUCTION = "DOTENV_PRIVATE_KEY_PRODUCTION"


def _encrypt(folder: Path, pair: int, content: str) -> Path:
    """Encrypt ``folder/.env.production`` with the real dotenvx, under key pair ``pair``.

    The header is seeded with the pair's public key, so dotenvx encrypts with that
    key instead of creating a new one; ``folder/.env.keys`` holds its private key.
    """
    private, public = DOTENVX_KEY_PAIRS[pair]
    env_file = folder / ".env.production"
    env_file.write_text(f'DOTENV_PUBLIC_KEY_PRODUCTION="{public}"\n{content}', encoding="utf-8")
    (folder / ".env.keys").write_text(f"{PRODUCTION}={private}\n", encoding="utf-8")
    result = subprocess.run(
        [shutil.which("dotenvx") or "dotenvx", "encrypt", "-f", env_file.name, "-fk", ".env.keys"],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "encrypted:" in env_file.read_text(encoding="utf-8")
    return env_file


@dataclass
class _Project:
    """A project with one ``svc`` mapping whose secret lives at ``secret`` in the vault."""

    root: Path
    secret: str
    vault: Any
    env: dict[str, str]

    @property
    def svc(self) -> Path:
        return self.root / "svc"

    def store(self, value: str) -> None:
        self.vault.secrets.kv.v2.create_or_update_secret(
            path=self.secret, secret={"value": value}, mount_point="secret"
        )

    def run(self, *args: str) -> tuple[int, str]:
        """Run the real CLI in the project; return its exit code and its output as words."""
        result = subprocess.run(
            [sys.executable, "-m", "envdrift", *args],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        output = (result.stdout + result.stderr).replace("│", " ")
        return result.returncode, " ".join(output.split())


@pytest.fixture
def project(
    tmp_path: Path, vault_client, vault_endpoint: str, integration_pythonpath: str
) -> Generator[_Project, None, None]:
    secret = f"test/g4-truth-{uuid.uuid4().hex[:12]}/app-key"
    root = tmp_path / "project"
    (root / "svc").mkdir(parents=True)
    (root / "envdrift.toml").write_text(
        dedent(
            f"""\
            [encryption]
            backend = "dotenvx"

            [vault]
            provider = "hashicorp"

            [vault.hashicorp]
            url = "{vault_endpoint}"

            [[vault.sync.mappings]]
            secret_name = "{secret}"
            folder_path = "svc"
            environment = "production"
            """
        ),
        encoding="utf-8",
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_")}
    env.update(PYTHONPATH=integration_pythonpath, VAULT_ADDR=vault_endpoint)
    env.update(VAULT_TOKEN=VAULT_ROOT_TOKEN, NO_COLOR="1")
    env.pop("FORCE_COLOR", None)
    yield _Project(root=root, secret=secret, vault=vault_client, env=env)
    with contextlib.suppress(Exception):
        vault_client.secrets.kv.v2.delete_metadata_and_all_versions(
            path=secret, mount_point="secret"
        )


# --- #944 -------------------------------------------------------------------------------


def test_sync_ci_fails_when_the_local_key_differs_and_was_not_updated(project: _Project) -> None:
    """After a key rotation in the vault, a runner holding the old key must fail, not pass."""
    (vault_key, _), (stale_key, _) = DOTENVX_KEY_PAIRS[0], DOTENVX_KEY_PAIRS[1]
    project.store(f"{PRODUCTION}={vault_key}")
    (project.svc / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")
    keys_file = project.svc / ".env.keys"
    keys_file.write_text(f"{PRODUCTION}={stale_key}\n", encoding="utf-8")

    code, out = project.run("sync", "--ci")

    assert code == 1, out
    assert "Local value differs from vault and was not updated" in out
    assert "Sync completed with errors" in out
    assert "All services synced successfully" not in out
    assert keys_file.read_text(encoding="utf-8") == f"{PRODUCTION}={stale_key}\n"

    code, out = project.run("sync", "--ci", "--force")

    assert code == 0, out
    assert "All services synced successfully" in out
    assert f"{PRODUCTION}={vault_key}" in keys_file.read_text(encoding="utf-8")


def test_sync_ci_fails_when_schema_validation_fails(project: _Project) -> None:
    """``Schema: invalid`` must fail ``--ci``, as ``validate --ci`` fails the same file."""
    vault_key, _ = DOTENVX_KEY_PAIRS[0]
    project.store(f"{PRODUCTION}={vault_key}")
    (project.svc / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")
    (project.svc / "g4_e2e_settings.py").write_text(
        "from pydantic_settings import BaseSettings\n\n"
        "class Settings(BaseSettings):\n    REQUIRED_VAR: str\n",
        encoding="utf-8",
    )
    schema = ["--schema", "g4_e2e_settings:Settings", "--service-dir", "svc"]

    code, out = project.run("validate", "svc/.env.production", *schema, "--ci")
    assert code == 1, out

    code, out = project.run("sync", "--force", "--ci", "--validate-schema", *schema)

    assert code == 1, out
    assert "Schema: invalid" in out
    assert "Invalid: 1" in out
    assert "Sync completed with errors" in out
    assert "All services synced successfully" not in out

    (project.svc / ".env.production").write_text("REQUIRED_VAR=set\n", encoding="utf-8")

    code, out = project.run("sync", "--force", "--ci", "--validate-schema", *schema)

    assert code == 0, out
    assert "Schema: valid" in out
    assert "All services synced successfully" in out


# --- #958 -------------------------------------------------------------------------------


def test_sync_validate_schema_without_a_schema_is_refused(project: _Project) -> None:
    """Without --schema nothing is validated, and each mapping used to read "Schema: valid"."""
    vault_key, _ = DOTENVX_KEY_PAIRS[0]
    project.store(f"{PRODUCTION}={vault_key}")
    (project.svc / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")

    code, out = project.run("sync", "--force", "--ci", "--validate-schema")

    assert code == 1, out
    assert "--validate-schema requires --schema" in out
    assert "Schema: valid" not in out
    assert not (project.svc / ".env.keys").exists()


def test_sync_reports_a_mapping_without_an_env_file_as_not_validated(project: _Project) -> None:
    """A mapping whose env file is not created yet is a benign skip, but it is not valid."""
    vault_key, _ = DOTENVX_KEY_PAIRS[0]
    project.store(f"{PRODUCTION}={vault_key}")
    (project.svc / "g4_e2e_unchecked.py").write_text(
        "from pydantic_settings import BaseSettings\n\n"
        "class Settings(BaseSettings):\n    REQUIRED_VAR: str\n",
        encoding="utf-8",
    )
    schema = ["--schema", "g4_e2e_unchecked:Settings", "--service-dir", "svc"]

    code, out = project.run("sync", "--force", "--ci", "--validate-schema", *schema)

    assert code == 0, out
    assert "Schema: valid" not in out
    assert "Schema: not validated (no env file found)" in out
    assert "Not validated: 1" in out


# --- #1024 ------------------------------------------------------------------------------


@needs_dotenvx
def test_sync_check_decryption_skips_a_plaintext_file_whose_comment_says_encrypted(
    project: _Project,
) -> None:
    """Nothing was decrypted, so the vault key was never tested: skipped, not PASSED."""
    vault_key, _ = DOTENVX_KEY_PAIRS[0]
    project.store(f"{PRODUCTION}={vault_key}")
    (project.svc / ".env.production").write_text(
        "# note: values here are not encrypted: local dev only\nAPI_TOKEN=value\n",
        encoding="utf-8",
    )

    code, out = project.run("sync", "--check-decryption", "--force", "--ci")

    assert code == 0, out
    assert "Decryption: PASSED" not in out
    assert "Decryption: skipped (no encrypted file)" in out
    assert "Passed: 0" in out

    # The control: a value that really is ciphertext is decrypted, and passes.
    _encrypt(project.svc, 0, "API_TOKEN=value\n")

    code, out = project.run("sync", "--check-decryption", "--force", "--ci")

    assert code == 0, out
    assert "Decryption: PASSED" in out


# --- #1100 ------------------------------------------------------------------------------


@needs_dotenvx
def test_sync_check_decryption_runs_a_dotenvx_only_the_virtual_environment_holds(
    project: _Project, tmp_path: Path
) -> None:
    """sync refused with "dotenvx is not installed" although the check would find it.

    envdrift's installer puts dotenvx in envdrift's virtual environment, which the check
    looks in first, but the start-up check read PATH alone.
    """
    vault_key, _ = DOTENVX_KEY_PAIRS[0]
    project.store(f"{PRODUCTION}={vault_key}")
    _encrypt(project.svc, 0, "API_TOKEN=value\n")
    project.env.update(dotenvx_only_in_a_virtual_environment(tmp_path / "venv"))

    code, out = project.run("sync", "--check-decryption", "--force", "--ci")

    assert code == 0, out
    assert "dotenvx is not installed" not in out
    assert "Decryption: PASSED" in out
    assert "Passed: 1" in out


# --- #1054 ------------------------------------------------------------------------------


@needs_dotenvx
def test_sync_check_decryption_never_runs_a_command_an_encrypted_value_holds(
    project: _Project,
) -> None:
    """The #1054 repro: the check ran ``$(touch MARKER)`` and reported Passed."""
    vault_key, _ = DOTENVX_KEY_PAIRS[0]
    project.store(f"{PRODUCTION}={vault_key}")
    marker = project.root / "MARKER"
    _encrypt(project.svc, 0, f"PLAIN=$(echo x > {marker})\n")
    assert not marker.exists()

    code, out = project.run("sync", "--verify", "--check-decryption", "--ci")

    assert code == 0, out
    assert "Decryption: PASSED" in out
    assert "Passed: 1" in out
    assert not marker.exists()


# --- #968 -------------------------------------------------------------------------------


@needs_dotenvx
def test_sync_check_decryption_tests_an_ephemeral_mapping_with_the_vault_key(
    project: _Project,
) -> None:
    """An ephemeral mapping was never tested, so a file no vault key decrypts passed --ci."""
    config = project.root / "envdrift.toml"
    config.write_text(config.read_text(encoding="utf-8") + "ephemeral_keys = true\n")
    (vault_key, _), (other_key, _) = DOTENVX_KEY_PAIRS[0], DOTENVX_KEY_PAIRS[1]
    _encrypt(project.svc, 1, "API_TOKEN=value\n")
    (project.svc / ".env.keys").unlink()
    project.store(f"{PRODUCTION}={vault_key}")

    code, out = project.run("sync", "--ci", "--check-decryption")

    assert code == 1, out
    assert "ephemeral (key not stored locally)" in out
    assert "Decryption: FAILED" in out
    assert "Failed: 1" in out
    assert "All services synced successfully" not in out
    assert not (project.svc / ".env.keys").exists()

    project.store(f"{PRODUCTION}={other_key}")

    code, out = project.run("sync", "--ci", "--check-decryption")

    assert code == 0, out
    assert "Decryption: PASSED" in out
    assert "Passed: 1" in out
    assert not (project.svc / ".env.keys").exists()


# --- #1015 ------------------------------------------------------------------------------


@needs_dotenvx
def test_a_plain_env_mapping_is_locked_pushed_verified_and_pulled(project: _Project) -> None:
    """The #1015 repro: the key of a plain ``.env`` was never pushed, so nothing verified."""
    secret = "plain-env-" + "value"
    env_file = project.svc / ".env"
    env_file.write_text(f"API_TOKEN={secret}\n", encoding="utf-8")

    code, out = project.run("lock", "--force")
    assert code == 0, out
    keys_text = (project.svc / ".env.keys").read_text(encoding="utf-8")
    assert f"\n{PRODUCTION}=" in keys_text
    assert "\nDOTENV_PRIVATE_KEY=" not in keys_text
    assert "DOTENV_PUBLIC_KEY_PRODUCTION=" in env_file.read_text(encoding="utf-8")

    code, out = project.run("vault-push", "--all", "--skip-encrypt", "--force")
    assert code == 0, out
    stored = project.vault.secrets.kv.v2.read_secret_version(
        path=project.secret, mount_point="secret", raise_on_deleted_version=True
    )["data"]["data"]["value"]
    assert stored.startswith(f"{PRODUCTION}=")

    code, out = project.run("lock", "--verify-vault", "--check")
    assert code == 0, out
    assert "keys match vault" in out

    code, out = project.run(
        "decrypt", "svc/.env", "--verify-vault", "-p", "hashicorp", "--secret", project.secret
    )
    assert code == 0, out
    assert "keys are in sync" in out

    # A fresh checkout: no local key. pull fetches the pushed key and decrypts.
    (project.svc / ".env.keys").unlink()
    code, out = project.run("pull", "--force")
    assert code == 0, out
    assert f"API_TOKEN={secret}" in env_file.read_text(encoding="utf-8")


@needs_dotenvx
def test_lock_gives_an_older_plain_env_key_its_environment_name(project: _Project) -> None:
    """A folder locked before #1015 holds the bare key dotenvx wrote: lock renames it."""
    env_file = project.svc / ".env"
    env_file.write_text("API_TOKEN=value\n", encoding="utf-8")
    dotenvx = shutil.which("dotenvx") or "dotenvx"
    encrypted = subprocess.run(
        [dotenvx, "encrypt", "-f", ".env", "-fk", ".env.keys"],
        cwd=project.svc,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    keys_file = project.svc / ".env.keys"
    assert "\nDOTENV_PRIVATE_KEY=" in keys_file.read_text(encoding="utf-8")

    code, out = project.run("vault-push", "--all", "--skip-encrypt", "--force")
    assert code == 1, out  # the bare key is no key for the mapping environment yet

    code, out = project.run("lock", "--force")
    assert code == 0, out
    keys_text = keys_file.read_text(encoding="utf-8")
    assert "\nDOTENV_PRIVATE_KEY=" not in keys_text
    assert keys_text.count(f"\n{PRODUCTION}=") == 1

    code, out = project.run("vault-push", "--all", "--skip-encrypt", "--force")
    assert code == 0, out
    code, out = project.run("lock", "--verify-vault", "--check")
    assert code == 0, out

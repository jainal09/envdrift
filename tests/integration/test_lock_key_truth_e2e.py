"""End-to-end regression tests for user story #1038: lock tells the truth about its keys.

``envdrift lock`` must encrypt only with the key the vault holds and report exactly what
it did. These tests drive the real ``envdrift`` CLI as a subprocess with the real
``dotenvx`` binary against the live HashiCorp Vault container
(``tests/docker-compose.test.yml``). Every vault path is namespaced under a unique
per-test prefix and deleted afterwards. A file's key is proven by decrypting a copy of
it, alone in a fresh directory, with only the vault key in the environment.
"""

from __future__ import annotations

import contextlib
import importlib.util
import os
import secrets
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from tests.integration.conftest import VAULT_ROOT_TOKEN

from envdrift.integrations.dotenvx_keys import private_key_scalar

if TYPE_CHECKING:
    from collections.abc import Generator

HVAC_AVAILABLE = importlib.util.find_spec("hvac") is not None

pytestmark = [
    pytest.mark.integration,
    pytest.mark.vault,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(
        not HVAC_AVAILABLE,
        reason="hvac not installed - install with: pip install envdrift[hashicorp]",
    ),
]

KEY_NAME = "DOTENV_PRIVATE_KEY_PRODUCTION"


def _config_toml(secret_name: str, vault_url: str, sync_section: str = "") -> str:
    """envdrift.toml with one dotenvx mapping of ``svc/.env.production`` to ``secret_name``."""
    return f"""\
[encryption]
backend = "dotenvx"

[vault]
provider = "hashicorp"

[vault.hashicorp]
url = "{vault_url}"

[vault.sync]
{sync_section}

[[vault.sync.mappings]]
secret_name = "{secret_name}"
folder_path = "svc"
environment = "production"
"""


def _child_env(vault_endpoint: str, integration_pythonpath: str) -> dict[str, str]:
    """The CLI's environment: vault auth on, no stray dotenvx key from the parent shell."""
    env = os.environ.copy()
    env["PYTHONPATH"] = integration_pythonpath
    env["VAULT_ADDR"] = vault_endpoint
    env["VAULT_TOKEN"] = VAULT_ROOT_TOKEN
    for name in [name for name in env if name.startswith("DOTENV_PRIVATE_KEY")]:
        env.pop(name)
    env.pop("DOTENV_KEY", None)
    return env


def _run(
    envdrift_cmd: list[str],
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    answers: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the real CLI in ``cwd``, typing ``answers`` at its prompts."""
    return subprocess.run(
        [*envdrift_cmd, *args],
        cwd=cwd,
        env=env,
        input=answers,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _norm(result: subprocess.CompletedProcess[str]) -> str:
    """Rich output with its soft wraps collapsed, for width-independent asserts."""
    return " ".join((result.stdout + result.stderr).split())


def _new_key() -> str:
    """A fresh dotenvx private key: 64 hex digits that are a valid secp256k1 scalar."""
    while True:
        key = secrets.token_hex(32)
        if private_key_scalar(key) is not None:
            return key


def _store(vault_client, path: str, key: str) -> None:
    vault_client.secrets.kv.v2.create_or_update_secret(
        path=path, secret={"value": f"{KEY_NAME}={key}"}, mount_point="secret"
    )


def _decrypts_with(env_file: Path, key: str, name: str, tmp_path: Path) -> str | None:
    """The value of ``name`` a copy of ``env_file`` decrypts to with only ``key``, else None."""
    alone = tmp_path / f"decrypt-{uuid.uuid4().hex[:8]}"
    alone.mkdir()
    shutil.copy2(env_file, alone / env_file.name)
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_")}
    env[KEY_NAME] = key
    result = subprocess.run(
        ["dotenvx", "get", name, "-f", env_file.name],
        cwd=alone,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    value = result.stdout.strip()
    if result.returncode != 0 or not value or value.startswith("encrypted:"):
        return None
    return value


@pytest.fixture
def vault_prefix(vault_client) -> Generator[str, None, None]:
    """A unique KV v2 path prefix for one test; everything under it is deleted after."""
    prefix = f"test/lock-key-truth-{uuid.uuid4().hex[:12]}"
    yield prefix
    keys: list[str] = []
    with contextlib.suppress(Exception):
        listed = vault_client.secrets.kv.v2.list_secrets(path=prefix, mount_point="secret")
        keys = listed.get("data", {}).get("keys", [])
    for key in keys:
        with contextlib.suppress(Exception):
            vault_client.secrets.kv.v2.delete_metadata_and_all_versions(
                path=f"{prefix}/{key}", mount_point="secret"
            )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """An empty project with its ``svc`` service folder."""
    root = tmp_path / "project"
    (root / "svc").mkdir(parents=True)
    return root


class TestQuotedEphemeralKeys:
    """#945: ``ephemeral_keys = "false"`` is a config error, never ephemeral mode."""

    @pytest.mark.parametrize(
        "command", [["sync", "--force"], ["lock", "--sync-keys", "--force"]], ids=["sync", "lock"]
    )
    def test_quoted_false_is_refused_before_anything_runs(
        self,
        command: list[str],
        project: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        """The string was truthy: sync stored no key and lock minted one the vault lacks."""
        secret = f"{vault_prefix}/svc-key"
        _store(vault_client, secret, _new_key())
        (project / "envdrift.toml").write_text(
            _config_toml(secret, vault_endpoint, 'ephemeral_keys = "false"'), encoding="utf-8"
        )
        env_file = project / "svc" / ".env.production"
        env_file.write_text("API_TOKEN=plain-secret\n", encoding="utf-8")
        before = env_file.read_bytes()

        result = _run(
            envdrift_cmd, command, project, _child_env(vault_endpoint, integration_pythonpath)
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert "[vault.sync] ephemeral_keys must be a boolean (true or false), got 'false'" in out
        assert "Traceback" not in out
        assert "All services synced successfully" not in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before
        assert not (project / "svc" / ".env.keys").exists()

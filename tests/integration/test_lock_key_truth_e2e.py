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
from tests.helpers import native_path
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


class TestDeclinedKeyUpdate:
    """#959: a declined vault key update stops ``lock --sync-keys`` before it encrypts."""

    def _project_with_local_key(
        self, project: Path, vault_client, secret: str, vault_url: str
    ) -> tuple[str, str]:
        """The vault holds K1; ``svc/.env.keys`` holds another key, K0. Returns (K0, K1)."""
        local_key, vault_key = _new_key(), _new_key()
        _store(vault_client, secret, vault_key)
        (project / "envdrift.toml").write_text(_config_toml(secret, vault_url), encoding="utf-8")
        (project / "svc" / ".env.production").write_text(
            "API_TOKEN=plain-secret\n", encoding="utf-8"
        )
        (project / "svc" / ".env.keys").write_text(f"{KEY_NAME}={local_key}\n", encoding="utf-8")
        return local_key, vault_key

    def test_declined_update_encrypts_nothing(
        self,
        project: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        """Lock used to encrypt with the local key the user kept: exit 0, "Lock complete!"."""
        secret = f"{vault_prefix}/svc-key"
        self._project_with_local_key(project, vault_client, secret, vault_endpoint)
        env_file = project / "svc" / ".env.production"
        keys_file = project / "svc" / ".env.keys"
        env_before, keys_before = env_file.read_bytes(), keys_file.read_bytes()

        result = _run(
            envdrift_cmd,
            ["lock", "--sync-keys"],
            project,
            _child_env(vault_endpoint, integration_pythonpath),
            answers="n\ny\n",
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"The vault key update was declined for svc ({secret})" in out
        assert "so nothing was encrypted" in out
        assert "1 update(s) declined: the local key was kept" in out
        assert "All services synced successfully" not in out
        assert "Encrypting environment files" not in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == env_before
        assert keys_file.read_bytes() == keys_before

    def test_accepted_update_encrypts_with_the_vault_key(
        self,
        project: Path,
        tmp_path: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        secret = f"{vault_prefix}/svc-key"
        local_key, vault_key = self._project_with_local_key(
            project, vault_client, secret, vault_endpoint
        )

        result = _run(
            envdrift_cmd,
            ["lock", "--sync-keys"],
            project,
            _child_env(vault_endpoint, integration_pythonpath),
            answers="y\ny\n",
        )

        out = _norm(result)
        assert result.returncode == 0, out
        assert "Lock complete" in out
        env_file = project / "svc" / ".env.production"
        assert _decrypts_with(env_file, vault_key, "API_TOKEN", tmp_path) == "plain-secret"
        assert _decrypts_with(env_file, local_key, "API_TOKEN", tmp_path) is None


class TestEphemeralLock:
    """#966: with ``ephemeral_keys = true``, lock encrypts with the vault key it fetched."""

    def _ephemeral_project(self, project: Path, vault_client, secret: str, vault_url: str) -> str:
        """The vault holds a key; ``svc`` has no keys file and a plaintext env file."""
        vault_key = _new_key()
        _store(vault_client, secret, vault_key)
        (project / "envdrift.toml").write_text(
            _config_toml(secret, vault_url, "ephemeral_keys = true"), encoding="utf-8"
        )
        (project / "svc" / ".env.production").write_text(
            "API_TOKEN=plain-secret\n", encoding="utf-8"
        )
        return vault_key

    @pytest.mark.parametrize(
        ("args", "answers"),
        [(["--force"], None), ([], "y\n")],
        ids=["force", "interactive"],
    )
    def test_plaintext_file_is_encrypted_with_the_vault_key(
        self,
        args: list[str],
        answers: str | None,
        project: Path,
        tmp_path: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        """dotenvx used to find no key and create one, saved to .env.keys, that no one else had."""
        secret = f"{vault_prefix}/svc-key"
        vault_key = self._ephemeral_project(project, vault_client, secret, vault_endpoint)

        result = _run(
            envdrift_cmd,
            ["lock", "--sync-keys", *args],
            project,
            _child_env(vault_endpoint, integration_pythonpath),
            answers=answers,
        )

        out = _norm(result)
        assert result.returncode == 0, out
        assert "ephemeral (key not stored locally)" in out
        assert "will generate new key" not in out
        assert "Lock complete" in out
        env_file = project / "svc" / ".env.production"
        assert "encrypted:" in env_file.read_text(encoding="utf-8")
        assert _decrypts_with(env_file, vault_key, "API_TOKEN", tmp_path) == "plain-secret"
        assert not (project / "svc" / ".env.keys").exists()

    def test_vault_value_that_is_no_dotenvx_key_encrypts_nothing(
        self,
        project: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        """64 hex digits above the curve order: dotenvx cannot encrypt with it."""
        secret = f"{vault_prefix}/svc-key"
        self._ephemeral_project(project, vault_client, secret, vault_endpoint)
        _store(vault_client, secret, "f" * 64)
        env_file = project / "svc" / ".env.production"
        before = env_file.read_bytes()

        result = _run(
            envdrift_cmd,
            ["lock", "--sync-keys", "--force"],
            project,
            _child_env(vault_endpoint, integration_pythonpath),
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"the vault key of {secret} is not a valid dotenvx key" in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before
        assert not (project / "svc" / ".env.keys").exists()


def _encrypt_under(env_file: Path, key: str) -> None:
    """Encrypt ``env_file`` with ``key`` using the real dotenvx, leaving no keys file."""
    from envdrift.integrations.dotenvx_keys import public_key_for, seed_public_key

    keys_file = env_file.parent / ".env.keys"
    text = env_file.read_text(encoding="utf-8")
    env_file.write_text(
        seed_public_key(text, env_file, keys_file, public_key_for(key)), encoding="utf-8"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_")}
    result = subprocess.run(
        ["dotenvx", "encrypt", "-f", env_file.name, "-fk", keys_file.name],
        cwd=env_file.parent,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "encrypted:" in env_file.read_text(encoding="utf-8")
    assert not keys_file.exists()


class TestEncryptedUnderAnotherKey:
    """#967: lock never reports a file as locked while its key is not the one held for it."""

    def _ephemeral_file_under(
        self, project: Path, vault_client, secret: str, vault_url: str, file_key: str | None
    ) -> tuple[Path, str]:
        """An ephemeral mapping whose file is encrypted with ``file_key`` (the vault key if None)."""
        vault_key = _new_key()
        _store(vault_client, secret, vault_key)
        (project / "envdrift.toml").write_text(
            _config_toml(secret, vault_url, "ephemeral_keys = true"), encoding="utf-8"
        )
        env_file = project / "svc" / ".env.production"
        env_file.write_text("API_TOKEN=plain-secret\n", encoding="utf-8")
        _encrypt_under(env_file, file_key or vault_key)
        return env_file, vault_key

    @pytest.mark.parametrize("mode", ["--force", "--check"])
    def test_ephemeral_file_under_another_key_is_an_error(
        self,
        mode: str,
        project: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        """No keys file to compare with: lock said "already encrypted" and "Lock complete!"."""
        secret = f"{vault_prefix}/svc-key"
        env_file, _ = self._ephemeral_file_under(
            project, vault_client, secret, vault_endpoint, file_key=_new_key()
        )
        before = env_file.read_bytes()

        result = _run(
            envdrift_cmd,
            ["lock", "--sync-keys", mode],
            project,
            _child_env(vault_endpoint, integration_pythonpath),
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert (
            "the file is encrypted with another public key than the one of "
            f"{KEY_NAME} (the vault key, kept off disk by ephemeral_keys)"
        ) in out
        assert "skipped (already encrypted)" not in out
        assert "Lock complete" not in out
        assert "Check complete" not in out
        assert env_file.read_bytes() == before
        assert not (project / "svc" / ".env.keys").exists()

    def test_ephemeral_file_under_the_vault_key_is_already_encrypted(
        self,
        project: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        secret = f"{vault_prefix}/svc-key"
        env_file, _ = self._ephemeral_file_under(
            project, vault_client, secret, vault_endpoint, file_key=None
        )
        before = env_file.read_bytes()

        result = _run(
            envdrift_cmd,
            ["lock", "--sync-keys", "--force"],
            project,
            _child_env(vault_endpoint, integration_pythonpath),
        )

        out = _norm(result)
        assert result.returncode == 0, out
        assert f"{native_path('svc/.env.production')} - skipped (already encrypted)" in out
        assert env_file.read_bytes() == before

    def test_accepted_update_does_not_bless_the_file_left_under_the_old_key(
        self,
        project: Path,
        tmp_path: Path,
        vault_endpoint: str,
        vault_client,
        vault_prefix: str,
        integration_pythonpath: str,
        envdrift_cmd: list[str],
    ) -> None:
        """The flow #967 reports: K0 is replaced by the vault's K1; the file is still K0's."""
        secret = f"{vault_prefix}/svc-key"
        local_key, vault_key = _new_key(), _new_key()
        _store(vault_client, secret, vault_key)
        (project / "envdrift.toml").write_text(
            _config_toml(secret, vault_endpoint), encoding="utf-8"
        )
        env_file = project / "svc" / ".env.production"
        env_file.write_text("API_TOKEN=plain-secret\n", encoding="utf-8")
        _encrypt_under(env_file, local_key)
        (project / "svc" / ".env.keys").write_text(f"{KEY_NAME}={local_key}\n", encoding="utf-8")
        before = env_file.read_bytes()
        env = _child_env(vault_endpoint, integration_pythonpath)

        result = _run(envdrift_cmd, ["lock", "--sync-keys"], project, env, answers="y\ny\n")
        check = _run(envdrift_cmd, ["lock", "--verify-vault", "--check"], project, env)

        out = _norm(result)
        assert result.returncode == 1, out
        assert "encrypted with another public key" in out
        assert "skipped (already encrypted)" not in out
        assert "Lock complete" not in out
        assert env_file.read_bytes() == before
        # The replaced key is kept in the backup, so the file can still be decrypted.
        backups = list((project / "svc").glob(".env.keys.backup.*"))
        assert len(backups) == 1
        assert local_key in backups[0].read_text(encoding="utf-8")
        assert _decrypts_with(env_file, local_key, "API_TOKEN", tmp_path) == "plain-secret"
        assert check.returncode == 1, _norm(check)
        assert "encrypted with another public key" in _norm(check)

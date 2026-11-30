"""Fixtures and helpers that the unit and the integration tests of ``lock`` share.

These tests run the real ``lock`` CLI through ``CliRunner`` in this process, with an
in-memory stand-in for the vault. The ones that need the real dotenvx binary are in
``tests/integration``, whose CI job installs it, and the rest are in ``tests/unit``. A
test module imports each fixture it uses by name, and the fixtures that fixture uses.
Each is declared under its own ``name``, so a test parameter never shadows the import.
"""

from __future__ import annotations

import re
import secrets
import subprocess
from pathlib import Path
from textwrap import dedent

import pytest

from envdrift.encryption import EncryptionProvider
from envdrift.integrations.dotenvx_keys import private_key_scalar
from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.vault.base import SecretNotFoundError, SecretValue
from tests.helpers import DummyEncryptionBackend

KEY_NAME = "DOTENV_PRIVATE_KEY_PRODUCTION"
# The vault key named as lock names it in an error about an ephemeral mapping's file.
VAULT_KEY = f"{KEY_NAME} (the vault key, kept off disk by ephemeral_keys)"
# With FORCE_COLOR set, Rich puts style codes inside the phrases the tests assert.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _flat(output: str) -> str:
    """``output`` without style codes, its whitespace collapsed: Rich wraps at CI's width."""
    return " ".join(_ANSI_RE.sub("", output).split())


def _squeezed(text: str) -> str:
    """``text`` without style codes or whitespace, so a tmp path Rich folded reads whole."""
    return "".join(_ANSI_RE.sub("", text).split())


def _new_key() -> str:
    while True:
        key = secrets.token_hex(32)
        if private_key_scalar(key) is not None:
            return key


class _Vault:
    """An in-memory vault holding ``stored`` secrets by name."""

    def __init__(self, stored: dict[str, str]) -> None:
        self.stored = stored

    def ensure_authenticated(self) -> None:
        return None

    def get_secret(self, name: str) -> SecretValue:
        if name not in self.stored:
            raise SecretNotFoundError(name)
        return SecretValue(name=name, value=self.stored[name])


@pytest.fixture(name="lock_project")
def lock_project_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point ``lock`` at one mapping of ``svc`` and the in-memory vault it is given."""

    def _use(vault: _Vault, *, ephemeral: bool = False, env_file: str | None = None) -> Path:
        (tmp_path / "svc").mkdir(exist_ok=True)
        config = SyncConfig(
            mappings=[
                ServiceMapping(
                    secret_name="svc-key",
                    folder_path=tmp_path / "svc",
                    environment="production",
                    env_file=Path(env_file) if env_file else None,
                )
            ],
            ephemeral_keys=ephemeral,
            max_workers=1,
        )
        monkeypatch.setattr(
            "envdrift.cli_commands.sync.load_sync_config_and_client",
            lambda **_: (config, vault, "hashicorp", "http://vault", None, None),
        )
        monkeypatch.setattr(
            "envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: []
        )
        monkeypatch.chdir(tmp_path)
        return tmp_path / "svc"

    return _use


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603, B607
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
        + ["-c", "commit.gpgsign=false", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture(name="repo")
def repo_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A git repo whose ``svc`` mapping holds a plaintext file and the key dotenvx wrote."""
    assert _git(tmp_path, "init", "-q").returncode == 0
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")
    (tmp_path / "svc" / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "ab" * 32 + "\n", encoding="utf-8"
    )
    config = SyncConfig(
        mappings=[ServiceMapping(secret_name="svc-key", folder_path=Path("svc"))],
        max_workers=1,
    )
    monkeypatch.setattr(
        "envdrift.cli_commands.sync.load_sync_config_and_client",
        lambda **_: (config, object(), "azure", "https://vault", None, None),
    )
    monkeypatch.setattr(
        "envdrift.cli_commands.encryption_helpers.resolve_encryption_backend",
        lambda _config_file: (DummyEncryptionBackend(), EncryptionProvider.DOTENVX, None),
    )
    monkeypatch.setattr("envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: [])
    monkeypatch.chdir(tmp_path)
    return tmp_path


PARTIAL_CONFIG = """\
[partial_encryption]
enabled = true

[[partial_encryption.environments]]
name = "production"
clear_file = "partial/.env.production.clear"
secret_file = "partial/.env.production.secret"
combined_file = "partial/.env.production"
"""


@pytest.fixture(name="partial_repo")
def partial_repo_fixture(repo: Path) -> Path:
    """``repo`` plus a partial-encryption environment in ``partial``, which holds no key."""
    (repo / "envdrift.toml").write_text(PARTIAL_CONFIG, encoding="utf-8")
    (repo / "partial").mkdir()
    (repo / "partial" / ".env.production.clear").write_text("PUBLIC_URL=x\n", encoding="utf-8")
    (repo / "partial" / ".env.production.secret").write_text("DB_PASSWORD=p\n", encoding="utf-8")
    return repo


# A custom env_file and its keys file, with the names dotenvx gives them for ``custom.env``.
ENV_BEFORE = b'DOTENV_PUBLIC_KEY_CUSTOMDEVELOPMENT="02ab"\n\n# custom.env\nA=encrypted:x\n'
KEYS_BEFORE = b"# custom.env\nDOTENV_PRIVATE_KEY_CUSTOMDEVELOPMENT=11\n"


def _write(path: Path, text: str) -> Path:
    path.write_text(dedent(text), encoding="utf-8")
    return path


@pytest.fixture(name="quoted_partial")
def quoted_partial_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project with a plaintext ``svc`` mapping and a quoted ``[partial_encryption] enabled``."""
    _write(
        tmp_path / "envdrift.toml",
        """\
        [vault]
        provider = "aws"

        [[vault.sync.mappings]]
        secret_name = "svc-key"
        folder_path = "svc"
        environment = "production"

        [partial_encryption]
        enabled = "false"
        """,
    )
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path

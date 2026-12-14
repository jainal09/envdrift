"""Pytest configuration and shared fixtures."""

import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def pytest_configure(config: pytest.Config) -> None:
    """Clear ``FORCE_COLOR`` before collection imports envdrift's module-level Rich consoles.

    ``envdrift.output.rich`` and several CLI command modules construct ``Console(emoji=False)``
    at import time; Rich detects and caches ``_color_system`` once inside ``Console.__init__``.
    If ``FORCE_COLOR`` is still in ``os.environ`` during test collection, every cached console
    emits ANSI escape codes for the rest of the process even after a fixture removes the
    variable (#1117).
    """
    del config
    os.environ.pop("FORCE_COLOR", None)


@pytest.fixture(autouse=True)
def _no_inherited_git_location(monkeypatch):
    """Never inherit the git location variables of a git hook that runs pytest (#915).

    git exports GIT_DIR, GIT_INDEX_FILE and the like to its hooks. Inherited, they would point
    the git that a test runs in its temporary repository at the hook's repository or index, and
    the test would write there. Tests that exercise them set them explicitly via monkeypatch.
    """
    from envdrift.utils.git import GIT_LOCATION_VARIABLES

    for name in GIT_LOCATION_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def searchable_tmp_path(tmp_path: Path) -> Iterator[Path]:
    """``tmp_path``, except as root: a fresh directory that ``nobody`` can search.

    pytest keeps root's temporary directories under ``/tmp/pytest-of-root``, mode
    0700, so a test that drops to ``nobody`` to make a file unreadable
    (``tests.helpers.unreadable_file``) could not even reach its files there.
    """
    if sys.platform == "win32" or os.geteuid() != 0:
        yield tmp_path
        return
    directory = Path(tempfile.mkdtemp(prefix="envdrift-test-"))
    directory.chmod(0o711)
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _names_in(directory: Path) -> set[str]:
    """The names in ``directory``, or none when it does not exist."""
    try:
        return {entry.name for entry in directory.iterdir()}
    except FileNotFoundError:
        return set()


@pytest.fixture(scope="session")
def _default_install_dir() -> Path:
    """Where envdrift installs a binary when nothing redirects it: this virtualenv's bin."""
    from envdrift.integrations.dotenvx import get_venv_bin_dir

    return get_venv_bin_dir(create=False)


@pytest.fixture(autouse=True)
def _no_install_into_the_suite_virtualenv(_default_install_dir):
    """Fail a test that installs a binary into the virtualenv the suite runs in (#1174).

    The CLI run with ``auto_install = true`` downloads a missing dotenvx into that bin, which
    is on PATH, so every later test gated on ``shutil.which("dotenvx")`` ran instead of
    skipping: which tests a run exercised depended on their order. A test that needs an
    install points ``VIRTUAL_ENV`` at a directory under ``tmp_path``.
    """
    before = _names_in(_default_install_dir)
    yield
    added = sorted(_names_in(_default_install_dir) - before)
    if added:
        pytest.fail(
            f"this test added {', '.join(added)} to {_default_install_dir}, where every later "
            "test finds it. Run it with auto_install off, or with VIRTUAL_ENV under tmp_path."
        )


@pytest.fixture(autouse=True)
def _tools_run_through_subprocess_run(request, monkeypatch):
    """Let the unit tests stub the tools envdrift runs by patching ``subprocess.run``.

    ``run_tool`` starts a tool with ``subprocess.Popen`` of its own, so that a timeout can kill
    the processes the tool started too (#911). Most unit tests stub the scanners' tools with
    ``patch("subprocess.run")``, so ``run_tool`` goes through ``subprocess.run`` for them. The
    integration tests, and a test marked ``real_tool_runner``, run the real one.
    """
    if "integration" in request.keywords or "real_tool_runner" in request.keywords:
        return
    from envdrift.utils import deadline

    monkeypatch.setattr(deadline, "_run", lambda args, **kwargs: subprocess.run(args, **kwargs))


@pytest.fixture(autouse=True)
def _no_ambient_insecure_skip_checksum(monkeypatch):
    """Never inherit the host's checksum-verification bypass (#490).

    The fail-closed download-integrity assertions across the suite depend on
    ENVDRIFT_INSECURE_SKIP_CHECKSUM being unset; a developer or CI job
    exporting it would silently neuter every such regression test. Tests that
    exercise the escape hatch set the variable explicitly via monkeypatch.
    """
    from envdrift.install_integrity import INSECURE_SKIP_ENV

    monkeypatch.delenv(INSECURE_SKIP_ENV, raising=False)


@pytest.fixture(autouse=True)
def _no_ambient_vault_settings(request, monkeypatch):
    """Never let a unit test read the HashiCorp Vault settings of the shell (#1019).

    envdrift falls back to VAULT_ADDR for the vault URL and to VAULT_TOKEN for the token, so a
    unit test of a missing URL or token passed or failed by the shell that ran it: one set up
    for Vault, or the integration job, which exports both. Unit tests that exercise the
    fallbacks set the variables via monkeypatch. The integration tests reach the real Vault
    with them, so they keep them.
    """
    if "integration" in request.keywords:
        return
    for name in ("VAULT_ADDR", "VAULT_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _no_ambient_force_color(request, monkeypatch):
    """Never let a unit test inherit ``FORCE_COLOR`` from the shell (#1117).

    CI and developer shells often export ``FORCE_COLOR=1``, which forces Rich and Typer to emit
    ANSI style escapes into captured output (overriding ``NO_COLOR`` too) and breaks unit
    assertions on plain CLI text. Tests that exercise ``FORCE_COLOR`` set it explicitly via
    ``monkeypatch`` or ``CliRunner(..., env=...)``; integration tests have their own fixture in
    ``tests/integration/conftest.py``.
    """
    if "integration" in request.keywords:
        return
    monkeypatch.delenv("FORCE_COLOR", raising=False)


@pytest.fixture(autouse=True)
def _reset_unknown_key_warning_dedupe():
    """Keep tests order-independent w.r.t. the unknown-key warning dedup set.

    ``envdrift.config._emitted_unknown_key_warnings`` deliberately persists for
    a whole CLI process (one warning per finding per run), but a test process
    hosts many logical runs: two tests loading a config at the same path would
    otherwise couple — the second sees no warning (#491 review).
    """
    from envdrift.config import _emitted_unknown_key_warnings

    _emitted_unknown_key_warnings.clear()
    yield


@pytest.fixture
def valid_env_content():
    """
    Provide a sample `.env` file content for tests.

    Returns:
        env_content (str): Multi-line string containing sample environment variables for database and cache URLs, API keys and secrets, server host/port/debug settings, and a feature flag.
    """
    return """# Database configuration
DATABASE_URL=postgres://localhost/db
REDIS_URL=redis://localhost:6379

# API Keys
API_KEY=sk-test123
JWT_SECRET=super-secret-key-for-jwt-signing

# Server config
HOST=0.0.0.0
PORT=8000
DEBUG=true

# Feature flags
NEW_FEATURE_FLAG=enabled
"""


@pytest.fixture
def encrypted_env_content():
    """
    Sample dotenvx-format .env content where most values are encrypted.

    Includes a public key line, several encrypted variable values, and a few plaintext entries (host, port, debug, feature flag).

    Returns:
        str: The contents of an encrypted .env file suitable for use in tests.
    """
    return """#/---BEGIN DOTENV ENCRYPTED---/
DOTENV_PUBLIC_KEY_PRODUCTION="03abc123..."
DATABASE_URL="encrypted:BDQE1234567890abcdef..."
REDIS_URL="encrypted:BDQE0987654321fedcba..."
API_KEY="encrypted:BDQEsecretkey123456..."
JWT_SECRET="encrypted:BDQEjwtsecret789012..."
HOST=0.0.0.0
PORT=8000
DEBUG=false
NEW_FEATURE_FLAG=enabled
#/---END DOTENV ENCRYPTED---/
"""


@pytest.fixture
def partial_encrypted_content():
    """
    Provide sample .env content that contains both encrypted and plaintext values.

    Returns:
        env_content (str): Multiline string representing a .env file where some values are encrypted (prefixed with `encrypted:...`) and others are plaintext.
    """
    return """DATABASE_URL="encrypted:BDQE1234567890abcdef..."
API_KEY=sk-plaintext-key-exposed
JWT_SECRET="encrypted:BDQEjwtsecret789012..."
DEBUG=true
"""


@pytest.fixture
def env_with_secrets():
    """
    Sample .env content containing several plaintext secret-looking variables and one non-secret variable.

    Returns:
        env_content (str): Multi-line string representing environment file entries including DATABASE_URL, API_KEY, GITHUB_TOKEN, AWS_ACCESS_KEY_ID, STRIPE_SECRET, and NORMAL_VAR.
    """
    return """DATABASE_URL=postgres://user:password@localhost/db
API_KEY=sk-live-abcd1234
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
STRIPE_SECRET=sk_test_1234567890
NORMAL_VAR=just_a_value
"""


@pytest.fixture
def tmp_env_file(tmp_path, valid_env_content):
    """
    Create a temporary `.env` file containing the provided environment content.

    Parameters:
        tmp_path (Path): Temporary directory fixture provided by pytest.
        valid_env_content (str): Text to write into the `.env` file.

    Returns:
        Path: Path to the created `.env` file.
    """
    env_file = tmp_path / ".env"
    env_file.write_text(valid_env_content)
    return env_file


@pytest.fixture
def tmp_encrypted_env_file(tmp_path, encrypted_env_content):
    """
    Create a temporary .env.production file containing encrypted environment content.

    Parameters:
        tmp_path (pathlib.Path): Temporary directory provided by pytest where the file will be created.
        encrypted_env_content (str): Encrypted dotenv-formatted content to write into the file.

    Returns:
        pathlib.Path: Path to the created .env.production file.
    """
    env_file = tmp_path / ".env.production"
    env_file.write_text(encrypted_env_content)
    return env_file


@pytest.fixture
def test_settings_class():
    """
    Provide a Pydantic BaseSettings subclass configured for tests.

    Returns:
        TestSettings (type): A BaseSettings subclass with extra="forbid". Includes sensitive string fields
        `DATABASE_URL`, `REDIS_URL`, `API_KEY`, and `JWT_SECRET`; defaults `HOST="0.0.0.0"`, `PORT=8000`,
        `DEBUG=False`; and a required `NEW_FEATURE_FLAG` string.
    """

    class TestSettings(BaseSettings):
        model_config = SettingsConfigDict(extra="forbid")

        DATABASE_URL: str = Field(json_schema_extra={"sensitive": True})
        REDIS_URL: str = Field(json_schema_extra={"sensitive": True})
        API_KEY: str = Field(json_schema_extra={"sensitive": True})
        JWT_SECRET: str = Field(json_schema_extra={"sensitive": True})
        HOST: str = "0.0.0.0"
        PORT: int = 8000
        DEBUG: bool = False
        NEW_FEATURE_FLAG: str

    return TestSettings


@pytest.fixture
def permissive_settings_class():
    """Test Pydantic Settings class with extra="ignore"."""

    class PermissiveSettings(BaseSettings):
        model_config = SettingsConfigDict(extra="ignore")

        DATABASE_URL: str = Field(json_schema_extra={"sensitive": True})
        HOST: str = "0.0.0.0"

    return PermissiveSettings


@pytest.fixture
def env_file_dev(tmp_path):
    """
    Create a temporary development `.env.development` file populated with typical development environment variables.

    Parameters:
        tmp_path (Path): Base temporary directory in which the `.env.development` file will be created.

    Returns:
        Path: Path to the created `.env.development` file.
    """
    content = """DATABASE_URL=postgres://localhost/dev_db
API_KEY=dev-api-key
DEBUG=true
LOG_LEVEL=DEBUG
APP_NAME=myapp
DEV_ONLY_VAR=dev_value
"""
    env_file = tmp_path / ".env.development"
    env_file.write_text(content)
    return env_file


@pytest.fixture
def env_file_prod(tmp_path):
    """
    Create a production .env file under the provided temporary path.

    Writes a file named ".env.production" containing typical production environment variables (DATABASE_URL, API_KEY, DEBUG, LOG_LEVEL, APP_NAME, SENTRY_DSN) and returns the Path to the created file.

    Returns:
        Path: Path to the created ".env.production" file.
    """
    content = """DATABASE_URL=postgres://prod-server/prod_db
API_KEY=prod-api-key
DEBUG=false
LOG_LEVEL=WARNING
APP_NAME=myapp
SENTRY_DSN=https://sentry.io/123
"""
    env_file = tmp_path / ".env.production"
    env_file.write_text(content)
    return env_file


@pytest.fixture
def sops_encrypted_env_content():
    """
    Sample SOPS-format .env content where values are encrypted.

    Returns:
        str: The contents of a SOPS encrypted .env file suitable for use in tests.
    """
    return """DATABASE_URL="ENC[AES256_GCM,data:abc123xyz,iv:1234567890abcdef,tag:fedcba0987654321,type:str]"
REDIS_URL="ENC[AES256_GCM,data:def456uvw,iv:abcdef1234567890,tag:123456fedcba0987,type:str]"
API_KEY="ENC[AES256_GCM,data:ghi789rst,iv:fedcba0987654321,tag:0987654321fedcba,type:str]"
JWT_SECRET="ENC[AES256_GCM,data:jkl012mno,iv:0123456789abcdef,tag:abcdef0123456789,type:str]"
HOST=0.0.0.0
PORT=8000
DEBUG=false
NEW_FEATURE_FLAG=enabled
"""


@pytest.fixture
def tmp_sops_encrypted_env_file(tmp_path, sops_encrypted_env_content):
    """
    Create a temporary SOPS-encrypted .env file.

    Parameters:
        tmp_path (pathlib.Path): Temporary directory provided by pytest.
        sops_encrypted_env_content (str): SOPS-encrypted content to write.

    Returns:
        pathlib.Path: Path to the created .env.production file.
    """
    env_file = tmp_path / ".env.production"
    env_file.write_text(sops_encrypted_env_content)
    return env_file


@pytest.fixture
def partial_sops_encrypted_content():
    """
    Sample .env content with both SOPS encrypted and plaintext values.

    Returns:
        str: Multi-line string representing a .env file with mixed encryption.
    """
    return """DATABASE_URL="ENC[AES256_GCM,data:abc123xyz,iv:1234567890,tag:fedcba,type:str]"
API_KEY=sk-plaintext-key-exposed
JWT_SECRET="ENC[AES256_GCM,data:jkl012mno,iv:0123456789,tag:abcdef,type:str]"
DEBUG=true
"""

"""Shared fixtures for integration tests.

This module provides session-scoped fixtures for:
- moto server (AWS Secrets Manager and STS)
- HashiCorp Vault (dev mode)
- Lowkey Vault (Azure Key Vault emulator)

Fixtures automatically skip tests if Docker containers are not available.
"""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator

# Test infrastructure ports
AWS_EMULATOR_PORT = 4566  # moto server (MOTO_PORT in tests/docker-compose.test.yml)
VAULT_PORT = 8200
LOWKEY_VAULT_PORT = 8443
# Lowkey Vault's built-in managed-identity token stub (plain HTTP). It mimics
# the Azure IMDS endpoint (GET /metadata/identity/oauth2/token) so
# DefaultAzureCredential can obtain a (dummy) token without real Azure auth.
LOWKEY_TOKEN_PORT = 8080

# Test tokens/credentials
VAULT_ROOT_TOKEN = "test-root-token"
AWS_TEST_ACCESS_KEY = "test"
AWS_TEST_SECRET_KEY = "test"
AWS_TEST_REGION = "us-east-1"


def _is_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a port is open on the given host."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, TimeoutError):
        return False


@pytest.fixture(scope="session")
def envdrift_cmd() -> list[str]:
    """Get the command to run envdrift CLI.

    Returns:
        List of command parts (e.g. ["uv", "run", "envdrift"])
    """
    import shutil

    # Try to find envdrift in PATH (installed via uv)
    envdrift_path = shutil.which("envdrift")
    if envdrift_path:
        return [envdrift_path]
    # Fallback: use uv run
    return ["uv", "run", "envdrift"]


def _wait_for_port(host: str, port: int, timeout: float = 30.0, interval: float = 0.5) -> bool:
    """Wait for a port to become available."""
    start = time.time()
    while time.time() - start < timeout:
        if _is_port_open(host, port):
            return True
        time.sleep(interval)
    return False


def _is_compose_running() -> bool:
    """Check if docker-compose services are running."""
    return (
        _is_port_open("localhost", AWS_EMULATOR_PORT)
        and _is_port_open("localhost", VAULT_PORT)
        and _is_port_open("localhost", LOWKEY_VAULT_PORT)
    )


# --- Skip markers for container-dependent tests ---


def pytest_configure(config: pytest.Config) -> None:
    """Register custom markers."""
    config.addinivalue_line(
        "markers", "aws: Tests requiring the moto server (AWS Secrets Manager emulator)"
    )
    config.addinivalue_line("markers", "vault: Tests requiring HashiCorp Vault container")
    config.addinivalue_line("markers", "azure: Tests requiring Lowkey Vault (Azure Key Vault)")
    config.addinivalue_line("markers", "slow: Tests that take >10 seconds")


@pytest.fixture(autouse=True)
def _deterministic_cli_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make envdrift CLI subprocesses emit un-colorized, parseable output.

    CI exports ``FORCE_COLOR=1`` globally. Integration helpers pass
    ``os.environ.copy()`` to the CLI, so without this the CLI would render
    ANSI-colored stdout — breaking ``--format json`` parsing and exact-text
    assertions. ``FORCE_COLOR`` overrides ``NO_COLOR`` in Rich, so we must
    *remove* it (setting ``NO_COLOR`` alone is not enough). ``monkeypatch``
    restores the original environment after each test.
    """
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")


def _deterministic_child_env() -> dict[str, str]:
    """Return an ``os.environ`` copy with Rich colorization forced OFF.

    The session-scoped ``*_test_env`` fixtures are instantiated BEFORE the
    function-scoped autouse ``_deterministic_cli_output`` strips CI's global
    ``FORCE_COLOR=1`` from ``os.environ``, so a plain ``os.environ.copy()``
    there bakes the colorizing var into every CLI child env for the whole
    session. Rich's highlighter then wraps numbers/parens in ANSI codes,
    splitting asserted phrases like ``(region us-east-1)`` (PR #530 CI
    failure). Session-scoped env fixtures must build from this helper instead.
    """
    env = os.environ.copy()
    env.pop("FORCE_COLOR", None)
    env["NO_COLOR"] = "1"
    return env


@pytest.fixture
def recording_proxy(monkeypatch: pytest.MonkeyPatch) -> Generator[list[str], None, None]:
    """Route the HTTP(S) proxy of child processes to a local listener; yield what it was asked.

    The listener records the first line of each request (``CONNECT host:443 ...``) and refuses
    it, so nothing leaves the machine.
    """
    requests: list[str] = []
    server = socket.create_server(("127.0.0.1", 0))
    # accept() wakes up to see the stop: closing the socket does not wake it on Linux.
    server.settimeout(0.2)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    requests.append(conn.recv(4096).decode("latin-1").partition("\r\n")[0])
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass

    listener = threading.Thread(target=serve, daemon=True)
    listener.start()
    proxy = f"http://127.0.0.1:{server.getsockname()[1]}"
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, proxy)
    for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    yield requests
    stop.set()
    listener.join(timeout=5)
    server.close()


def _force_utf8_subprocess_kwargs(kwargs: dict) -> None:
    """Default a text-mode subprocess to UTF-8 decoding (errors='replace')."""
    if (kwargs.get("text") or kwargs.get("universal_newlines")) and not kwargs.get("encoding"):
        kwargs["encoding"] = "utf-8"
        kwargs.setdefault("errors", "replace")


@pytest.fixture(autouse=True)
def _utf8_subprocess_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Decode integration subprocess output as UTF-8 on Windows.

    The envdrift CLI emits UTF-8 — it reconfigures its streams so it never
    crashes on Windows' cp1252 (``cli._force_utf8_output``). But Python's
    ``text=True`` decodes a child's stdout with the *locale* encoding, which is
    cp1252 on Windows and raises ``UnicodeDecodeError`` on those UTF-8 bytes in
    the subprocess reader thread. Default text-mode subprocesses to UTF-8 so the
    harness reads the tool's real output. No-op off Windows (already UTF-8); the
    CLI still runs under the default cp1252 locale here, so the tool's own
    reconfigure fix is genuinely exercised.
    """
    if sys.platform != "win32":
        return

    real_run = subprocess.run
    real_popen = subprocess.Popen

    def patched_run(*args, **kwargs):  # type: ignore[no-untyped-def]
        _force_utf8_subprocess_kwargs(kwargs)
        return real_run(*args, **kwargs)

    class PatchedPopen(real_popen):  # type: ignore[misc]
        def __init__(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            _force_utf8_subprocess_kwargs(kwargs)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", patched_run)
    monkeypatch.setattr(subprocess, "Popen", PatchedPopen)


# --- moto server (AWS) Fixtures ---


@pytest.fixture(scope="session")
def aws_emulator_available() -> bool:
    """Check if the moto server (AWS emulator) is available."""
    return _is_port_open("localhost", AWS_EMULATOR_PORT)


@pytest.fixture(scope="session")
def aws_endpoint(aws_emulator_available: bool) -> Generator[str, None, None]:
    """Provide the moto server endpoint URL.

    Skips test if the moto server is not available.
    """
    if not aws_emulator_available:
        pytest.skip(
            "moto server not available (run: docker compose -f tests/docker-compose.test.yml up -d)"
        )

    endpoint = f"http://localhost:{AWS_EMULATOR_PORT}"

    # Wait for service to be ready
    if not _wait_for_port("localhost", AWS_EMULATOR_PORT, timeout=30):
        pytest.skip("moto server not ready after 30s")

    yield endpoint


@pytest.fixture(scope="session")
def aws_test_env(aws_endpoint: str) -> Generator[dict[str, str], None, None]:
    """Configure environment for AWS tests against the moto server."""
    env = _deterministic_child_env()
    env.update(
        {
            "AWS_ENDPOINT_URL": aws_endpoint,
            "AWS_ACCESS_KEY_ID": AWS_TEST_ACCESS_KEY,
            "AWS_SECRET_ACCESS_KEY": AWS_TEST_SECRET_KEY,
            "AWS_DEFAULT_REGION": AWS_TEST_REGION,
            # Disable AWS SDK retries for faster test failures
            "AWS_MAX_ATTEMPTS": "1",
        }
    )
    yield env


@pytest.fixture(scope="session")
def aws_secrets_client(aws_endpoint: str):
    """Provide a boto3 Secrets Manager client for the moto server."""
    boto3 = pytest.importorskip("boto3")

    client = boto3.client(
        "secretsmanager",
        endpoint_url=aws_endpoint,
        region_name=AWS_TEST_REGION,
        aws_access_key_id=AWS_TEST_ACCESS_KEY,
        aws_secret_access_key=AWS_TEST_SECRET_KEY,
    )
    return client


# --- HashiCorp Vault Fixtures ---


@pytest.fixture(scope="session")
def vault_available() -> bool:
    """Check if HashiCorp Vault is available."""
    return _is_port_open("localhost", VAULT_PORT)


@pytest.fixture(scope="session")
def vault_endpoint(vault_available: bool) -> Generator[str, None, None]:
    """Provide Vault endpoint URL.

    Skips test if Vault is not available.
    """
    if not vault_available:
        pytest.skip(
            "Vault not available (run: docker-compose -f tests/docker-compose.test.yml up -d)"
        )

    endpoint = f"http://localhost:{VAULT_PORT}"

    # Wait for service to be ready
    if not _wait_for_port("localhost", VAULT_PORT, timeout=30):
        pytest.skip("Vault not ready after 30s")

    yield endpoint


@pytest.fixture(scope="session")
def vault_test_env(vault_endpoint: str) -> Generator[dict[str, str], None, None]:
    """Configure environment for Vault tests."""
    env = _deterministic_child_env()
    env.update(
        {
            "VAULT_ADDR": vault_endpoint,
            "VAULT_TOKEN": VAULT_ROOT_TOKEN,
        }
    )
    yield env


@pytest.fixture(scope="session")
def vault_client(vault_endpoint: str):
    """Provide an hvac client for Vault."""
    hvac = pytest.importorskip("hvac")

    client = hvac.Client(url=vault_endpoint, token=VAULT_ROOT_TOKEN)

    # Ensure KV v2 is enabled at secret/ path.
    # InvalidRequest is raised if KV v2 is already enabled, which is expected.
    with contextlib.suppress(hvac.exceptions.InvalidRequest):
        client.sys.enable_secrets_engine(
            backend_type="kv",
            path="secret",
            options={"version": "2"},
        )

    return client


# --- Lowkey Vault (Azure) Fixtures ---


@pytest.fixture(scope="session")
def lowkey_vault_available() -> bool:
    """Check if Lowkey Vault is available."""
    return _is_port_open("localhost", LOWKEY_VAULT_PORT)


@pytest.fixture(scope="session")
def lowkey_vault_endpoint(lowkey_vault_available: bool) -> Generator[str, None, None]:
    """Provide Lowkey Vault endpoint URL.

    Skips test if Lowkey Vault is not available.
    """
    if not lowkey_vault_available:
        pytest.skip(
            "Lowkey Vault not available (run: docker-compose -f tests/docker-compose.test.yml up -d)"
        )

    endpoint = f"https://localhost:{LOWKEY_VAULT_PORT}"

    # Wait for service to be ready
    if not _wait_for_port("localhost", LOWKEY_VAULT_PORT, timeout=30):
        pytest.skip("Lowkey Vault not ready after 30s")

    yield endpoint


@pytest.fixture(scope="session")
def lowkey_vault_ca_bundle(
    lowkey_vault_endpoint: str, tmp_path_factory: pytest.TempPathFactory
) -> Path:
    """Export the running Lowkey Vault container's self-signed TLS certificate.

    The Azure SDK ignores the empty ``CURL_CA_BUNDLE``/``REQUESTS_CA_BUNDLE``
    trick that was used before #484 (every CLI round-trip failed with
    ``SSL: CERTIFICATE_VERIFY_FAILED`` and silently skipped). The only way to
    drive the emulator with TLS verification ON is to trust its actual
    certificate, so we export the cert the live container presents and point
    clients/subprocesses at it.
    """
    import ssl
    from urllib.parse import urlparse

    parsed = urlparse(lowkey_vault_endpoint)
    # Bounded wall-clock: without a timeout a container that accepts TCP but
    # stalls mid-TLS-handshake would hang the whole session fixture.
    pem = ssl.get_server_certificate(
        (parsed.hostname or "localhost", parsed.port or LOWKEY_VAULT_PORT), timeout=10
    )
    path = tmp_path_factory.mktemp("lowkey-vault-tls") / "lowkey-vault-ca.pem"
    path.write_text(pem, encoding="utf-8")
    return path


@pytest.fixture(scope="session")
def lowkey_token_endpoint(lowkey_vault_endpoint: str) -> str:
    """Lowkey Vault's managed-identity token stub endpoint (plain HTTP).

    ``DefaultAzureCredential``'s IMDS managed-identity flow fetches its bearer
    token here via ``AZURE_POD_IDENTITY_AUTHORITY_HOST``. This FAILS loudly
    (it never skips) when the vault itself is up but the token port is not
    published: that is a stale/misconfigured container stack, and skipping
    here is exactly the green-by-skip failure mode of #484.
    """
    if not _is_port_open("localhost", LOWKEY_TOKEN_PORT):
        pytest.fail(
            f"Lowkey Vault is running on :{LOWKEY_VAULT_PORT} but its managed-identity "
            f"token endpoint on :{LOWKEY_TOKEN_PORT} is not reachable. Recreate the stack "
            "so the port is published: "
            "docker compose -f tests/docker-compose.test.yml up -d --force-recreate lowkey-vault"
        )
    return f"http://localhost:{LOWKEY_TOKEN_PORT}"


@pytest.fixture(scope="session")
def azure_test_env(
    lowkey_vault_endpoint: str,
    lowkey_vault_ca_bundle: Path,
    lowkey_token_endpoint: str,
) -> Generator[dict[str, str], None, None]:
    """Configure environment for Azure Key Vault tests with Lowkey Vault.

    Three pieces let the real envdrift CLI (DefaultAzureCredential +
    SecretClient) drive the emulator end to end (#484):

    - ``REQUESTS_CA_BUNDLE``/``CURL_CA_BUNDLE`` point at the *exported* Lowkey
      certificate — TLS verification stays ON (the previously-used empty-value
      trick is ignored by the Azure SDK).
    - ``AZURE_POD_IDENTITY_AUTHORITY_HOST`` points the IMDS managed-identity
      flow at Lowkey's token stub, so the credential chain obtains a dummy
      token (Lowkey accepts any bearer).
    - ``ENVDRIFT_AZURE_VERIFY_CHALLENGE_RESOURCE=0`` disables the Key Vault
      challenge-resource check: Lowkey's challenge resource is
      ``localhost:<port>``, not ``*.vault.azure.net``.
    """
    env = _deterministic_child_env()
    env.update(
        {
            "AZURE_KEYVAULT_URL": lowkey_vault_endpoint,
            "REQUESTS_CA_BUNDLE": str(lowkey_vault_ca_bundle),
            "CURL_CA_BUNDLE": str(lowkey_vault_ca_bundle),
            "AZURE_POD_IDENTITY_AUTHORITY_HOST": lowkey_token_endpoint,
            "ENVDRIFT_AZURE_VERIFY_CHALLENGE_RESOURCE": "0",
        }
    )
    yield env


# --- Combined Fixtures ---


@pytest.fixture(scope="session")
def docker_services_available() -> bool:
    """Check if all Docker services are available."""
    return _is_compose_running()


@pytest.fixture(scope="session")
def all_services_env(
    aws_test_env: dict[str, str],
    vault_test_env: dict[str, str],
    azure_test_env: dict[str, str],
) -> dict[str, str]:
    """Combined environment with all service configurations."""
    # aws_test_env already contains os.environ; layer service configs on top
    env = aws_test_env.copy()
    env.update(vault_test_env)
    env.update(azure_test_env)
    return env


# --- Test Infrastructure Helpers ---


REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHONPATH = str(REPO_ROOT / "src")


@pytest.fixture(scope="session")
def integration_pythonpath() -> str:
    """Return the PYTHONPATH for running envdrift CLI."""
    return PYTHONPATH


@pytest.fixture
def integration_env(integration_pythonpath: str) -> dict[str, str]:
    """Return the child env for running the envdrift CLI as a subprocess.

    Regression for #331: integration tests previously built the child env as a
    bare ``{"PYTHONPATH": ...}`` dict, which strips ``PATH``/``HOME`` so the
    child cannot resolve ``uv``/``dotenvx``/``sops`` (PATH) or auto-install
    binaries under ``$HOME``. Building from ``os.environ.copy()`` preserves the
    parent environment and layers ``PYTHONPATH`` on top.

    Function-scoped: returns a *fresh* dict each call. Call sites that need to
    add more env keys must start from a copy (``dict(integration_env)``) so the
    shared fixture value is never mutated.
    """
    env = os.environ.copy()
    env["PYTHONPATH"] = integration_pythonpath
    return env


@pytest.fixture
def work_dir(tmp_path: Path) -> Path:
    """Create a temporary working directory for a test."""
    return tmp_path


@pytest.fixture
def git_repo(work_dir: Path) -> Path:
    """Initialize a git repository in the work directory."""
    # Check git availability
    try:
        subprocess.run(["git", "--version"], capture_output=True, check=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("git not available")

    subprocess.run(
        ["git", "init"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@test.com"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=work_dir,
        capture_output=True,
        check=True,
    )
    return work_dir

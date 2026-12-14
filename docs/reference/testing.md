# Testing Guide

envdrift has a comprehensive test suite covering unit tests, integration tests, and end-to-end workflows.

## Running Tests

### Quick Commands

```bash
# Run all tests (unit + integration)
make test

# Run only unit tests
uv run pytest -m "not integration"

# Run only integration tests
uv run pytest -m integration

# Run integration tests with Docker containers
make test-integration
```

### Integration Tests with Docker

Some integration tests require Docker containers (moto for AWS, HashiCorp Vault, Azure emulator):

```bash
# Start test containers (waits until healthy; --remove-orphans clears containers of services
# the compose file no longer defines, such as a pre-moto `localstack` holding port 4566)
make test-integration-up

# Run integration tests (all of them: some live outside tests/integration/)
uv run pytest -m integration -v

# Stop containers when done (removes their volumes and any orphans too)
make test-integration-down
```

## Test Categories

### Unit Tests (`tests/unit/`)

Fast, isolated tests that mock external dependencies.

| Module | Coverage |
|--------|----------|
| CLI commands | Command parsing, output formatting |
| Encryption | dotenvx/SOPS wrapper logic |
| Config parsing | pyproject.toml/envdrift.toml loading |
| Vault clients | AWS, HashiCorp, Azure, GCP client logic |
| Git utilities | Hook installation, status detection |

### Integration Tests (`tests/integration/`)

Tests that exercise real components, potentially with external services.

#### Infrastructure Tests

| File | Purpose |
|------|---------|
| `test_infrastructure.py` | Verifies Docker containers are accessible |
| `conftest.py` | Session-scoped fixtures for containers |

#### Encryption Tests

| File | Tests |
|------|-------|
| `test_encryption_tools.py` | dotenvx/SOPS encrypt/decrypt roundtrips |
| `test_encryption_edge_cases.py` | Unicode, multiline, empty files, mixed state |
| `test_ephemeral_keys.py` | Ephemeral mode (no local key storage) |

#### Vault Provider Tests

| File | Provider | Tests |
|------|----------|-------|
| `test_aws_integration.py` | AWS Secrets Manager (moto server) | Sync, push, list, error handling |
| `test_hashicorp_integration.py` | HashiCorp Vault | KV v2 operations, token auth |
| `test_azure_integration.py` | Azure Key Vault (Lowkey Vault) | Secret operations |

#### Workflow Tests

| File | Tests |
|------|-------|
| `test_e2e_workflows.py` | Full pull→decrypt, lock→push, monorepo, CI mode |
| `test_hook_setup.py` | Git hook installation |
| `test_git_hooks_advanced.py` | Hooks block/allow commits, pre-push checks |

#### Error Handling & Concurrency

| File | Tests |
|------|-------|
| `test_error_handling.py` | Network timeouts, partial failures, corrupt files |
| `test_concurrency.py` | Thread safety, race conditions, parallel operations |

## Test Markers

Tests are tagged with pytest markers for selective execution:

```bash
# Run only AWS-related tests
uv run pytest -m aws

# Run only HashiCorp Vault tests
uv run pytest -m vault

# Run only Azure tests
uv run pytest -m azure

# Skip slow tests
uv run pytest -m "not slow"
```

Available markers:

| Marker | Description |
|--------|-------------|
| `integration` | Requires external tools (dotenvx, sops) |
| `aws` | Requires the moto server container |
| `vault` | Requires HashiCorp Vault container |
| `azure` | Requires Lowkey Vault container |
| `gcp` | Requires GCP credentials (skipped by default) |
| `slow` | Tests that take >10 seconds |

Backend-backed tests — Docker containers for `aws`/`vault`/`azure`, real cloud
credentials for `gcp` — must carry their backend marker in addition to
`integration`. The cross-platform CI workflow runs on runners without Docker or
cloud credentials and excludes backend tests by marker
(`-m "integration and not aws and not vault and not azure and not gcp"`), so an
unmarked backend test would be selected there and depend on fixture skips
instead of the marker contract.

### Suite Hygiene Rules

`tests/unit/test_suite_hygiene.py` enforces the lane contract (see [#497](https://github.com/jainal09/envdrift/issues/497)):

- Every file under `tests/integration/` carries `pytest.mark.integration` — the `-m` selectors decide lanes, not directory layout.
- Real-binary `Test*Integration` classes (e.g. in `tests/scanner/`) are marked `integration` and skip-gate on the binary, so each
  runs in exactly one lane.
- The Integration Tests workflow, which installs dotenvx, sops and the secret scanners, selects with `-m integration`
  across the whole tree, not `tests/integration/`, so an integration test outside that directory runs where its binary is
  installed ([#1121](https://github.com/jainal09/envdrift/issues/1121)).
- The Cross-Platform Integration workflow, which installs them on macOS and Windows, runs every test its `-m` expression
  selects across the whole tree too ([#1172](https://github.com/jainal09/envdrift/issues/1172)).
- Mock-SDK fixtures that `importlib.reload()` a vault provider module must reload it again on teardown so the real SDK bindings are
  restored for later tests in the same process. Never reload the `envdrift.vault` package module itself.
- No unconditional `pytest.mark.skip` without a tracking-issue reference (`#NNN`) in the reason — use a conditional `skipif` gate
  or fix the test.

## CI Pipelines

### Main CI (`ci.yml`)

Runs on every PR:

- A single Python version: the `python-version` pinned in `ci.yml`, which Renovate keeps current
- Unit tests + integration tests (containers skipped if unavailable)
- Linting and coverage upload

### Integration Tests (`integration-tests.yml`)

Runs on every PR with full Docker support:

- Python 3.11, 3.12, 3.13, 3.14 matrix
- Service containers: moto server, HashiCorp Vault, Lowkey Vault (no repository secrets, so fork PRs run them too)
- Every test marked `integration`, wherever it lives (`-m integration`, [#1121](https://github.com/jainal09/envdrift/issues/1121))
- dotenvx, sops, gitleaks, trufflehog, Talisman, Trivy and Infisical at the versions pinned in `src/envdrift/constants.json`, from
  envdrift's own installers, each only once its download matches the checksums file of its release
- git-secrets, built from the commit pinned there, and detect-secrets, from PyPI at its pinned version
- Not Kingfisher, whose releases publish no checksums ([#931](https://github.com/jainal09/envdrift/issues/931))
- Coverage reporting to Codecov

## Writing New Tests

### Unit Test Guidelines

```python
# tests/unit/test_example.py
import pytest
from unittest.mock import MagicMock, patch

def test_something_simple():
    """Test description."""
    result = my_function("input")
    assert result == "expected"

@patch("envdrift.vault.aws.boto3")
def test_with_mock(mock_boto3):
    """Mock external dependencies."""
    mock_boto3.client.return_value = MagicMock()
    # ... test logic
```

### Integration Test Guidelines

```python
# tests/integration/test_example.py
import pytest
from pathlib import Path

pytestmark = [pytest.mark.integration]

class TestMyFeature:
    """Test class description."""

    def test_with_fixtures(
        self,
        work_dir: Path,
        integration_pythonpath: str,
    ) -> None:
        """Test using common fixtures."""
        # work_dir is a temporary directory
        # integration_pythonpath sets up imports
        pass

    @pytest.mark.aws
    def test_with_aws(
        self,
        aws_endpoint: str,
        aws_test_env: dict[str, str],
    ) -> None:
        """Test requiring AWS (moto server)."""
        # Skips automatically if the moto server is not available
        pass
```

### Available Fixtures

| Fixture | Scope | Description |
|---------|-------|-------------|
| `work_dir` | function | Clean temporary directory |
| `git_repo` | function | Initialized git repository |
| `integration_pythonpath` | session | PYTHONPATH for imports |
| `aws_endpoint` | session | moto server URL (skips if unavailable) |
| `aws_test_env` | session | Environment variables for AWS |
| `aws_secrets_client` | session | boto3 Secrets Manager client |
| `vault_endpoint` | session | HashiCorp Vault URL |
| `vault_test_env` | session | Environment variables for Vault |
| `vault_client` | session | hvac client |
| `lowkey_vault_endpoint` | session | Azure emulator URL |
| `lowkey_vault_ca_bundle` | session | Exported Lowkey TLS certificate (verification stays on) |
| `lowkey_token_endpoint` | session | Lowkey managed-identity token stub URL (fails loudly if unpublished) |
| `azure_test_env` | session | Environment variables for Azure (CA bundle, token stub, challenge-resource opt-out) |

## Test Infrastructure

### Docker Compose Services

The `tests/docker-compose.test.yml` provides:

| Service | Port | Purpose |
|---------|------|---------|
| moto | 4566 | AWS Secrets Manager and STS emulator |
| Vault | 8200 | HashiCorp Vault (dev mode) |
| Lowkey Vault | 8443 | Azure Key Vault emulator (HTTPS, self-signed cert) |
| Lowkey Vault | 8080 | Managed-identity token stub used by `DefaultAzureCredential` (HTTP) |

### Health Checks

All services include health checks. The CI pipeline waits for services to be ready before running tests.

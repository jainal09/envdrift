"""The unit suite passes whatever HashiCorp Vault settings the shell that runs it holds (#1019).

envdrift falls back to ``VAULT_ADDR`` for the vault URL and to ``VAULT_TOKEN`` for the token.
``test_sync_requires_vault_url_for_hashicorp`` checks that a missing URL is refused, so it failed
in a shell set up for Vault, and in the same shell as the integration suite, whose CI job exports
both. The check runs pytest itself: only an environment set before pytest starts shows the leak.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Each checks that sync refuses a missing setting.
_REQUIRES_TESTS = [
    "tests/unit/test_cli.py::TestSyncCommand::test_sync_requires_config_and_provider",
    "tests/unit/test_cli.py::TestSyncCommand::test_sync_requires_vault_url_for_azure",
    "tests/unit/test_cli.py::TestSyncCommand::test_sync_requires_vault_url_for_hashicorp",
    "tests/unit/test_cli.py::TestSyncCommand::test_sync_requires_project_id_for_gcp",
]


def test_the_sync_requires_tests_pass_with_vault_settings_in_the_environment() -> None:
    """A unit test reads no ``VAULT_ADDR`` or ``VAULT_TOKEN`` from the shell that runs pytest."""
    # Port 9 (discard) refuses at once, so a test that still reads the address fails fast.
    env = {**os.environ, "VAULT_ADDR": "http://127.0.0.1:9", "VAULT_TOKEN": "from-the-shell"}
    # The parent's own pytest options, such as a -k filter, would deselect the tests named here.
    env.pop("PYTEST_ADDOPTS", None)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-cov"]
        + _REQUIRES_TESTS,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert f"{len(_REQUIRES_TESTS)} passed" in output, output

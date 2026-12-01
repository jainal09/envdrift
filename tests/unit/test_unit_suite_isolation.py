"""The unit suite passes whatever Vault or color settings the shell that runs it holds (#1019, #1117).

envdrift falls back to ``VAULT_ADDR`` for the vault URL and to ``VAULT_TOKEN`` for the token, and
Rich reads ``FORCE_COLOR`` from the environment when its consoles are constructed and used.
``test_sync_requires_vault_url_for_hashicorp`` checks that a missing URL is refused, and the
literal-output tests check uncolored output, so both failed in a shell that exported those
variables (such as CI's ``FORCE_COLOR=1`` or the integration job's Vault settings). Each check runs
pytest itself: only an environment set before pytest starts shows the leak.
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

# Each checks uncolored CLI output across module-level and runtime Rich consoles.
_FORCE_COLOR_TESTS = [
    "tests/unit/test_literal_messages.py::test_sync_progress_line_prints_the_message_as_it_is",
    "tests/unit/test_sync_literal_output.py::test_lock_check_names_a_missing_bracketed_folder",
    "tests/unit/test_agent_install_literal_output.py::test_register_and_unregister_name_the_project_as_written",
    "tests/unit/test_cli.py::TestInitCommand::test_init_prints_next_step_and_names_sensitive",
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


def test_unit_tests_pass_with_force_color_in_the_environment() -> None:
    """A unit test reads no ``FORCE_COLOR`` from the shell that runs pytest (#1117)."""
    env = {**os.environ, "FORCE_COLOR": "1"}
    env.pop("PYTEST_ADDOPTS", None)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-cov"]
        + _FORCE_COLOR_TESTS,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert f"{len(_FORCE_COLOR_TESTS)} passed" in output, output

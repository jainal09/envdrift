"""#1091 with the real dotenvx binary: lock makes git ignore the keys file of a secret file.

``lock --all`` encrypts a partial-encryption secret file with the real dotenvx binary,
which writes a new private key beside it when the folder holds none. The real ``lock``
CLI runs through ``CliRunner`` in a real git repository; the vault loader and the
encryption backend lock uses for the mapped env files are stand-ins. The tests of #1091
that need no binary are in ``tests/unit/test_lock_keys_gitignore.py``, and the fixtures
and helpers both files use are in ``tests/lock_helpers.py``. The end-to-end versions,
which run the CLI as a subprocess, are in ``tests/integration/test_lock_outcome_e2e.py``.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from tests.lock_helpers import (
    _flat,
    _git,
    partial_repo_fixture,  # noqa: F401  (fixture: partial_repo)
    repo_fixture,  # noqa: F401  (fixture: repo, which partial_repo uses)
)
from typer.testing import CliRunner

from envdrift.cli import app

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

runner = CliRunner()


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed")
def test_the_keys_file_of_a_partial_secret_file_is_gitignored(partial_repo: Path) -> None:
    """``--all`` encrypts the secret file with the real dotenvx, which writes a key beside it."""
    result = runner.invoke(app, ["lock", "--all", "--force"])

    out = _flat(result.output)
    assert result.exit_code == 0, result.output
    assert (partial_repo / "partial" / ".env.keys").is_file()
    assert "Added partial/.env.keys to .gitignore" in out
    assert "ready to commit" in out
    assert _git(partial_repo, "check-ignore", "-q", "partial/.env.keys").returncode == 0

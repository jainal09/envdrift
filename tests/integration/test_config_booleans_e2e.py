"""#945 with the real dotenvx binary: lock refuses a quoted ``[partial_encryption] enabled``.

A quoted ``"false"`` loaded as the truthy string ``'false'``, which turned the section on.
The real ``lock`` CLI runs through ``CliRunner`` on real files in ``tmp_path`` and must
stop on the config error before it encrypts anything; it gets that far only with the
dotenvx binary installed. The tests of #945 that need no binary are in
``tests/unit/test_config_booleans.py``, and the fixture and helper both files use are in
``tests/lock_helpers.py``.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from tests.lock_helpers import (
    _flat,
    quoted_partial_fixture,  # noqa: F401  (fixture: quoted_partial)
)
from typer.testing import CliRunner

from envdrift.cli import app

runner = CliRunner()


class TestDeferredBooleanCommands:
    """Each command that reads a deferred boolean refuses a quoted one cleanly."""

    @pytest.mark.integration
    @pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed")
    def test_lock_refuses_a_quoted_enabled(self, quoted_partial: Path) -> None:
        before = (quoted_partial / "svc" / ".env.production").read_bytes()

        result = runner.invoke(app, ["lock", "--force"])

        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, SystemExit), repr(result.exception)
        out = _flat(result.output)
        assert "[partial_encryption] enabled must be a boolean (true or false)" in out
        assert "Lock complete" not in out
        assert (quoted_partial / "svc" / ".env.production").read_bytes() == before

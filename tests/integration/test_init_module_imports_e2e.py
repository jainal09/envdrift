"""``envdrift init`` writes a module a fresh interpreter imports, or fails loudly (#1042).

Drives the real ``envdrift`` CLI as a subprocess, then imports the module it
wrote in another fresh interpreter, the way the application will, and validates
the ``.env`` against it: a digit string too long for an ``int`` field (#1006).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.integration]


def _python(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run a fresh interpreter in ``cwd`` with deterministic, captured output."""
    return subprocess.run(
        [sys.executable, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def _envdrift(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run the real envdrift CLI."""
    return _python(["-m", "envdrift.cli", *args], cwd, env)


def _import_settings(
    cwd: Path, env: dict[str, str], expression: str
) -> subprocess.CompletedProcess[str]:
    """Import the generated ``settings`` module in a fresh interpreter, print ``expression``."""
    return _python(["-c", f"import settings; print({expression})"], cwd, env)


def _validate(cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Validate ``.env`` against the generated schema, as the next step init prints."""
    return _envdrift(
        ["validate", ".env", "--schema", "settings:Settings", "--no-check-encryption", "--ci"],
        cwd,
        env,
    )


def _app_env(integration_env: dict[str, str], *names: str) -> dict[str, str]:
    """The application's environment: Python's default int limit, none of ``names`` set."""
    env = dict(integration_env)
    for name in ("PYTHONINTMAXSTRDIGITS", *names):
        env.pop(name, None)
    return env


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


class TestLongDigitValue:
    """#1006: a digit string too long for an ``int`` field becomes a ``str`` field."""

    @pytest.mark.parametrize(
        ("limit", "digits"),
        [(None, 5000), ("0", 4301), ("640", 641)],
        ids=["default-limit", "limit-disabled", "limit-lowered"],
    )
    def test_init_writes_a_str_field_the_application_loads(
        self, tmp_path: Path, integration_env: dict[str, str], limit: str | None, digits: int
    ) -> None:
        """init exited 1 on the value, or wrote an ``int`` literal that does not compile."""
        value = "1" * digits
        (tmp_path / ".env").write_text(f"PORT={value}\n", encoding="utf-8")
        init_env = _app_env(integration_env, "PORT")
        if limit is not None:
            init_env["PYTHONINTMAXSTRDIGITS"] = limit

        init = _envdrift(["init", ".env", "--output", "settings.py"], tmp_path, init_env)

        assert init.returncode == 0, _output(init)
        app_env = _app_env(integration_env, "PORT")
        # The application gets the value exactly as written, as a ``str``.
        loaded = _import_settings(
            tmp_path, app_env, f"settings.Settings().PORT == {'1'!r} * {digits}"
        )
        assert loaded.returncode == 0, _output(loaded)
        assert loaded.stdout.strip() == "True"
        validate = _validate(tmp_path, app_env)
        assert validate.returncode == 0, _output(validate)
        assert "Validation PASSED" in _output(validate)

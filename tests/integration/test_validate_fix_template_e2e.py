"""The real ``envdrift validate --fix`` writes its template whole to a pipe (#1010).

Rich wrapped the template at 80 columns, its width when stdout is not a terminal, so a
long commented default was cut after its ``# `` and pasted into ``.env`` as a live,
cut-off assignment. The unit tests cover markup and defaults that span lines.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from envdrift.core.parser import EnvParser

pytestmark = [pytest.mark.integration]

_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str
    OPTIONAL_URL: str = Field(
        default="https://example.com/callback?client=envdrift-service-production&state=x",
        description="Where the OAuth provider sends users back after they sign in to the app",
    )
"""


def test_validate_fix_writes_a_long_commented_default_on_one_line(
    tmp_path: Path, envdrift_cmd: list[str], integration_env: dict[str, str]
) -> None:
    (tmp_path / "fix_e2e_1010.py").write_text(_SETTINGS, encoding="utf-8")
    (tmp_path / ".env").write_text("", encoding="utf-8")
    env = {k: v for k, v in integration_env.items() if k not in ("COLUMNS", "LINES")}

    result = subprocess.run(
        [*envdrift_cmd, "validate", ".env", "--schema", "fix_e2e_1010:Settings", "--fix"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    template = result.stdout.split("Fix template:\n", 1)[1]
    assert (
        "# OPTIONAL_URL=https://example.com/callback?client=envdrift-service-production&state=x"
        in template.splitlines()
    )
    assert {k: v.value for k, v in EnvParser().parse_string(template).variables.items()} == {
        "DATABASE_URL": ""
    }

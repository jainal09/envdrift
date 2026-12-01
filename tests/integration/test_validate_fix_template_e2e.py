"""The real ``envdrift validate --fix`` writes its template whole to a pipe (#1010).

Rich wrapped the template at 80 columns, its width when stdout is not a terminal, so a
long commented default was cut after its ``# `` and pasted into ``.env`` as a live,
cut-off assignment. The unit tests cover markup and defaults that span lines.

It also writes a name python-dotenv reads only in single quotes in them, so the filled
template binds it in the app: bare, ``MY KEY=`` bound nothing and ``A=B=`` bound ``A``
(#951 review).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from dotenv import dotenv_values

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader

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


_QUOTED_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    spaced: str = Field(alias="MY KEY")
    equals: str = Field(alias="A=B")
"""


def _envdrift(
    envdrift_cmd: list[str], env: dict[str, str], cwd: Path, *args: str
) -> subprocess.CompletedProcess[str]:
    """Run the real CLI in ``cwd``."""
    return subprocess.run(
        [*envdrift_cmd, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def test_validate_fix_quotes_a_name_so_the_filled_template_binds_it(
    tmp_path: Path, envdrift_cmd: list[str], integration_env: dict[str, str]
) -> None:
    (tmp_path / "fix_e2e_quoted.py").write_text(_QUOTED_SETTINGS, encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")
    schema = "fix_e2e_quoted:Settings"

    fix = _envdrift(
        envdrift_cmd, integration_env, tmp_path, "validate", ".env", "-s", schema, "--fix"
    )

    assert fix.returncode == 0, fix.stdout + fix.stderr
    template = fix.stdout.split("Fix template:\n", 1)[1]
    filled = [line + "filled" if line.endswith("=") else line for line in template.splitlines()]
    env_file.write_text("\n".join(filled) + "\n", encoding="utf-8")
    assert dotenv_values(env_file) == {"A=B": "filled", "MY KEY": "filled"}
    settings = SchemaLoader().load(schema, tmp_path)
    assert settings(_env_file=env_file).model_dump() == {"spaced": "filled", "equals": "filled"}
    check = _envdrift(
        envdrift_cmd, integration_env, tmp_path, "validate", ".env", "-s", schema, "--ci"
    )
    assert check.returncode == 0, check.stdout + check.stderr

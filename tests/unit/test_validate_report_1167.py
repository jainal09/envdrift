"""The validate report offers ``--fix`` only when it would write a template (#1167).

A failing report used to end with ``Run with --fix`` whenever there was any
error. That hint also appeared after ``--fix`` had already printed the template,
and on a failure that has no missing variable, where ``--fix`` writes nothing.
Extra-variable warnings were appended while walking a set, so their order
followed the process hash seed.

These tests run the real ``validate`` command.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import NamedTuple

import pytest
from typer.testing import CliRunner

from envdrift.cli import app

runner = CliRunner()

HINT = "Run with --fix to generate template for missing variables."
_EXTRA_WARNING = re.compile(r"Extra variable '([^']+)' not in schema")


def _names_out_of_order() -> list[str]:
    """Names whose set iteration is not sorted under this process's hash seed."""
    for count in range(3, 12):
        names = [f"VAR_{letter}" for letter in "abcdefghijk"[:count]]
        if list(set(names)) != sorted(names):
            return names
    raise AssertionError("no set of these names iterates out of sorted order")


def _write_schema(tmp_path: Path, source: str, module: str = "report_1167") -> None:
    (tmp_path / f"{module}.py").write_text(source, encoding="utf-8")


def _validate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_text: str, *args: str
) -> tuple[int, str]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "200")
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    result = runner.invoke(app, ["validate", ".env", "--schema", "report_1167:Settings", *args])
    output = " ".join(result.output.split())
    return result.exit_code, output


_TYPE_ERROR = """\
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    PORT: int
"""

_MISSING = """\
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str
    PORT: int
"""

_OPTIONAL = """\
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str
    PORT: int = 8080
"""

_EXTRA_FORBID = """\
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="forbid")
    APP_NAME: str
"""


def _extra_warn(policy: str) -> str:
    return f"""\
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="{policy}")
    APP_NAME: str
"""


_OPTIONAL_AND_REQUIRED = """\
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str
    PORT: int
    NICKNAME: str = "vault"
"""


class _FixHintCase(NamedTuple):
    schema: str
    env_text: str
    exit_code: int
    section: str
    expect_hint: bool
    template_snippet: str | None = None


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(
            _FixHintCase(_TYPE_ERROR, "PORT=nope\n", 1, "TYPE ERRORS", False),
            id="type-error",
        ),
        pytest.param(
            _FixHintCase(_EXTRA_FORBID, "APP_NAME=ok\nZEBRA=1\n", 1, "EXTRA VARIABLES", False),
            id="forbidden-extra",
        ),
        pytest.param(
            _FixHintCase(_MISSING, "PORT=nope\n", 1, "MISSING REQUIRED", True, "APP_NAME="),
            id="missing-required",
        ),
        pytest.param(
            _FixHintCase(
                _OPTIONAL_AND_REQUIRED,
                "APP_NAME=ok\nPORT=nope\n",
                1,
                "TYPE ERRORS",
                True,
                "# NICKNAME=vault",
            ),
            id="missing-optional-beside-type-error",
        ),
        pytest.param(
            _FixHintCase(_OPTIONAL, "APP_NAME=ok\n", 0, "PASSED", False),
            id="optional-only-passing",
        ),
    ],
)
def test_fix_hint_and_template_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: _FixHintCase
) -> None:
    """Offer ``--fix`` only on failed reports with missing variables, never after ``--fix``."""
    _write_schema(tmp_path, case.schema)

    code, output = _validate(tmp_path, monkeypatch, case.env_text, "--ci", "--no-check-encryption")
    assert code == case.exit_code, output
    assert case.section in output
    assert (HINT in output) is case.expect_hint
    assert "Fix template:" not in output

    code, output = _validate(
        tmp_path, monkeypatch, case.env_text, "--ci", "--fix", "--no-check-encryption"
    )
    assert code == case.exit_code, output
    assert HINT not in output
    if case.template_snippet is None:
        assert "Fix template:" not in output
    else:
        assert "Fix template:" in output
        assert case.template_snippet in output


@pytest.mark.parametrize("policy", ["ignore", "allow"])
def test_extra_warnings_follow_name_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, policy: str
) -> None:
    names = _names_out_of_order()
    _write_schema(tmp_path, _extra_warn(policy))
    env = "APP_NAME=ok\n" + "".join(f"{name}=1\n" for name in names)
    code, output = _validate(tmp_path, monkeypatch, env, "--ci", "--no-check-encryption")
    assert code == 0, output
    found = _EXTRA_WARNING.findall(output)
    assert found == sorted(names), output

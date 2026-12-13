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


def test_type_error_does_not_offer_fix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_schema(tmp_path, _TYPE_ERROR)
    code, output = _validate(tmp_path, monkeypatch, "PORT=nope\n", "--ci", "--no-check-encryption")
    assert code == 1, output
    assert "TYPE ERRORS" in output
    assert HINT not in output
    assert "Fix template:" not in output

    code, output = _validate(
        tmp_path, monkeypatch, "PORT=nope\n", "--ci", "--fix", "--no-check-encryption"
    )
    assert code == 1, output
    assert HINT not in output
    assert "Fix template:" not in output


def test_forbidden_extra_does_not_offer_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_schema(tmp_path, _EXTRA_FORBID)
    code, output = _validate(
        tmp_path, monkeypatch, "APP_NAME=ok\nZEBRA=1\n", "--ci", "--no-check-encryption"
    )
    assert code == 1, output
    assert "EXTRA VARIABLES" in output
    assert HINT not in output


def test_missing_variables_offer_fix_until_it_is_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_schema(tmp_path, _MISSING)
    code, output = _validate(tmp_path, monkeypatch, "PORT=nope\n", "--ci", "--no-check-encryption")
    assert code == 1, output
    assert "MISSING REQUIRED" in output
    assert HINT in output
    assert "Fix template:" not in output

    code, output = _validate(
        tmp_path, monkeypatch, "PORT=nope\n", "--ci", "--fix", "--no-check-encryption"
    )
    assert code == 1, output
    assert "Fix template:" in output
    assert "APP_NAME=" in output
    assert HINT not in output


_OPTIONAL_AND_REQUIRED = """\
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str
    PORT: int
    NICKNAME: str = "vault"
"""


def test_missing_optional_beside_a_type_error_still_offers_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A defaulted gap is part of the template, so the hint stays while the file fails."""
    _write_schema(tmp_path, _OPTIONAL_AND_REQUIRED)
    code, output = _validate(
        tmp_path, monkeypatch, "APP_NAME=ok\nPORT=nope\n", "--ci", "--no-check-encryption"
    )
    assert code == 1, output
    assert HINT in output

    code, output = _validate(
        tmp_path,
        monkeypatch,
        "APP_NAME=ok\nPORT=nope\n",
        "--ci",
        "--fix",
        "--no-check-encryption",
    )
    assert code == 1, output
    assert "Fix template:" in output
    assert "# NICKNAME=vault" in output
    assert HINT not in output


def test_optional_only_gap_does_not_offer_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A passing file with a defaulted gap is valid, so ``--fix`` writes nothing."""
    _write_schema(tmp_path, _OPTIONAL)
    code, output = _validate(
        tmp_path, monkeypatch, "APP_NAME=ok\n", "--ci", "--no-check-encryption"
    )
    assert code == 0, output
    assert "PASSED" in output
    assert HINT not in output

    code, output = _validate(
        tmp_path, monkeypatch, "APP_NAME=ok\n", "--ci", "--fix", "--no-check-encryption"
    )
    assert code == 0, output
    assert HINT not in output
    assert "Fix template:" not in output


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

"""``validate --fix`` prints its template exactly as built, and comments every line of a default.

Rich wrapped the template at the console width, 80 columns when output is not a terminal.
A long commented default broke right after the ``# ``, so pasted into ``.env`` the
optional default was a live assignment with its value cut short. Rich also read ``[...]``
in a default or a description as markup. A default or a description spanning lines left
its later lines uncommented, so they were live too (#1010).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.parser import EnvParser

runner = CliRunner()

SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str
    OPTIONAL_URL: str = Field(
        default="https://example.com/callback?client=envdrift-service-production&state=x",
        description="Where the OAuth provider sends users back after they sign in to the app",
    )
    STYLED: str = Field(default="[bold]x[/bold]", description="Shown as [red]red[/red] :warning:")
    CERT: str = Field(default="line1\\nEXTRA=2", description="Two lines\\nLEAKED=1")
"""

LONG_DEFAULT_LINE = (
    "# OPTIONAL_URL=https://example.com/callback?client=envdrift-service-production&state=x"
)


def template_of(output: str) -> str:
    """The text after the ``Fix template:`` heading."""
    return output.split("Fix template:\n", 1)[1]


def test_the_template_is_printed_whole_and_literal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "80")  # what Rich uses when stdout is not a terminal
    (tmp_path / "fix_1010.py").write_text(SETTINGS, encoding="utf-8")
    (tmp_path / ".env").write_text("", encoding="utf-8")

    result = runner.invoke(app, ["validate", ".env", "--schema", "fix_1010:Settings", "--fix"])

    assert result.exit_code == 0, result.output
    template = template_of(result.output)
    lines = template.splitlines()
    assert LONG_DEFAULT_LINE in lines
    assert "# STYLED=[bold]x[/bold]" in lines
    assert "# Shown as [red]red[/red] :warning:" in lines
    assert lines[lines.index("# Two lines") :][:2] == ["# Two lines", "# LEAKED=1"]
    assert lines[lines.index("# CERT=line1") :][:2] == ["# CERT=line1", "# EXTRA=2"]
    # Pasted into a file, the only assignment is the required variable's.
    assert {k: v.value for k, v in EnvParser().parse_string(template).variables.items()} == {
        "DATABASE_URL": ""
    }

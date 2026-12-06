"""``validate --fix`` prints its template exactly as built, and comments every line of a default.

Rich wrapped the template at the console width, 80 columns when output is not a terminal.
A long commented default broke right after the ``# ``, so pasted into ``.env`` the
optional default was a live assignment with its value cut short. Rich also read ``[...]``
in a default or a description as markup. A default or a description spanning lines left
its later lines uncommented, so they were live too (#1010).

The template writes each variable under the name its field binds to (#951), but wrote that
name bare. python-dotenv reads a key with whitespace, ``=`` or ``#`` in it only in single
quotes: ``MY KEY=`` bound nothing, and ``A=B=`` bound ``A``. A name no spelling holds got a
line that bound nothing too (#951 review). ``AliasPath("PAYLOAD", "token")`` reads its field
from inside the JSON value of ``PAYLOAD``: a filled ``PAYLOAD=`` line failed to load.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from dotenv import dotenv_values
from pydantic import AliasChoices, AliasPath, Field, create_model
from pydantic_settings import BaseSettings
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import Validator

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


FACTORY_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    NEEDED: str
    TAGS: list[str] = Field(default_factory=list)
    HOSTS: list[str] = Field(default_factory=lambda: ["edge"], description="Where it sends")
"""


def test_a_default_factory_is_named_not_shown_as_pydantic_undefined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pydantic keeps ``PydanticUndefined`` as the default of a field with a ``default_factory``.

    ``-v`` printed ``TAGS (default: PydanticUndefined)``, and the template
    ``# TAGS=PydanticUndefined``, which, uncommented, set ``TAGS`` to that text. The factory
    is named, not called to show it: it is the app's code, whose result can differ on every
    call or be a secret (#1099).
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "fix_1099.py").write_text(FACTORY_SETTINGS, encoding="utf-8")
    (tmp_path / ".env").write_text("", encoding="utf-8")

    result = runner.invoke(
        app, ["validate", ".env", "--schema", "fix_1099:Settings", "--fix", "-v"]
    )

    assert result.exit_code == 0, result.output
    assert "PydanticUndefined" not in result.output
    shown = " ".join(result.output.split())
    assert (
        "MISSING OPTIONAL VARIABLES (have defaults): * HOSTS (default: from default_factory) "
        "* TAGS (default: from default_factory)" in shown
    ), shown
    lines = template_of(result.output).splitlines()
    optional = lines[lines.index("# Missing optional variables (have defaults):") + 1 :]
    assert optional[:7] == [
        "# Where it sends",
        "# default: from default_factory",
        "# HOSTS=",
        "",
        "# default: from default_factory",
        "# TAGS=",
        "",
    ], lines


def test_showing_a_default_factory_never_calls_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """``-v`` and the ``--fix`` template name a ``default_factory`` without calling it (#1099).

    No model is built here, so any call would be one of theirs.
    """
    from rich.console import Console

    from envdrift.core.validator import ValidationResult
    from envdrift.output import rich as rich_output

    calls: list[str] = []

    def make_tags() -> list[str]:
        calls.append("called")
        return ["made"]

    settings = create_model(
        "Settings", __base__=BaseSettings, TAGS=(list[str], Field(default_factory=make_tags))
    )
    schema = SchemaLoader().extract_metadata(settings)
    result = ValidationResult(valid=False, missing_optional={"TAGS"})
    shown = io.StringIO()
    monkeypatch.setattr(rich_output, "console", Console(file=shown, no_color=True, width=200))

    template = Validator().generate_fix_template(result, schema)
    rich_output.print_validation_result(result, Path(".env"), schema, verbose=True)

    assert calls == []
    assert template.splitlines() == [
        "# Missing optional variables (have defaults):",
        "# default: from default_factory",
        "# TAGS=",
    ]
    assert "* TAGS (default: from default_factory)" in shown.getvalue()


@pytest.mark.parametrize(
    ("kind", "label"),
    [
        ("no-field", ""),
        ("default", " (default: 8080)"),
        ("default-factory", " (default: from default_factory)"),
        ("neither", ""),
    ],
)
def test_the_verbose_default_label(kind: str, label: str) -> None:
    """What ``-v`` writes after a missing optional variable, for each kind of default."""
    from envdrift.core.schema import FieldMetadata
    from envdrift.output.rich import _default_label

    field_meta = FieldMetadata(
        name="PORT",
        required=False,
        sensitive=False,
        default=8080 if kind == "default" else None,
        description=None,
        field_type=int,
        annotation="int",
        default_factory=list if kind == "default-factory" else None,
    )

    assert _default_label(None if kind == "no-field" else field_meta) == label


QUOTED_SETTINGS = """\
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    spaced: str = Field(alias="MY KEY")
    hashed: str = Field(alias="A#B")
    equals: str = Field(alias="A=B")
    secret: str = Field(alias="MY SECRET", json_schema_extra={"sensitive": True})
    chosen: str = Field(validation_alias=AliasChoices("IT'S ME", "ITS_ME"))
    optional: str = Field(default="dflt", alias="OPT KEY")
"""


def fill_in(template: str) -> str:
    """The template as its user fills it in: a value after each ``=``, the default uncommented."""
    lines = []
    for line in template.splitlines():
        if line.startswith("# ") and line.endswith("=dflt"):
            line = line.removeprefix("# ").removesuffix("dflt") + "mine"
        elif not line.startswith("#") and line.endswith("="):
            line += "filled"
        lines.append(line)
    return "\n".join(lines) + "\n"


def template_for(settings: type[BaseSettings]) -> str:
    """The real template for ``settings`` when its .env file is empty."""
    schema = SchemaLoader().extract_metadata(settings)
    validator = Validator()
    missing = validator.validate(EnvParser().parse_string(""), schema, check_encryption=False)
    return validator.generate_fix_template(missing, schema)


def test_a_filled_template_binds_a_name_dotenv_reads_only_in_quotes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "fix_quoted_951.py").write_text(QUOTED_SETTINGS, encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")

    result = runner.invoke(
        app, ["validate", ".env", "--schema", "fix_quoted_951:Settings", "--fix"]
    )

    assert result.exit_code == 0, result.output
    lines = template_of(result.output).splitlines()
    assert "'MY KEY'=" in lines
    assert "'MY SECRET'=\"encrypted:YOUR_VALUE_HERE\"" in lines
    assert "ITS_ME=" in lines  # the first choice cannot be written, the second binds
    assert "# 'OPT KEY'=dflt" in lines
    env_file.write_text(fill_in(template_of(result.output)), encoding="utf-8")
    # python-dotenv reads each name, and no other: written bare, ``A=B=filled`` set ``A``.
    assert dotenv_values(env_file) == {
        "A=B": "filled",
        "A#B": "filled",
        "ITS_ME": "filled",
        "MY SECRET": "encrypted:YOUR_VALUE_HERE",
        "MY KEY": "filled",
        "OPT KEY": "mine",
    }
    # The app, loading the file through pydantic-settings' dotenv source, gets every value.
    settings = SchemaLoader().load("fix_quoted_951:Settings", tmp_path)
    assert settings(_env_file=env_file).model_dump() == {
        "spaced": "filled",
        "hashed": "filled",
        "equals": "filled",
        "secret": "encrypted:YOUR_VALUE_HERE",
        "chosen": "filled",
        "optional": "mine",
    }
    check = runner.invoke(app, ["validate", ".env", "--schema", "fix_quoted_951:Settings", "--ci"])
    assert check.exit_code == 0, check.output


# Names python-dotenv reads only in single quotes, and a bare one that is not an identifier.
WRITABLE_NAMES = [
    "MY KEY",
    "A#B",
    "A=B",
    "#LEADING_HASH",
    'A"B',
    "TAB\tKEY",
    "NBSP\u00a0KEY",
    " PADDED ",
    "export X",
    "O'BRIEN",
    "LINE\nBREAK",
]


@pytest.mark.parametrize("name", WRITABLE_NAMES)
def test_a_filled_template_line_binds_its_name_in_every_reader(tmp_path: Path, name: str) -> None:
    settings = create_model("Settings", __base__=BaseSettings, value=(str, Field(alias=name)))
    env_file = tmp_path / ".env"

    env_file.write_text(fill_in(template_for(settings)), encoding="utf-8")

    assert dotenv_values(env_file) == {name: "filled"}
    variables = EnvParser().parse(env_file, lenient=True).variables
    assert {key: var.value for key, var in variables.items()} == {name: "filled"}
    assert settings(_env_file=env_file).model_dump() == {"value": "filled"}


# A ``'`` with whitespace, ``=`` or ``#``, a leading ``'``, and a carriage return, which
# reading the file turns into a newline: no .env line sets these names.
UNWRITABLE_NAMES = ["O'B RIEN", "A'=B", "'LEADING_QUOTE", "CR\rKEY"]


@pytest.mark.parametrize("name", UNWRITABLE_NAMES)
def test_a_name_no_env_line_holds_gets_a_comment_and_no_line(name: str) -> None:
    settings = create_model("Settings", __base__=BaseSettings, value=(str, Field(alias=name)))

    template = template_for(settings)

    assert (
        f"# value is not in this template: python-dotenv cannot read {name!r} as a .env key"
        in template.splitlines()
    )
    # Pasted into a file, the template sets nothing, and nothing in it fails to parse.
    assert dotenv_values(stream=io.StringIO(template)) == {}
    parsed = EnvParser().parse_string(template, lenient=True)
    assert (parsed.variables, parsed.unparsed_lines) == ({}, [])


def test_a_commented_line_stays_a_comment_for_a_name_that_spans_lines() -> None:
    """A quoted key can span lines: ``# 'LINE`` left ``BREAK'=`` live after it."""
    settings = create_model(
        "Settings",
        __base__=BaseSettings,
        value=(str | None, Field(default=None, alias="LINE\nBREAK")),
    )

    template = template_for(settings)

    assert dotenv_values(stream=io.StringIO(template)) == {}
    parsed = EnvParser().parse_string(template, lenient=True)
    assert (parsed.variables, parsed.unparsed_lines) == ({}, [])
    # Uncommented, its lines bind the name.
    uncommented = "\n".join(line.removeprefix("# ") for line in template.splitlines()[1:])
    assert dotenv_values(stream=io.StringIO(uncommented)) == {"LINE\nBREAK": ""}


def test_an_optional_field_no_env_line_holds_gets_the_comment_too() -> None:
    settings = create_model(
        "Settings", __base__=BaseSettings, value=(str, Field(default="dflt", alias="O'B RIEN"))
    )

    template = template_for(settings)

    assert template.splitlines()[:2] == [
        "# Missing optional variables (have defaults):",
        '# value is not in this template: python-dotenv cannot read "O\'B RIEN" as a .env key',
    ]


@pytest.mark.parametrize(
    ("alias", "key"),
    [
        (AliasChoices(AliasPath("PAYLOAD", "token"), "TOKEN"), "TOKEN"),
        (AliasChoices(AliasPath("PAYLOAD", 0), "TOKEN"), "TOKEN"),
        (AliasPath("PAYLOAD"), "PAYLOAD"),
        (AliasChoices(AliasPath("PAYLOAD"), "TOKEN"), "PAYLOAD"),
        # pydantic-settings reads names in any case here, so `payload` is the nested PAYLOAD.
        (AliasChoices(AliasPath("PAYLOAD", "token"), "payload", "TOKEN"), "TOKEN"),
    ],
    ids=["nested-key", "nested-index", "path-of-one", "choice-path-of-one", "other-case"],
)
def test_a_filled_template_line_binds_a_field_an_alias_path_names(
    tmp_path: Path, alias: AliasChoices | AliasPath, key: str
) -> None:
    """The template wrote ``PAYLOAD=`` for ``AliasPath("PAYLOAD", "token")``, the first choice.

    pydantic-settings reads such a field from inside the JSON value of ``PAYLOAD``, so the
    filled file did not load: it raised ``SettingsError`` reading ``filled`` as JSON. The
    template writes the first choice a plain value binds, as a path of one name does.
    """
    settings = create_model(
        "Settings", __base__=BaseSettings, token=(str, Field(validation_alias=alias))
    )
    env_file = tmp_path / ".env"

    template = template_for(settings)
    env_file.write_text(fill_in(template), encoding="utf-8")

    assert f"{key}=" in template.splitlines(), template
    assert settings(_env_file=env_file).model_dump() == {"token": "filled"}


@pytest.mark.parametrize("default", [..., "dflt"], ids=["required", "optional"])
def test_a_field_only_a_json_value_sets_gets_a_comment_and_no_line(default: object) -> None:
    settings = create_model(
        "Settings",
        __base__=BaseSettings,
        token=(str, Field(default, validation_alias=AliasPath("PAYLOAD", "token"))),
    )

    template = template_for(settings)

    note = "# token is not in this template: pydantic-settings reads it only from inside"
    assert f"{note} a JSON value of 'PAYLOAD'" in template.splitlines(), template
    assert dotenv_values(stream=io.StringIO(template)) == {}

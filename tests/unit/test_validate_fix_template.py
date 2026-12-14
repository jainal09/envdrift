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
from datetime import timedelta
from enum import Enum
from pathlib import Path
from typing import Any

import pytest
from dotenv import dotenv_values
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    Field,
    SecretStr,
    ValidationError,
    create_model,
    field_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import Validator
from tests.validator_helpers import _without_env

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
    # In the quotes python-dotenv reads both lines back from, once they are uncommented.
    assert lines[lines.index("# CERT='line1") :][:2] == ["# CERT='line1", "# EXTRA=2'"]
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


class _Point(BaseModel):
    x: int = 1
    y: int = 2


class _Color(Enum):
    RED = "red"


class _TypedDefaults(BaseSettings):
    """One optional field for each kind of default, and the line the template writes for it."""

    tags: list[str] = ["a", "b"]
    limits: dict[str, int] = {"cpu": 2}
    pair: tuple[int, int] = (1, 2)
    origin: _Point = _Point()
    color: _Color = _Color.RED
    blob: bytes = b"abc"
    debug: bool = True
    timeout: timedelta = timedelta(seconds=30)
    # A default of another type than the field's: BaseSettings validates it into a Path.
    data_dir: Path = Field(default="/data")  # pyrefly: ignore[bad-assignment]
    # Texts python-dotenv reads otherwise when bare: `` #`` starts a comment there, the
    # spaces around a bare value are dropped, and quotes around it are taken off.
    label: str = "changeme #1"
    sep: str = ", "
    quoted: str = '"x"'
    motto: str = 'it\'s "fine" #1'


_DEFAULT_LINES = {
    "tags": '# tags=["a", "b"]',
    "limits": '# limits={"cpu": 2}',
    "pair": "# pair=[1, 2]",
    "origin": '# origin={"x": 1, "y": 2}',
    "color": "# color=red",
    "blob": "# blob=abc",
    # str() of these reads back as the default, so they stay as they were.
    "debug": "# debug=True",
    "timeout": "# timeout=0:00:30",
    "data_dir": "# data_dir=/data",
    # Bare, these loaded as ``changeme``, ``,``, ``x`` and ``it's "fine"``: each is written
    # in the quotes python-dotenv reads it back from.
    "label": "# label='changeme #1'",
    "sep": "# sep=', '",
    "quoted": """# quoted='"x"'""",
    "motto": r'''# motto="it's \"fine\" #1"''',
}
_NOT_SHOWN = "# default: not shown (validate found no .env text the app reads back as it)"


@pytest.mark.parametrize("name", list(_DEFAULT_LINES))
def test_an_uncommented_default_loads_as_the_field_s_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """The template wrote each default with ``str()``: ``# tags=['a', 'b']`` (#1165).

    Uncommented, that line stopped the app (``SettingsError``: a complex field is read as
    JSON), as ``Color.RED`` did for an Enum (its value is ``red``), and ``b'abc'`` loaded as
    other bytes. Each line is loaded by the real settings class, on its own.
    """
    _without_env(monkeypatch, *_DEFAULT_LINES)
    env_file = tmp_path / ".env"
    template = template_for(_TypedDefaults).splitlines()
    line = next(line for line in template if line.startswith(f"# {name}="))

    env_file.write_text(line.removeprefix("# ") + "\n", encoding="utf-8")
    loaded = _TypedDefaults(_env_file=env_file)

    assert loaded.model_fields_set == {name}
    assert loaded.model_dump() == _TypedDefaults(_env_file=None).model_dump()
    assert line == _DEFAULT_LINES[name]


class _LineEndDefaults(BaseSettings):
    eol: str = "\r\n"
    banner: str = "a\r\nb"
    lines: str = "a\nb"


def test_a_default_with_a_carriage_return_loads_back_with_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The template's own lines end in ``\\n``, so a literal carriage return did not survive.

    ``eol: str = "\\r\\n"`` was written in single quotes over two comment lines, and loaded
    as ``"\\n"`` once they were uncommented. It is written as its escape in double quotes,
    which python-dotenv reads back. The whole template is uncommented and loaded.
    """
    _without_env(monkeypatch, *_LineEndDefaults.model_fields)
    env_file = tmp_path / ".env"
    template = template_for(_LineEndDefaults)

    assert "\r" not in template
    lines = [line for line in template.splitlines() if not line.startswith("# Missing")]
    env_file.write_bytes("\n".join(line.removeprefix("# ") for line in lines).encode())
    loaded = _LineEndDefaults(_env_file=env_file)

    assert loaded.model_fields_set == set(_LineEndDefaults.model_fields)
    assert loaded.model_dump() == _LineEndDefaults(_env_file=None).model_dump()


class _UnshownDefaults(BaseSettings):
    model_config = SettingsConfigDict(enable_decoding=False)

    password: SecretStr = SecretStr("dev-password")
    port: int = Field(default="eighty", validate_default=False)  # pyrefly: ignore[bad-assignment]
    count: int = Field(default="5", validate_default=False)  # pyrefly: ignore[bad-assignment]
    anything: Any = "abc"
    hosts: list[str] = ["a"]


@pytest.mark.parametrize(
    ("name", "old_text", "old_text_loads"),
    [
        # The mask of a secret, which the app takes as the secret itself.
        ("password", "**********", True),
        # A default its own type rejects: the app holds it unvalidated.
        ("port", "eighty", False),
        # A default its type would coerce, held unvalidated too: ``count=5`` loads as the
        # integer, where the app held the text.
        ("count", "5", True),
        # With decoding off the app gives the list field the text, which is no list.
        ("hosts", "['a']", False),
    ],
)
def test_a_default_no_text_reads_back_as_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, old_text: str, old_text_loads: bool
) -> None:
    """``# password=**********`` passed validate, and the app ran with that password (#1165).

    The template shows a default only as text the app reads back as that default. The text
    it wrote for each of these stops the app, or loads as another value.
    """
    _without_env(monkeypatch, *_UnshownDefaults.model_fields)
    env_file = tmp_path / ".env"
    env_file.write_text(f"{name}={old_text}\n", encoding="utf-8")
    if old_text_loads:
        default = getattr(_UnshownDefaults(_env_file=None), name)
        assert getattr(_UnshownDefaults(_env_file=env_file), name) != default
    else:
        with pytest.raises(ValidationError):
            _UnshownDefaults(_env_file=env_file)

    template = template_for(_UnshownDefaults).splitlines()

    at = template.index(f"# {name}=")
    assert template[at - 1] == _NOT_SHOWN
    assert old_text not in "\n".join(template)


def test_a_default_of_a_type_validate_does_not_check_is_not_shown() -> None:
    """validate has no reading of text for ``Any``, so it cannot tell the default reads back."""
    template = template_for(_UnshownDefaults).splitlines()

    assert template[template.index("# anything=") - 1] == _NOT_SHOWN


class _ExpandedDefault(BaseSettings):
    data_dir: str = "${ENVDRIFT_NO_SUCH_VARIABLE}/data"


def test_a_default_python_dotenv_expands_in_every_spelling_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """python-dotenv expands ``${NAME}`` bare and in either quotes, so no line holds the text.

    Written as it is, the line loads as another value: the name is not set, and the app
    reads ``/data``.
    """
    _without_env(monkeypatch, "data_dir", "ENVDRIFT_NO_SUCH_VARIABLE")
    env_file = tmp_path / ".env"
    env_file.write_text("data_dir=${ENVDRIFT_NO_SUCH_VARIABLE}/data\n", encoding="utf-8")
    assert _ExpandedDefault(_env_file=env_file).data_dir == "/data"

    template = template_for(_ExpandedDefault).splitlines()

    assert template[template.index("# data_dir=") - 1] == _NOT_SHOWN
    assert "ENVDRIFT_NO_SUCH_VARIABLE" not in "\n".join(template)


class _HexBytesDefault(BaseSettings):
    model_config = SettingsConfigDict(val_json_bytes="hex")

    blob: bytes = b"ab"


class _HexBytesBothWaysDefault(BaseSettings):
    model_config = SettingsConfigDict(val_json_bytes="hex", ser_json_bytes="hex")

    blob: bytes = b"ab"


class _Base64BytesDefault(BaseSettings):
    model_config = SettingsConfigDict(val_json_bytes="base64")

    blob: bytes = b"ab"


class _UpperCasedUnvalidatedDefault(BaseSettings):
    model_config = SettingsConfigDict(str_to_upper=True, validate_default=False)

    blob: str = "abc"


class _StrippedUnvalidatedDefault(BaseSettings):
    model_config = SettingsConfigDict(str_strip_whitespace=True, validate_default=False)

    blob: str = " x "


class _ValidatorOverUnvalidatedDefault(BaseSettings):
    model_config = SettingsConfigDict(validate_default=False)

    blob: str = "abc"

    @field_validator("blob")
    @classmethod
    def _doubled(cls, value: str) -> str:
        return value * 2


@pytest.mark.parametrize(
    ("settings", "old_line"),
    [
        # ``ab`` is hex for one byte there: the app loaded b"\xab", with no error.
        (_HexBytesDefault, "blob=ab"),
        (_HexBytesBothWaysDefault, "blob=ab"),
        (_Base64BytesDefault, "blob=ab"),
        # The app holds these defaults as written, and changes the text it reads.
        (_UpperCasedUnvalidatedDefault, "blob=abc"),
        (_StrippedUnvalidatedDefault, "blob=' x '"),
        (_ValidatorOverUnvalidatedDefault, "blob=abc"),
    ],
    ids=["hex", "hex-both-ways", "base64", "upper-cased", "stripped", "field-validator"],
)
def test_a_default_the_model_s_own_configuration_reads_otherwise_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings: type[BaseSettings], old_line: str
) -> None:
    """The text was checked against the field's type alone, not as the model reads it.

    With ``val_json_bytes="hex"`` the template wrote ``# blob=ab`` for ``b"ab"``, and the
    app that uncommented it ran with ``b"\xab"``. Each of these lines loads as another
    value, or stops the app: the template gives the name with no value.
    """
    _without_env(monkeypatch, "blob")
    env_file = tmp_path / ".env"
    env_file.write_text(old_line + "\n", encoding="utf-8")
    default = settings(_env_file=None).blob  # pyrefly: ignore[missing-attribute]
    try:
        assert settings(_env_file=env_file).blob != default  # pyrefly: ignore[missing-attribute]
    except ValidationError:
        pass

    template = template_for(settings).splitlines()

    assert template[template.index("# blob=") - 1] == _NOT_SHOWN
    assert old_line not in "\n".join(template)


class _UpperCasedDefault(BaseSettings):
    model_config = SettingsConfigDict(str_to_upper=True)

    blob: str = "abc"


def test_a_default_the_model_s_own_configuration_reads_back_is_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A text the model reads back as the default it holds is still shown.

    ``BaseSettings`` validates a default, so this model holds ``ABC`` and reads ``abc`` as
    ``ABC`` too.
    """
    _without_env(monkeypatch, "blob")
    env_file = tmp_path / ".env"
    env_file.write_text("blob=abc\n", encoding="utf-8")
    assert _UpperCasedDefault(_env_file=env_file).blob == _UpperCasedDefault(_env_file=None).blob

    assert "# blob=abc" in template_for(_UpperCasedDefault).splitlines()


class _RejectedDefault(BaseSettings):
    retries: int = "many"  # pyrefly: ignore[bad-assignment]


def test_a_default_its_own_type_rejects_is_not_shown() -> None:
    """``retries: int = "many"`` stops the app that reads no ``retries``: there is no default.

    ``BaseSettings`` validates a default, and this one raises there. The template gives
    the name with no value, and validate does not stop on the error.
    """
    with pytest.raises(ValidationError):
        _RejectedDefault(_env_file=None)

    template = template_for(_RejectedDefault).splitlines()

    assert template[template.index("# retries=") - 1] == _NOT_SHOWN
    assert "many" not in "\n".join(template)


TYPED_SETTINGS = """\
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    app_name: str
    tags: list[str] = ["a", "b"]
"""


def test_validate_passes_the_file_its_own_template_makes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Filled in and uncommented, the template failed the validate that wrote it (#1165)."""
    monkeypatch.chdir(tmp_path)
    _without_env(monkeypatch, "app_name", "tags")
    (tmp_path / "fix_1165.py").write_text(TYPED_SETTINGS, encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")
    command = ["validate", ".env", "--schema", "fix_1165:Settings", "--no-check-encryption"]

    first = runner.invoke(app, [*command, "--fix"])
    assert first.exit_code == 0, first.output
    template = template_of(first.output).splitlines()
    assert '# tags=["a", "b"]' in template, template
    filled = [
        line.removeprefix("# ") + ("x" if line == "app_name=" else "")
        for line in template
        if "=" in line
    ]
    env_file.write_text("\n".join(filled) + "\n", encoding="utf-8")
    second = runner.invoke(app, [*command, "--ci"])

    assert second.exit_code == 0, second.output
    assert "Validation PASSED" in " ".join(second.output.split())

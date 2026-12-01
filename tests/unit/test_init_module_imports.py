"""``init`` writes a settings module that compiles and imports, or fails loudly (#1042).

Every test runs the real ``init`` (the CLI, and where it matters the public
``envdrift.api.init``) and then imports the module it wrote, so the checks are
about what the application gets: a digit string too long for an ``int`` field
(#1006), a ``.env`` path that ends the class docstring early (#1007), and a
key that Python folds to a reserved name such as ``model_config`` (#1011).
"""

from __future__ import annotations

import importlib.util
import inspect
import itertools
import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner

from envdrift.api import init as api_init
from envdrift.cli import app
from envdrift.cli_commands.init_cmd import (
    _module_header,
    _needs_sanitizing,
    _sanitize_identifier,
)

runner = CliRunner()

_module_names = (f"_envdrift_init_module_{n}" for n in itertools.count())


def _load(path: Path) -> ModuleType:
    """Import a generated settings module for real, under a fresh module name."""
    spec = importlib.util.spec_from_file_location(next(_module_names), path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _generate(env_file: Path, output: Path, entrypoint: str) -> None:
    """Run ``init`` through the CLI or the public API, and require success."""
    if entrypoint == "cli":
        result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])
        assert result.exit_code == 0, result.output
    else:
        assert api_init(env_file, output) == output


def _class_from_header(env_file: Path) -> type:
    """Compile and run the module preamble rendered for ``env_file``; return its class."""
    source = "\n".join([*_module_header("Settings", env_file), "    FOO: str", ""])
    namespace: dict[str, object] = {}
    exec(compile(source, "<generated>", "exec", dont_inherit=True), namespace)  # noqa: S102
    settings_cls = namespace["Settings"]
    assert isinstance(settings_cls, type)
    return settings_cls


@pytest.fixture
def int_max_str_digits() -> Iterator[Callable[[int], None]]:
    """Change Python's int-string digit limit for one test, and restore it after."""
    original = sys.get_int_max_str_digits()
    yield sys.set_int_max_str_digits
    sys.set_int_max_str_digits(original)


# --- #1006: a digit string too long for an int field --------------------------------


@pytest.mark.parametrize("entrypoint", ["cli", "api"])
def test_digit_string_longer_than_4300_digits_is_a_str_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entrypoint: str
) -> None:
    """#1006: ``PORT=<5000 digits>`` failed with "Exceeds the limit (4300 digits)"."""
    monkeypatch.delenv("PORT", raising=False)
    value = "1" * 5000
    env_file = tmp_path / ".env"
    env_file.write_text(f"PORT={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, entrypoint)

    assert "    PORT: str\n" in output.read_text(encoding="utf-8")
    assert value == _load(output).Settings().PORT


@pytest.mark.parametrize(
    ("digits", "type_hint"), [(4300, "int"), (4301, "str")], ids=["4300-int", "4301-str"]
)
def test_int_fields_stop_at_the_longest_number_pydantic_loads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    int_max_str_digits: Callable[[int], None],
    digits: int,
    type_hint: str,
) -> None:
    """#1006: 4300 digits is still an ``int`` with a default; one more is a ``str``.

    Python's default limit is set first: a run started with a lower
    ``PYTHONINTMAXSTRDIGITS`` would make even the 4300-digit value a ``str``.
    """
    int_max_str_digits(sys.int_info.default_max_str_digits)
    monkeypatch.delenv("BIG_NUMBER", raising=False)
    value = "7" * digits
    env_file = tmp_path / ".env"
    env_file.write_text(f"BIG_NUMBER={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, "cli")

    source = output.read_text(encoding="utf-8")
    settings = _load(output).Settings()
    if type_hint == "int":
        assert f"    BIG_NUMBER: int = {value}\n" in source
        assert int(value) == settings.BIG_NUMBER
    else:
        assert "    BIG_NUMBER: str\n" in source
        assert value == settings.BIG_NUMBER


def test_lowered_python_digit_limit_makes_a_str_field_not_a_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    int_max_str_digits: Callable[[int], None],
) -> None:
    """#1006: under ``sys.set_int_max_str_digits(640)`` init exited 1 on 641 digits."""
    monkeypatch.delenv("BIG_NUMBER", raising=False)
    value = "7" * 641
    env_file = tmp_path / ".env"
    env_file.write_text(f"BIG_NUMBER={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"
    int_max_str_digits(640)

    result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])

    assert result.exit_code == 0, result.output
    assert "    BIG_NUMBER: str\n" in output.read_text(encoding="utf-8")
    assert value == _load(output).Settings().BIG_NUMBER


def test_disabled_python_digit_limit_still_writes_a_module_that_compiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    int_max_str_digits: Callable[[int], None],
) -> None:
    """#1006: with no limit, init wrote a 4301-digit ``int`` literal and exited 0.

    An interpreter with the default limit cannot compile that literal, so the
    application's import failed with a SyntaxError.
    """
    monkeypatch.delenv("BIG_NUMBER", raising=False)
    value = "7" * 4301
    env_file = tmp_path / ".env"
    env_file.write_text(f"BIG_NUMBER={value}\n", encoding="utf-8")
    output = tmp_path / "settings.py"
    int_max_str_digits(0)

    result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])

    # The application imports the module with Python's default limit.
    int_max_str_digits(sys.int_info.default_max_str_digits)
    assert result.exit_code == 0, result.output
    assert "    BIG_NUMBER: str\n" in output.read_text(encoding="utf-8")
    assert value == _load(output).Settings().BIG_NUMBER


# --- #1007: the .env path in the class docstring ------------------------------------

_POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason='a Windows file name cannot hold "')


@_POSIX_ONLY
@pytest.mark.parametrize("entrypoint", ["cli", "api"])
@pytest.mark.parametrize(
    "directory",
    ['quote dir"""x', 'x"""\n    open("INJECTED", "w").close()\n    """'],
    ids=["issue-path", "code-in-path"],
)
def test_triple_quotes_in_the_env_path_stay_inside_the_docstring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entrypoint: str, directory: str
) -> None:
    """#1007: ``\"\"\"`` in the path ended the class docstring, and init still exited 0.

    The module did not compile, or, for a directory name that holds code, ran
    that code when the application imported it.
    """
    monkeypatch.chdir(tmp_path)  # where the code in the name would leave its file
    monkeypatch.delenv("APP_NAME", raising=False)
    env_file = tmp_path / directory / ".env"
    env_file.parent.mkdir()
    env_file.write_text("APP_NAME=shop\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, entrypoint)

    settings_cls = _load(output).Settings
    shown = str(env_file).replace("\n", "\\n")  # the docstring shows a newline as its escape
    assert settings_cls.__doc__ == f"Settings generated from {shown}."
    assert settings_cls.model_config["env_file"] == str(env_file)
    assert settings_cls().APP_NAME == "shop"
    assert not (tmp_path / "INJECTED").exists()


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("C:\\Users\\x\\.env", "C:\\Users\\x\\.env"),
        ('q"""uote.env', 'q"""uote.env'),
        ("car\rret.env", "car\\rret.env"),
        ("new\nline.env", "new\\nline.env"),
        ("ta\tb.env", "ta\\tb.env"),
        ("line\u2028separator.env", "line\\u2028separator.env"),
    ],
    ids=["backslashes", "triple-quote", "carriage-return", "newline", "tab", "line-separator"],
)
def test_the_docstring_shows_the_env_path_the_same_on_every_python(name: str, shown: str) -> None:
    """#1007: the docstring shows the path on one line, a control character as its escape.

    Written as is, a carriage return would read as a newline in source, and
    Python 3.13 and later rewrite a docstring as they compile it: each tab
    becomes spaces, and the indent after each newline is dropped.
    ``inspect.cleandoc`` makes the same changes on any Python, so the check
    holds on 3.11 and 3.12 too. No file is created, so every platform runs
    every name.
    """
    expected = f"Settings generated from {shown}."
    settings_cls = _class_from_header(Path(name))

    assert settings_cls.__doc__ == expected
    assert inspect.cleandoc(expected) == expected
    assert settings_cls.model_config["env_file"] == str(Path(name))


def test_an_undecodable_byte_in_the_env_path_keeps_the_class_importable() -> None:
    """#1007: a lone surrogate, an undecodable byte in a file name, cannot be in a docstring.

    ``type()`` encodes a class docstring as UTF-8, so the class would not build;
    its escape is shown as text instead, and ``env_file`` keeps the exact path.
    """
    settings_cls = _class_from_header(Path("bad\udcffbyte.env"))

    assert settings_cls.__doc__ == "Settings generated from bad\\udcffbyte.env."
    assert settings_cls.model_config["env_file"] == "bad\udcffbyte.env"


@pytest.mark.skipif(os.name == "nt", reason="a Windows file name is Unicode, never undecodable")
def test_api_init_writes_an_importable_module_for_an_undecodable_env_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#1007: init crashed with UnicodeEncodeError and left an empty settings.py.

    Through the API, which prints nothing, so only the module is checked.
    """
    monkeypatch.delenv("APP_NAME", raising=False)
    directory = tmp_path / os.fsdecode(b"bad\xffbyte")  # holds the surrogate "\udcff"
    try:
        directory.mkdir()
    except OSError:
        pytest.skip("this file system refuses a file name that is not UTF-8")
    env_file = directory / ".env"
    env_file.write_text("APP_NAME=shop\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    assert api_init(env_file, output) == output

    settings_cls = _load(output).Settings
    assert settings_cls.model_config["env_file"] == str(env_file)
    assert settings_cls().APP_NAME == "shop"


def _field_line_that_does_not_compile(*_args: object) -> str:
    """Stand in for any generator bug: a field line Python cannot compile."""
    return "    PORT: int = Field("


@pytest.mark.parametrize("existing", [None, "KEEP = 1\n"], ids=["new-output", "force-over-file"])
def test_cli_never_writes_a_module_that_does_not_compile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: str | None
) -> None:
    """#1007: fail closed. init exits 1, prints no ``[OK]``, and leaves no broken module.

    Only the field renderer is replaced, to produce source that cannot compile;
    the check under test is the real one. ``--force`` keeps the existing file.
    """
    monkeypatch.setattr(
        "envdrift.cli_commands.init_cmd._render_field_line", _field_line_that_does_not_compile
    )
    env_file = tmp_path / ".env"
    env_file.write_text("PORT=8080\n", encoding="utf-8")
    output = tmp_path / "settings.py"
    if existing is not None:
        output.write_text(existing, encoding="utf-8")

    result = runner.invoke(app, ["init", str(env_file), "--output", str(output), "--force"])

    assert result.exit_code == 1, result.output
    out = " ".join(result.output.split())
    assert "The generated settings module does not compile, so it was not written" in out
    assert "[OK]" not in out
    if existing is None:
        assert not output.exists()
    else:
        assert output.read_text(encoding="utf-8") == existing


def test_api_init_raises_instead_of_writing_a_module_that_does_not_compile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#1007: ``envdrift.api.init`` raises ``ValueError`` and writes nothing."""
    monkeypatch.setattr(
        "envdrift.cli_commands.init_cmd._render_field_line", _field_line_that_does_not_compile
    )
    env_file = tmp_path / ".env"
    env_file.write_text("PORT=8080\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    with pytest.raises(ValueError, match="does not compile, so it was not written"):
        api_init(env_file, output)

    assert not output.exists()


@pytest.mark.parametrize(
    "key",
    ["A\u0f33", "B\u2e2f", "X\u00b2"],
    ids=["tibetan-half-zero", "vertical-tilde", "superscript-two"],
)
def test_init_writes_a_module_that_imports_or_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """#1007: for any key, init writes a module that imports, or exits 1 and writes nothing.

    No identifier may hold these characters, yet the sanitizer kept them: init
    wrote a module with a SyntaxError and exited 0.
    """
    monkeypatch.delenv("APP_NAME", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(f"{key}=1\nAPP_NAME=shop\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    result = runner.invoke(app, ["init", str(env_file), "--output", str(output)])

    if result.exit_code == 0:
        assert _load(output).Settings().APP_NAME == "shop"
    else:
        assert result.exit_code == 1, result.output
        assert "does not compile" in " ".join(result.output.split())
        assert not output.exists()


# --- #1011: a key that Python folds to a reserved name -------------------------------


def _fullwidth(text: str) -> str:
    """``text`` in fullwidth letters, which Python NFKC-folds back to ASCII."""
    return "".join(chr(ord(char) + 0xFEE0) for char in text)


@pytest.mark.parametrize("entrypoint", ["cli", "api"])
def test_a_key_that_folds_to_model_config_keeps_the_module_importable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entrypoint: str
) -> None:
    """#1011: ``model_config`` in fullwidth letters replaced the class's own config.

    Written bare, Python folded the field name to ``model_config``, so the import
    failed with "'FieldInfo' object is not iterable"; init still exited 0.
    """
    monkeypatch.delenv("APP_NAME", raising=False)
    key = _fullwidth("model") + "_config"
    env_file = tmp_path / ".env"
    env_file.write_text(f"{key}=1\nAPP_NAME=shop\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, entrypoint)

    settings_cls = _load(output).Settings
    assert settings_cls.model_fields["field_model_config"].alias == key
    assert settings_cls.model_config["env_file"] == str(env_file)
    assert settings_cls.model_config["extra"] == "forbid"
    settings = settings_cls()
    assert (settings.field_model_config, settings.APP_NAME) == (1, "shop")


@pytest.mark.parametrize(
    ("key", "attribute"),
    [
        (_fullwidth("model") + "_dump", "field_model_dump"),
        (_fullwidth("model") + "-dump", "field_model_dump"),
        (_fullwidth("schema"), "field_schema"),
        (_fullwidth("class"), "class_"),
        (_fullwidth("None"), "None_"),
    ],
    ids=["protected-namespace", "non-identifier", "basesettings-attribute", "keyword", "constant"],
)
def test_a_key_that_folds_to_a_reserved_name_or_keyword_is_aliased(
    tmp_path: Path, key: str, attribute: str
) -> None:
    """#1011: the reserved-name and keyword checks compared the key as written.

    The field Python bound was the folded name: ``model_dump`` failed the import,
    ``schema`` shadowed the pydantic method, and ``class``/``None`` became fields
    no code can name.
    """
    env_file = tmp_path / ".env"
    env_file.write_text(f"{key}=1\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, "cli")

    settings_cls = _load(output).Settings
    assert list(settings_cls.model_fields) == [attribute]
    assert settings_cls.model_fields[attribute].alias == key
    assert getattr(settings_cls(), attribute) == 1


def test_ascii_and_fullwidth_model_config_stay_two_bound_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#1011: both keys fold to ``model_config``; each gets its own aliased field."""
    monkeypatch.delenv("model_config", raising=False)
    key = _fullwidth("model") + "_config"
    env_file = tmp_path / ".env"
    env_file.write_text(f"model_config=1\n{key}=2\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, "cli")

    settings_cls = _load(output).Settings
    aliases = {name: info.alias for name, info in settings_cls.model_fields.items()}
    assert aliases == {"field_model_config": "model_config", "field_model_config_": key}
    settings = settings_cls()
    assert (settings.field_model_config, settings.field_model_config_) == (1, 2)


def test_a_class_name_that_folds_to_a_keyword_is_rejected(tmp_path: Path) -> None:
    """#1011: ``--class-name`` in fullwidth ``class`` defined a class named ``class``.

    No code can import that name, and the ``validate`` command init suggested
    failed with "Class ... not found"; init now refuses it before writing.
    """
    env_file = tmp_path / ".env"
    env_file.write_text("APP_NAME=shop\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    result = runner.invoke(
        app, ["init", str(env_file), "--output", str(output), "--class-name", _fullwidth("class")]
    )

    assert result.exit_code == 1, result.output
    assert "Invalid class name" in " ".join(result.output.split())
    assert not output.exists()


@pytest.mark.parametrize(
    ("name", "sanitized"),
    [(_fullwidth("model") + "_config", "field_model_config"), (_fullwidth("class"), "class_")],
    ids=["reserved", "keyword"],
)
def test_names_are_checked_and_sanitized_as_python_folds_them(name: str, sanitized: str) -> None:
    """#1011: both checks see the NFKC fold, the name Python binds, not the name as written."""
    assert _needs_sanitizing(name)
    assert _sanitize_identifier(name) == sanitized


# --- #1082: a key named after a name the generated class body uses -------------------

# Built by concatenation so push protection never sees a whole secret literal.
_STRIPE_LIVE = "sk_" + "live_" + "0" * 24


@pytest.mark.parametrize(
    ("content", "values"),
    [
        ("Field=1\nSECRET_KEY=abc\n", {"Field": 1, "SECRET_KEY": "abc"}),
        ("int=5\nPORT=8080\n", {"int": 5, "PORT": 8080}),
        ("bool=true\nDEBUG=false\n", {"bool": True, "DEBUG": False}),
        (f"str={_STRIPE_LIVE}\nAPP_NAME=shop\n", {"str": _STRIPE_LIVE, "APP_NAME": "shop"}),
        (f"{_fullwidth('int')}=5\nPORT=8080\n", {_fullwidth("int"): 5, "PORT": 8080}),
    ],
    ids=["Field", "int", "bool", "sensitive-str", "fullwidth-int"],
)
def test_a_key_named_after_a_name_the_module_evaluates_keeps_it_importable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, values: dict[str, object]
) -> None:
    """#1082: ``Field: int = 1`` or ``int: int = 5`` rebound a name the class body uses.

    The module has no ``from __future__ import annotations``, so a later field's
    ``Field(...)`` call, or its ``int``/``bool``/``str`` annotation, read the value:
    the import failed ("'int' object is not callable", "unevaluable-type-annotation")
    while init exited 0.
    """
    for name in values:
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(content, encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, "cli")

    settings = _load(output).Settings()
    assert settings.model_dump(by_alias=True) == values


# --- #1083: a key holding a character no identifier may hold -------------------------


@pytest.mark.parametrize(
    ("key", "attribute"),
    [("A༳", "A_"), ("Bⸯ", "B_"), ("༳X", "field__X")],
    ids=["tibetan-half-zero", "vertical-tilde", "leading"],
)
def test_a_character_no_identifier_may_hold_becomes_an_underscore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str, attribute: str
) -> None:
    """#1083: ``\\W`` kept characters ``str.isalnum()`` accepts but identifiers do not.

    U+0F33 is a number (category No) and U+2E2F a letter Unicode excludes from
    identifiers; the module did not compile, so init could write none for the key.
    """
    monkeypatch.delenv(key, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(f"{key}=1\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    _generate(env_file, output, "cli")

    settings_cls = _load(output).Settings
    assert list(settings_cls.model_fields) == [attribute]
    assert settings_cls.model_fields[attribute].alias == key
    assert getattr(settings_cls(), attribute) == 1


@pytest.mark.parametrize("class_name", ["Field", "int", "bool", "str"])
def test_a_class_may_have_a_name_the_module_evaluates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, class_name: str
) -> None:
    """#1082 renames such a field, but not a class: its name binds only once its body ran.

    The fields' ``Field(...)`` calls and ``int``/``str`` annotations run inside the class
    body, before the module binds the class name, so ``--class-name int`` is a valid
    module and must not be refused as an invalid class name.
    """
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("API_TOKEN", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(f"PORT=8080\nAPI_TOKEN={_STRIPE_LIVE}\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    result = runner.invoke(
        app, ["init", str(env_file), "--output", str(output), "--class-name", class_name]
    )

    assert result.exit_code == 0, result.output
    settings = getattr(_load(output), class_name)()
    assert settings.model_dump() == {"PORT": 8080, "API_TOKEN": _STRIPE_LIVE}


@pytest.mark.parametrize(
    ("class_name", "bound_name"),
    [
        ("schema", "schema"),
        ("copy", "copy"),
        ("model_x", "model_x"),
        ("model_config", "model_config"),
        ("_Settings", "_Settings"),
        ("__dict__", "__dict__"),
        (_fullwidth("schema"), "schema"),
    ],
    ids=[
        "schema",
        "copy",
        "model_x",
        "model_config",
        "leading-underscore",
        "module-dunder-dict",
        "fullwidth-schema",
    ],
)
def test_a_class_may_have_a_name_only_a_field_must_avoid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, class_name: str, bound_name: str
) -> None:
    """#1095: a leading ``_`` or a pydantic attribute name is refused for a field only.

    ``class schema(BaseSettings)``, ``class model_x(BaseSettings)`` and
    ``class _Settings(BaseSettings)`` are valid Python, import cleanly, and
    round-trip through the ``validate`` command ``init`` prints.
    """
    monkeypatch.delenv("X", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("X=1\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    result = runner.invoke(
        app, ["init", str(env_file), "--output", str(output), "--class-name", class_name]
    )

    out = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert f"--schema settings:{bound_name}" in out
    settings_cls = vars(_load(output))[bound_name]
    assert settings_cls().X == 1

    validated = runner.invoke(
        app,
        [
            "validate",
            str(env_file),
            "--schema",
            f"settings:{bound_name}",
            "--service-dir",
            str(tmp_path),
        ],
    )
    assert validated.exit_code == 0, validated.output
    assert "Validation PASSED" in " ".join(validated.output.split())


def test_a_fullwidth_class_name_is_written_and_printed_as_python_binds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#1085: Python binds a class written with a fullwidth S as ``Settings``.

    The printed command named the class as given, and failed with "Class ... not found".
    """
    monkeypatch.delenv("PORT", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("PORT=8080\n", encoding="utf-8")
    output = tmp_path / "settings.py"

    result = runner.invoke(
        app, ["init", str(env_file), "--output", str(output), "--class-name", "\uff33ettings"]
    )

    out = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert "--schema settings:Settings" in out
    assert "class Settings(BaseSettings):" in output.read_text(encoding="utf-8")
    assert _load(output).Settings().PORT == 8080

"""Schema generation command for envdrift."""

from __future__ import annotations

import keyword
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated

import typer
from pydantic_settings import BaseSettings

from envdrift.core.encryption import EncryptionDetector
from envdrift.core.parser import EnvParser
from envdrift.output.rich import console, print_error, print_success, print_warning
from envdrift.utils.shell import expansion_note, path_word, shell_word
from envdrift.utils.text import styled_text

# Pydantic protects the ``model_`` attribute namespace: a BaseModel/BaseSettings
# field whose name starts with this prefix either raises at import (``model_dump``
# -> "conflicts with member ... of protected namespace 'model_'") or silently
# shadows class machinery (``model_config`` -> the generated env binding is
# dropped). Such names must be sanitized + aliased exactly like keywords are.
_PROTECTED_NAMESPACE_PREFIX = "model_"

# Names already bound as attributes/methods on BaseSettings (and its BaseModel
# base) — ``schema``, ``copy``, ``dict``, ``json``, ``validate`` and the like.
# A field reusing one emits a "shadows an attribute in parent" warning and
# overrides real model machinery, so these are treated as unsafe too. Derived
# from the live class so the set tracks the installed pydantic rather than a
# hardcoded list (dunders excluded: never valid bare .env-key attribute names).
_RESERVED_ATTRIBUTES = frozenset(
    name for name in dir(BaseSettings) if not (name.startswith("__") and name.endswith("__"))
)

# pydantic-core refuses to parse an ``int`` field from a string of more digits
# than this ("exceeded maximum size", ``int_parsing_size``), whatever
# ``sys.get_int_max_str_digits()`` allows. It is also CPython's default limit.
_PYDANTIC_INT_MAX_DIGITS = 4300

# The names the generated class body evaluates: the ``Field(...)`` call and each
# type hint ``_infer_type`` writes. The module evaluates annotations as it runs, so
# a field bound under one of them (``int: int = 5``) would replace it for every
# field after it, and the import would fail (#1082).
_MODULE_NAMES = frozenset({"Field", "bool", "int", "str"})


def _is_pydantic_reserved(name: str) -> bool:
    """True when ``name`` collides with pydantic's reserved attribute namespace.

    Covers both the protected ``model_`` prefix and any concrete BaseSettings/
    BaseModel attribute (``schema``, ``copy``, ``dict``, ``json``, ``validate``,
    …). Used as a bare field name these either raise at import or silently shadow
    model internals, so they must be sanitized + aliased like keywords are. The
    name is compared NFKC-folded, as Python binds it: ``model_config`` written in
    fullwidth letters is ``model_config`` once compiled (#1011).
    """
    folded = _nfkc(name)
    return folded.startswith(_PROTECTED_NAMESPACE_PREFIX) or folded in _RESERVED_ATTRIBUTES


@dataclass
class SettingsGeneration:
    """Result of rendering a Settings module from an .env file."""

    source: str
    sensitive_vars: set[str] = field(default_factory=set)
    aliased_count: int = 0
    unparsed_lines: list[int] = field(default_factory=list)
    # The class name as Python binds it (NFKC-folded), so a printed command names it (#1085).
    class_name: str = "Settings"


def _sanitize_identifier(name: str) -> str:
    """Turn an arbitrary .env key into a valid, non-keyword, non-reserved identifier.

    Non-identifier characters become ``_``; a leading digit, a leading underscore,
    or an empty result gets a ``field_`` prefix; a Python keyword/soft-keyword
    gets a ``_`` suffix. A leading underscore arises when a key starts with a
    non-word character (e.g. ``.dotstart`` -> ``_dotstart``, ``🔑EMOJI`` ->
    ``_EMOJI``); Pydantic rejects such field names ("Fields must not use names
    with leading underscores"), so they need the prefix too. A name colliding
    with pydantic's reserved attribute namespace (``model_`` prefix, or a
    BaseSettings/BaseModel attribute such as ``schema``/``dict``) is given a
    ``field_`` prefix so it cannot raise at import or shadow model internals. The
    original name is preserved separately as a Pydantic alias so the schema still
    round-trips against the real environment variable. The key is NFKC-folded
    first, as Python folds the name it binds, so these checks see that name
    (#1011): ``class`` written in fullwidth letters becomes ``class_``, not a
    field named ``class``. A name the module itself evaluates (``Field``, ``int``,
    …) gets the ``field_`` prefix as well (#1082).
    """
    sanitized = _identifier_text(_nfkc(name))
    if not sanitized.isidentifier() or sanitized.startswith("_"):
        sanitized = f"field_{sanitized}"
    if _is_pydantic_reserved(sanitized) or sanitized in _MODULE_NAMES:
        sanitized = f"field_{sanitized}"
    while keyword.iskeyword(sanitized) or keyword.issoftkeyword(sanitized):
        sanitized = f"{sanitized}_"
    return sanitized


def _needs_sanitizing(name: str) -> bool:
    """True when ``name`` cannot be used as a bare Settings attribute name.

    Flags non-identifiers, a leading underscore (a valid Python identifier but
    one Pydantic rejects — "Fields must not use names with leading underscores"),
    Python keywords, and names colliding with pydantic's reserved attribute
    namespace (``model_`` prefix or a BaseSettings/BaseModel member) — all of
    which produce a broken or non-importable module if emitted as a bare field
    annotation. Python NFKC-folds an identifier when it compiles it, so all but
    the identifier check look at the folded name: written bare, ``model_config``
    in fullwidth letters would bind ``model_config`` and fail the import (#1011).
    """
    folded = _nfkc(name)
    return (
        not name.isidentifier()
        or folded.startswith("_")
        or keyword.iskeyword(folded)
        or _is_pydantic_reserved(folded)
    )


def _is_valid_class_name(name: str) -> bool:
    """True when Python can bind ``name`` in ``class <name>(BaseSettings):`` (#1095)."""
    return name.isidentifier() and not keyword.iskeyword(_nfkc(name))


def _identifier_text(name: str) -> str:
    """``name`` with ``_`` in place of each character no identifier may continue with.

    ``\\W`` is not that test: it keeps every character ``str.isalnum()`` accepts,
    such as U+0F33 (a number) or U+2E2F (a letter Unicode excludes from
    identifiers), and the module would not compile (#1083).
    """
    return "".join(char if f"a{char}".isidentifier() else "_" for char in name)


def _nfkc(name: str) -> str:
    """The form Python stores an identifier as — it NFKC-folds them at compile."""
    return unicodedata.normalize("NFKC", name)


def _resolve_field_name(var_name: str, used_folded: set[str]) -> tuple[str, str | None]:
    """Pick a unique, importable attribute name for ``var_name``.

    Returns ``(field_name, alias)`` where ``alias`` is the original env var name
    whenever the attribute Python ends up binding differs from it, so
    pydantic-settings still binds to the real variable. ``used_folded`` tracks the
    chosen names by their **NFKC-normalized** form and is updated in place.

    Python normalizes identifiers with NFKC at compile time, so two distinct keys
    that fold to the same identifier (NFC ``CAFÉ`` vs NFD ``CAFÉ``; the ligature
    ``ﬁle`` vs ``file``) would silently collapse to a single attribute on import,
    dropping one env var. Tracking the *folded* form makes the second one bump to
    a distinct name; aliasing it — and any key whose folded form differs from the
    raw key, or that was sanitized — preserves binding to the exact original key.
    """
    # A field bound under a name the module evaluates replaces it for every later
    # field (#1082). A class may have such a name: it binds only once its body ran.
    sanitize = _needs_sanitizing(var_name) or _nfkc(var_name) in _MODULE_NAMES
    field_name = _sanitize_identifier(var_name) if sanitize else var_name
    bumped = False
    while _nfkc(field_name) in used_folded:
        field_name = f"{field_name}_"
        bumped = True
    used_folded.add(_nfkc(field_name))
    # Alias whenever the attribute Python actually binds (the NFKC fold of the
    # written name) is not exactly the original key: a sanitize, a collision bump,
    # or NFKC folding a bare unicode name (ligature / NFD) all change it.
    alias = var_name if (sanitize or bumped or _nfkc(field_name) != var_name) else None
    return field_name, alias


def _infer_type(value: str) -> tuple[str, object | None]:
    """Infer a Python type hint and literal default from a raw .env value.

    Returns ``(type_hint, default)`` where ``default`` is ``None`` for values
    that should stay required (plain strings). Leading-zero digit strings stay
    strings so their values are preserved. ``str.isdigit()`` is True for some
    non-ASCII digits that ``int()`` rejects, so the ASCII guard avoids a crash.
    A digit string longer than ``_max_int_digits()`` stays a string too (#1006).
    """
    if value.lower() in ("true", "false"):
        return "bool", value.lower() == "true"
    if value.startswith("0") and value != "0":
        return "str", None
    if value.isascii() and value.isdigit() and len(value) <= _max_int_digits():
        return "int", int(value)
    return "str", None


def _max_int_digits() -> int:
    """The most digits a value can have and still become an ``int`` field (#1006).

    pydantic loads no longer number into an ``int`` field, and ``int()`` refuses
    more digits than ``sys.get_int_max_str_digits()`` allows (``0`` means no
    limit), which made ``init`` fail on the value. With that limit disabled, a
    longer default would be written as an ``int`` literal that does not compile
    where the default limit applies, so pydantic's limit caps it either way.
    """
    return min(_PYDANTIC_INT_MAX_DIGITS, sys.get_int_max_str_digits() or _PYDANTIC_INT_MAX_DIGITS)


def _field_call_args(
    default_val: object | None, alias: str | None, is_sensitive: bool
) -> list[str]:
    """Assemble the keyword arguments for a generated ``Field(...)`` call."""
    args: list[str] = []
    if alias is not None:
        args.append(f"alias={alias!r}")
    if default_val is not None and not is_sensitive:
        args.append(f"default={default_val!r}")
    if is_sensitive:
        args.append('json_schema_extra={"sensitive": True}')
    return args


def _render_field_line(
    field_name: str,
    type_hint: str,
    default_val: object | None,
    alias: str | None,
    is_sensitive: bool,
) -> str:
    """Render a single Settings field line for the generated module.

    Reaches for ``Field(...)`` only when metadata is needed (an alias for a
    non-identifier name or the sensitive marker); the common case stays the plain
    ``KEY: type`` / ``KEY: type = default`` form.
    """
    if alias is not None or is_sensitive:
        args = ", ".join(_field_call_args(default_val, alias, is_sensitive))
        return f"    {field_name}: {type_hint} = Field({args})"
    if default_val is not None:
        return f"    {field_name}: {type_hint} = {default_val!r}"
    return f"    {field_name}: {type_hint}"


def _docstring_text(text: str) -> str:
    """Escape ``text`` so the generated triple-quoted docstring shows it on one line.

    A backslash is escaped, or a Windows path (``C:\\Users\\…``) would make
    ``\\U``/``\\x`` look like a string escape and the module would fail to
    compile ("truncated \\UXXXXXXXX escape"). A double quote is escaped, or a
    path holding three of them would end the docstring early: the module would
    not compile, or would run the rest of the path as code (#1007).

    A character that is not printable is shown as its escape, as ``repr()``
    shows it, so the docstring reads the same on every Python. Python 3.13 and
    later rewrite a docstring as they compile it: each tab becomes spaces, and
    the indent after each newline is dropped. A lone surrogate (an undecodable
    byte in a file name) cannot be in a class docstring at all: ``type()``
    encodes the docstring as UTF-8 and the import fails.
    """
    escaped: list[str] = []
    for char in text:
        if char in '\\"':
            escaped.append(f"\\{char}")
        elif char.isprintable():
            escaped.append(char)
        else:
            escaped.append(f"\\{repr(char)[1:-1]}")
    return "".join(escaped)


def _module_header(class_name: str, env_file: Path) -> list[str]:
    """Build the static import/class/model_config preamble for the module.

    The ``env_file`` path is emitted with ``repr()`` so it survives as a correct
    Python literal: a Windows path (``C:\\new\\test``) or one containing quotes
    would otherwise be mangled by string-escape interpretation. The class
    docstring embeds the same path, escaped by ``_docstring_text``.
    """
    env_file_literal = repr(str(env_file))
    env_file_doc = _docstring_text(str(env_file))
    return [
        '"""Auto-generated Pydantic Settings class."""',
        "",
        "from pydantic import Field",
        "from pydantic_settings import BaseSettings, SettingsConfigDict",
        "",
        "",
        f"class {class_name}(BaseSettings):",
        f'    """Settings generated from {env_file_doc}."""',
        "",
        "    model_config = SettingsConfigDict(",
        f"        env_file={env_file_literal},",
        '        extra="forbid",',
        "    )",
        "",
    ]


def _detect_sensitive_vars(values: dict[str, str]) -> set[str]:
    """Return the set of variable names flagged sensitive by name or value."""
    detector = EncryptionDetector()
    return {
        name
        for name, value in values.items()
        if detector.is_name_sensitive(name) or detector.is_value_suspicious(value)
    }


def _render_fields(values: dict[str, str], sensitive_vars: set[str]) -> tuple[list[str], int]:
    """Render every Settings field line; return the lines and the alias count.

    Walks the variables in sorted order so output is deterministic, resolving each
    to a unique importable attribute name (with an alias when the .env key is a
    non-identifier, keyword, or collides) and an inferred type/default.
    """
    field_lines: list[str] = []
    aliased_count = 0
    used_folded: set[str] = set()
    for var_name, value in sorted(values.items()):
        field_name, alias = _resolve_field_name(var_name, used_folded)
        if alias is not None:
            aliased_count += 1
        type_hint, default_val = _infer_type(value)
        field_lines.append(
            _render_field_line(
                field_name, type_hint, default_val, alias, var_name in sensitive_vars
            )
        )
    return field_lines, aliased_count


def generate_settings_module(
    env_file: Path,
    class_name: str = "Settings",
    detect_sensitive: bool = True,
) -> SettingsGeneration:
    """Render a Pydantic ``BaseSettings`` module from an .env file.

    Shared by the ``init`` CLI command and the public ``envdrift.api.init`` so
    both entry points generate the same safe, importable Python.

    Guarantees the emitted module is importable AND complete (no key dropped):
      * ``class_name`` is validated as a real (non-keyword) identifier, and written
        NFKC-folded, the name Python binds the class under (#1085).
      * Every .env key becomes a field. A key the strict parser rejects
        (leading digit, dash, dot, non-ASCII letter) or that is a Python keyword
        is emitted with a sanitized attribute name plus a Pydantic ``alias`` so
        the schema still binds to the original environment variable; a valid
        non-ASCII identifier (``CAFÉ``) becomes a bare field unchanged.

    Raises:
        ValueError: If ``class_name`` is not a valid Python identifier, or the
            rendered module does not compile. It is then never returned, so no
            caller writes it.
    """
    if not _is_valid_class_name(class_name):
        raise ValueError(f"Invalid class name: {class_name!r} is not a valid Python identifier")
    # Python binds the NFKC fold of the name, so the module is written with it (#1085).
    class_name = _nfkc(class_name)

    # lenient=True so non-identifier / non-ASCII keys are recovered and emitted
    # (sanitized + aliased) rather than dropped; ``validate`` parses the same way
    # so the round-trip holds.
    env = EnvParser().parse(env_file, lenient=True)
    all_values: dict[str, str] = {name: var.value for name, var in env.variables.items()}
    sensitive_vars = _detect_sensitive_vars(all_values) if detect_sensitive else set()

    field_lines, aliased_count = _render_fields(all_values, sensitive_vars)
    lines = [*_module_header(class_name, env_file), *field_lines, ""]
    source = "\n".join(lines)
    _require_compilable(source)

    return SettingsGeneration(
        source=source,
        sensitive_vars=sensitive_vars,
        aliased_count=aliased_count,
        unparsed_lines=env.unparsed_lines.copy(),
        class_name=class_name,
    )


def _require_compilable(source: str) -> None:
    """Raise ``ValueError`` unless the rendered module ``source`` compiles (#1007).

    Fail closed: a module that does not compile can never be imported, so it
    must never be written and reported as generated. ``dont_inherit`` keeps this
    module's own ``__future__`` imports out, so the source compiles as it will
    on import.
    """
    try:
        compile(source, "<generated settings module>", "exec", dont_inherit=True)
    except (SyntaxError, ValueError) as exc:
        # SyntaxError: invalid code; ValueError: e.g. a character UTF-8 cannot
        # encode, which ``write_text`` would also refuse after creating the file.
        raise ValueError(
            f"The generated settings module does not compile, so it was not written: {exc}"
        ) from exc


def _print_generation_summary(result: SettingsGeneration) -> None:
    """Print the dim post-generation summary (sensitive + aliased counts).

    The names are the .env keys as written, so they are literal text: ``A[/x]_TOKEN``
    raised ``MarkupError`` after the module was written, and init exited 1 (#1084).
    """
    if result.unparsed_lines:
        line_numbers = ", ".join(str(line) for line in result.unparsed_lines)
        print_warning(
            "Skipped unparsable non-comment content on .env line(s) "
            f"{line_numbers}; the generated schema omits those lines"
        )
    if result.sensitive_vars:
        names = ", ".join(sorted(result.sensitive_vars))
        console.print(
            styled_text(
                "[dim]Detected {} sensitive variable(s): {}[/dim]",
                len(result.sensitive_vars),
                names,
            )
        )
    if result.aliased_count:
        console.print(
            f"[dim]Aliased {result.aliased_count} variable(s) whose attribute name "
            "differs from the original (non-identifier, keyword, or name collision)[/dim]"
        )


def _print_next_step(env_file: Path, output: Path, class_name: str) -> None:
    """Point the user at the exact command to validate against the new schema.

    Tailored to the actual invocation: includes the env-file argument when it
    isn't the default ``.env`` (otherwise the suggestion would validate the wrong
    file), and ``--service-dir <parent>`` when ``--output`` is in a subdirectory
    (``validate`` defaults ``--service-dir`` to the cwd, so a project-root schema
    needs no flag; ``output.stem`` alone would drop the directory and fail). Each
    argument is one word for the user's shell, so the command is copy/paste-safe:
    an unquoted module name with a space split ``--schema`` in two (#1000), and a word
    that a Windows shell still changes in double quotes is warned about on the next line
    (``expansion_note``). The command is printed as literal text: a path holding ``[/x]``
    raised ``MarkupError`` after the module was written, and ``cfg[bold]`` was named
    ``cfg`` (#1084). Its line is never broken at the terminal's width, which cut the
    command short when it was copied.
    """
    cmd = "envdrift validate"
    if env_file != Path(".env"):
        cmd += f" {path_word(env_file)}"
    cmd += f" --schema {shell_word(f'{output.stem}:{class_name}')}"
    parent = output.parent
    if parent != Path():
        cmd += f" --service-dir {path_word(parent)}"
    console.print(
        styled_text("\n[bold]Next:[/bold] validate your .env against it — [cyan]{}[/cyan]", cmd),
        soft_wrap=True,
    )
    note = expansion_note(cmd)
    if note:
        console.print(styled_text("[yellow]Note:[/yellow]{}", note))


def _generate_or_exit(
    env_file: Path, class_name: str, detect_sensitive: bool
) -> SettingsGeneration:
    """Validate the env file exists and render the module, or exit nonzero.

    Surfaces a missing file, an invalid class name (which would produce a
    SyntaxError module) and a rendered module that does not compile as clean CLI
    errors instead of writing a broken file.
    """
    if not env_file.exists():
        print_error(f"ENV file not found: {env_file}")
        raise typer.Exit(code=1)
    try:
        return generate_settings_module(env_file, class_name, detect_sensitive)
    except (IsADirectoryError, ValueError) as exc:
        # IsADirectoryError: a directory passed instead of a file; ValueError: an
        # invalid class name, a non-UTF-8 / binary env file (#24, #25), or a
        # rendered module that does not compile (#1007).
        print_error(str(exc))
        raise typer.Exit(code=1) from exc


def init(
    env_file: Annotated[
        Path, typer.Argument(help="Path to .env file to generate schema from")
    ] = Path(".env"),
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Output file for Settings class")
    ] = Path("settings.py"),
    class_name: Annotated[
        str, typer.Option("--class-name", "-c", help="Name for the Settings class")
    ] = "Settings",
    detect_sensitive: Annotated[
        bool, typer.Option("--detect-sensitive", help="Auto-detect sensitive variables")
    ] = True,
    force: Annotated[
        bool, typer.Option("--force", "-f", help="Overwrite an existing output file")
    ] = False,
) -> None:
    """
    Generate a Pydantic BaseSettings subclass from variables in an .env file.

    Writes a Python module containing a Pydantic `BaseSettings` subclass with fields
    inferred from the .env variables. Detected sensitive variables are annotated
    with `json_schema_extra={"sensitive": True}` and fields without a sensible
    default are left required.

    Parameters:
        env_file (Path): Path to the source .env file.
        output (Path): Path to write the generated Python module (e.g., settings.py).
        class_name (str): Name to use for the generated `BaseSettings` subclass.
        detect_sensitive (bool): If true, attempt to auto-detect sensitive variables
            (by name and value) and mark them in the generated fields.
        force (bool): If true, overwrite an existing output file; otherwise the
            command errors when the output already exists.
    """
    result = _generate_or_exit(env_file, class_name, detect_sensitive)

    _write_init_output(result, output, force=force)
    _print_next_step(env_file, output, result.class_name)


def _write_init_output(result: SettingsGeneration, output: Path, *, force: bool) -> None:
    """Guard against clobbering an existing file, then write the module."""
    # Guard against clobbering an existing (possibly hand-edited) file.
    if output.exists() and not force:
        print_error(f"Output file already exists: {output} (use --force to overwrite)")
        raise typer.Exit(code=1)

    # encoding="utf-8" so a non-ASCII field name/value (e.g. a unicode-identifier
    # key) round-trips on platforms whose default text encoding is not UTF-8.
    try:
        output.write_text(result.source, encoding="utf-8")
    except OSError as exc:
        # A read-only / unwritable output path used to dump a raw PermissionError
        # traceback; surface it as a clean error instead (#443 #26).
        print_error(f"Could not write {output}: {exc}")
        raise typer.Exit(code=1) from exc
    print_success(f"Generated {output}")
    _print_generation_summary(result)

"""Validation logic for .env files against Pydantic schemas."""

from __future__ import annotations

import builtins
import contextlib
import copy
import inspect
import json
import re
import sys
import types
from collections.abc import Collection, Generator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple, NoReturn

from pydantic_settings import DotEnvSettingsSource, SettingsError
from pydantic_settings.sources.types import EnvNoneType
from pydantic_settings.sources.utils import parse_env_vars

from envdrift.core.encryption import EncryptionDetector, is_dotenvx_public_key_var
from envdrift.core.env_semantics import coerce_env_value, decoding_disabled, field_complexity
from envdrift.core.parser import (
    EncryptionStatus,
    EnvFile,
    EnvParser,
    EnvVar,
    strip_backtick_quotes,
)
from envdrift.core.schema import FieldMetadata, SchemaMetadata

if TYPE_CHECKING:
    from pydantic import ValidationError
    from pydantic_settings import BaseSettings

MODEL_ERROR_KEY = "__model__"


@dataclass
class ValidationResult:
    """Result of schema validation."""

    valid: bool
    missing_required: set[str] = field(default_factory=set)
    missing_optional: set[str] = field(default_factory=set)
    extra_vars: set[str] = field(default_factory=set)
    unencrypted_secrets: set[str] = field(default_factory=set)
    type_errors: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def has_errors(self) -> bool:
        """
        Return whether the validation contains any errors (exclude warnings).

        Checks for missing required variables, type errors, or extra variables
        present when the schema forbids extras. Unencrypted secrets are warnings,
        not errors - use `envdrift encrypt --check` for strict enforcement.

        Returns:
            True if any errors are present, False otherwise.
        """
        return bool(self.missing_required) or bool(self.type_errors) or bool(self.extra_vars)

    @property
    def error_count(self) -> int:
        """
        Compute the total number of validation error entries.

        Returns:
            int: Sum of missing required variables, type errors, and extra variables.
        """
        return len(self.missing_required) + len(self.type_errors) + len(self.extra_vars)

    @property
    def warning_count(self) -> int:
        """
        Compute the total number of warning entries.

        Combines explicit warnings, missing optional variables, and unencrypted secrets.

        Returns:
            The total count of warnings as an integer.
        """
        return len(self.warnings) + len(self.missing_optional) + len(self.unencrypted_secrets)


def _unparsed_line_warnings(env_file: EnvFile) -> list[str]:
    """Build diagnostics for non-comment content the parser omitted."""
    if not env_file.unparsed_lines:
        return []
    line_numbers = ", ".join(str(line) for line in env_file.unparsed_lines)
    return [
        "Could not parse non-comment content on .env line(s) "
        f"{line_numbers}; those lines were ignored"
    ]


def _normalize_env_name(name: str, case_sensitive: bool) -> str:
    """Return the environment lookup key for the model's case policy."""
    return name if case_sensitive else name.lower()


def _field_binding_names(fm: FieldMetadata) -> tuple[str, ...]:
    """Return declared binding names with legacy metadata fallbacks."""
    return fm.binding_names or (fm.env_name or fm.alias or fm.name,)


def _field_input_keys(fm: FieldMetadata) -> tuple[str, ...]:
    """Return model-input keys parallel to ``_field_binding_names(fm)``."""
    if fm.input_keys:
        return fm.input_keys
    return tuple(
        binding_name if fm.alias is not None else fm.name
        for binding_name in _field_binding_names(fm)
    )


def _nested_binding_for_input_key(fm: FieldMetadata, input_key: str) -> str | None:
    """Return the nested JSON binding name corresponding to ``input_key``, or None."""
    if not fm.nested_binding_names:
        return None
    for binding_name, candidate_key in zip(
        _field_binding_names(fm), _field_input_keys(fm), strict=False
    ):
        if candidate_key == input_key and binding_name in fm.nested_binding_names:
            return binding_name
    return None


def _field_lookup_keys(fm: FieldMetadata, case_sensitive: bool = False) -> tuple[str, ...]:
    """Return every normalized env-var name a schema field can bind to.

    ``binding_names`` is extracted from pydantic-settings configuration in
    first-match-wins order. The legacy single-name fields preserve manually
    constructed metadata.
    """
    return tuple(_normalize_env_name(name, case_sensitive) for name in _field_binding_names(fm))


def _bound_env_binding(
    fm: FieldMetadata,
    env_by_name: dict[str, EnvVar],
    case_sensitive: bool = False,
    ignore_empty: bool = False,
) -> tuple[str, EnvVar] | None:
    """Return the declared name and value of the first matching candidate."""
    for binding_name in _field_binding_names(fm):
        lookup_key = _normalize_env_name(binding_name, case_sensitive)
        env_var = env_by_name.get(lookup_key)
        if env_var is None or (ignore_empty and env_var.value == ""):
            continue
        return binding_name, env_var
    return None


def _bound_env_var(
    fm: FieldMetadata,
    env_by_name: dict[str, EnvVar],
    case_sensitive: bool = False,
    ignore_empty: bool = False,
) -> EnvVar | None:
    """Return the first candidate value pydantic-settings would bind."""
    binding = _bound_env_binding(fm, env_by_name, case_sensitive, ignore_empty)
    return binding[1] if binding is not None else None


def _nested_prefixes_for_field(fm: FieldMetadata, schema: SchemaMetadata) -> tuple[str, ...]:
    """Normalized ``<binding><delimiter>`` prefixes for a complex field, or ``()``."""
    delim = schema.env_nested_delimiter
    if not delim or not field_complexity(fm.field_type, fm.type_metadata)[0]:
        return ()
    norm_delim = _normalize_env_name(delim, schema.case_sensitive)
    return tuple(
        f"{lookup_key}{norm_delim}" for lookup_key in _field_lookup_keys(fm, schema.case_sensitive)
    )


def _nested_env_vars_for_field(
    fm: FieldMetadata,
    env_by_name: Mapping[str, EnvVar],
    schema: SchemaMetadata,
) -> list[EnvVar]:
    """Env vars matching ``fm`` via ``env_nested_delimiter`` (respecting ``env_ignore_empty``)."""
    prefixes = _nested_prefixes_for_field(fm, schema)
    if not prefixes:
        return []
    return [
        ev
        for norm_name, ev in env_by_name.items()
        if norm_name.startswith(prefixes) and not (schema.env_ignore_empty and ev.value == "")
    ]


class _ParsedDotEnvSource(DotEnvSettingsSource):
    """In-memory ``DotEnvSettingsSource`` over envdrift's already-parsed variables."""

    def __init__(
        self, settings_cls: type[BaseSettings], raw_vars: Mapping[str, str | None]
    ) -> None:
        self._raw_vars = raw_vars
        super().__init__(settings_cls, env_file=None)

    def _load_env_vars(self) -> Mapping[str, str | None]:
        return parse_env_vars(
            self._raw_vars,
            self.case_sensitive,
            self.env_ignore_empty,
            self.env_parse_none_str,
        )

    def resolve_field(self, field_name: str) -> tuple[bool, str, Any]:
        """Resolve one field exactly as ``PydanticBaseEnvSettingsSource.__call__`` does."""
        field_info = self.settings_cls.model_fields[field_name]
        field_value, field_key, value_is_complex = self._get_resolved_field_value(
            field_info, field_name
        )
        field_value = self.prepare_field_value(
            field_name, field_info, field_value, value_is_complex
        )
        if field_value is None:
            return False, field_key, None
        if self.env_parse_none_str is not None:
            if isinstance(field_value, dict):
                field_value = self._replace_env_none_type_values(field_value)
            elif isinstance(field_value, EnvNoneType):
                field_value = None
        if not self.case_sensitive and isinstance(field_value, dict):
            field_value = self._replace_field_names_case_insensitively(field_info, field_value)
        return True, field_key, field_value


# The line ends the parser splits a file at, as python-dotenv does; other Unicode line
# boundaries are part of a line.
_LINE_ENDS = re.compile(r"\r\n|\r|\n")


def _comment_lines(text: str) -> list[str]:
    """``text`` as comment lines, one for each line it spans, so none of it is live (#1010)."""
    return [f"# {line}" for line in _LINE_ENDS.split(text)]


def _dotenv_key(name: str) -> str | None:
    """``name`` written as a .env key that python-dotenv reads back as ``name``, or None.

    python-dotenv reads a key bare up to whitespace, ``=`` or ``#``, or, when it starts with
    a ``'``, in single quotes that have no escapes. Written bare, ``MY KEY=`` bound nothing
    and ``A=B=`` bound ``A`` (#951 review). No spelling holds an empty name, a leading
    ``'``, a ``'`` in a name that needs the quotes, or a carriage return, which reading the
    file turns into a newline.
    """
    if EnvParser.UNQUOTED_KEY_PATTERN.fullmatch(name) and not name.startswith("'"):
        return name
    if name and "'" not in name and "\r" not in name:
        return f"'{name}'"
    return None


def _first_dotenv_key(names: tuple[str, ...]) -> str | None:
    """The first of a field's binding names that a .env file can hold, written as its key."""
    return next((key for name in names if (key := _dotenv_key(name)) is not None), None)


def _template_key(var_name: str, fm: FieldMetadata | None) -> tuple[str | None, list[str]]:
    """The key the --fix template writes ``var_name`` under, or None and the comment it writes.

    The key is the first of the field's binding names that a plain value binds and a .env
    file can hold. A name that holds the field only inside its JSON value is passed over:
    for ``AliasPath("PAYLOAD", "token")`` the template wrote ``PAYLOAD=``, and filled in,
    the file failed to load.
    """
    names = _field_binding_names(fm) if fm else (var_name,)
    nested = fm.nested_binding_names if fm else ()
    plain = tuple(name for name in names if name not in nested)
    env_key = _first_dotenv_key(plain)
    if env_key is not None:
        return env_key, []
    return None, _no_key_note(var_name, plain, nested)


def _no_key_note(var_name: str, names: tuple[str, ...], nested: tuple[str, ...]) -> list[str]:
    """Why the template sets ``var_name`` nowhere: no .env line binds a name it binds to.

    ``names`` are those python-dotenv cannot read as a key, ``nested`` those that hold the
    field only inside their JSON value.
    """
    reasons = []
    if names:
        spelled = " or ".join(repr(name) for name in dict.fromkeys(names))
        reasons.append(f"python-dotenv cannot read {spelled} as a .env key")
    if nested:
        spelled = " or ".join(repr(name) for name in dict.fromkeys(nested))
        reasons.append(f"pydantic-settings reads it only from inside a JSON value of {spelled}")
    return _comment_lines(f"{var_name} is not in this template: " + ", and ".join(reasons))


def _warn_leading_bom(env_file: EnvFile, result: ValidationResult) -> None:
    """Warn that the app may not see the first key of a BOM-saved file.

    The parser strips a leading UTF-8 BOM so the verdict is about the key
    the user wrote. Whether the running app agrees depends on ITS runtime,
    which envdrift cannot inspect: envdrift's own ``python-dotenv>=1.2.4``
    floor governs only envdrift's environment (often isolated: the
    installer's ~/.envdrift/venv, pipx, uv tool), while pydantic-settings
    itself accepts ``python-dotenv>=0.21.0``. A pydantic-settings app loads
    the real name only with python-dotenv >= 1.2.3 (which strips the BOM)
    or ``env_file_encoding='utf-8-sig'``. An older python-dotenv keeps a
    ``U+FEFF`` prefix on the key, a non-UTF-8 encoding decodes the BOM bytes
    into other characters (``latin-1`` gives three), and a shell sourcing the
    file does not set the key at all; each way the required field backed by
    it comes up missing at startup. So the warning states those conditions
    instead of asserting the app is safe (#486, #817).
    """
    if env_file.leading_bom:
        result.warnings.append(
            "File starts with a UTF-8 BOM. envdrift validated the first key "
            "under its real name, but a pydantic-settings app loads it that way "
            "only with python-dotenv >= 1.2.3 (pydantic-settings accepts "
            ">= 0.21.0) or env_file_encoding='utf-8-sig', and envdrift cannot "
            "see the app's python-dotenv version. With an older python-dotenv "
            "and the default encoding the key keeps an invisible '\\ufeff' "
            "prefix, a non-UTF-8 env_file_encoding decodes the BOM bytes into "
            "other characters in front of it, and a shell sourcing the file "
            "does not set it at all; each way, a required field backed by it "
            "comes up missing at startup. Re-save the file as UTF-8 without a "
            "BOM."
        )


def _index_env_variables(
    env_file: EnvFile, result: ValidationResult, case_sensitive: bool = False
) -> tuple[set[str], dict[str, EnvVar]]:
    """Index env vars using the schema's case-matching policy.

    Pydantic Settings defaults to case-insensitive matching. In that mode a
    case-only collision is surfaced as a warning instead of silently dropping
    a value (see issue #306), while the last value wins like Pydantic. With
    ``case_sensitive=True``, differently cased names stay distinct (#669).
    """
    env_names: set[str] = set()
    env_by_name: dict[str, EnvVar] = {}
    env_groups: dict[str, list[str]] = {}
    for name, env_var in env_file.variables.items():
        lookup_name = _normalize_env_name(name, case_sensitive)
        env_names.add(lookup_name)
        env_by_name[lookup_name] = env_var  # last-wins, mirroring Pydantic Settings
        env_groups.setdefault(lookup_name, []).append(name)

    for lookup_name, names in env_groups.items():
        if len(names) > 1:
            kept = names[-1]
            dropped = ", ".join(repr(n) for n in names[:-1])
            result.warnings.append(
                f"Case-insensitive name collision for {lookup_name!r}: "
                f"{', '.join(repr(n) for n in names)} all map to the same field; "
                f"value from {kept!r} is used, {dropped} ignored"
            )

    return env_names, env_by_name


def _check_extra_vars(
    env_file: EnvFile,
    schema: SchemaMetadata,
    schema_names: set[str],
    result: ValidationResult,
) -> None:
    """Record variables the schema does not declare.

    dotenvx's DOTENV_PUBLIC_KEY* artifact is exempt: every dotenvx-encrypted
    file carries it, so flagging it would fail the documented
    init -> encrypt -> validate loop on an extra="forbid" schema (#472).
    Empty-valued unassigned variables are also skipped, matching
    ``DotEnvSettingsSource`` (#953), as are exploded ``env_nested_delimiter``
    variables consumed by complex fields.
    """
    nested_prefixes = tuple(
        prefix for fm in schema.fields.values() for prefix in _nested_prefixes_for_field(fm, schema)
    )
    extra: set[str] = set()
    for name, env_var in env_file.variables.items():
        if env_var.value == "" or is_dotenvx_public_key_var(name):
            continue
        norm_name = _normalize_env_name(name, schema.case_sensitive)
        if norm_name in schema_names or (nested_prefixes and norm_name.startswith(nested_prefixes)):
            continue
        extra.add(name)
    if not extra:
        return
    if schema.extra_policy == "forbid":
        result.extra_vars = extra
    else:
        # Just a warning when extra is "ignore" or "allow"
        for var_name in extra:
            result.warnings.append(f"Extra variable '{var_name}' not in schema")


# The parser reads each value's encryption; validate skips only what it calls ciphertext.
_PARSER = EnvParser()
# How a value the parser reads as ciphertext starts: dotenvx's, bare or in backticks, or SOPS's.
_CIPHERTEXT_STARTS = ("encrypted:", "`", "ENC[AES256_GCM,")


def _is_ciphertext(value: str) -> bool:
    """Whether the parser reads ``value`` as ciphertext, whose plaintext is unknown.

    Neither the type check nor the model may judge it. dotenvx's counts also inside the
    backticks dotenvx keeps around it (#964), but not with a ``#`` in it, which dotenvx left
    unencrypted (#947). SOPS's envelope counts only bare, as SOPS writes it.
    """
    if not value.startswith(_CIPHERTEXT_STARTS):  # most values: no call to the parser
        return False
    return _PARSER._detect_encryption_status(value)[0] is EncryptionStatus.ENCRYPTED


def _bound_values(
    schema: SchemaMetadata, env_by_name: dict[str, EnvVar]
) -> list[tuple[str, FieldMetadata, str, str]]:
    """The fields the file binds, in declaration order: name, metadata, model input key, value."""
    bound: list[tuple[str, FieldMetadata, str, str]] = []
    for field_name, field_meta in schema.fields.items():
        for binding_name, model_input_key in zip(
            _field_binding_names(field_meta), _field_input_keys(field_meta), strict=False
        ):
            lookup_key = _normalize_env_name(binding_name, schema.case_sensitive)
            env_var = env_by_name.get(lookup_key)
            if env_var is None or (schema.env_ignore_empty and env_var.value == ""):
                continue
            bound.append((field_name, field_meta, model_input_key, env_var.value))
            break
    return bound


_NOT_FED = object()


def _input_value(
    field_meta: FieldMetadata,
    model_input_key: str,
    value: str,
    schema: SchemaMetadata,
) -> Any:
    """The value the env source feeds the model for ``value``, or ``_NOT_FED``.

    Mirrors the env source: ``env_parse_none_str`` becomes ``None`` first, complex
    values (unless ``NoDecode`` / ``enable_decoding=False`` disables decoding) and
    multi-part ``AliasPath`` bindings are JSON-decoded, and a union with a complex
    member falls back to the raw string. A plain complex field with invalid JSON was
    already reported by the base check, so it is not fed.
    """
    if schema.env_parse_none_str is not None and value == schema.env_parse_none_str:
        return None
    is_complex, allow_parse_failure = field_complexity(
        field_meta.field_type, field_meta.type_metadata
    )
    nested_alias = _nested_binding_for_input_key(field_meta, model_input_key) is not None
    if not is_complex and not nested_alias:
        return value
    if is_complex and decoding_disabled(field_meta.type_metadata, schema.enable_decoding):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value if (is_complex and allow_parse_failure) else _NOT_FED


def _encrypted_nested_path(
    var_name: str, prefixes: tuple[str, ...], schema: SchemaMetadata
) -> tuple[str, ...]:
    """Normalized relative key path inside a nested field for an encrypted delimiter var."""
    norm_name = _normalize_env_name(var_name, schema.case_sensitive)
    delim = _normalize_env_name(schema.env_nested_delimiter or "", schema.case_sensitive)
    for prefix in prefixes:
        if norm_name.startswith(prefix):
            rest = norm_name[len(prefix) :]
            max_split = schema.env_nested_max_split
            # env_nested_max_split bounds the total splits including the top-level field;
            # the prefix already consumed the first split.
            sub_splits = -1 if max_split is None else max(max_split - 1, 0)
            parts = rest.split(delim, sub_splits) if sub_splits != 0 else [rest]
            return tuple(part for part in parts if part)
    return ()


def _collect_constraint_values(
    schema: SchemaMetadata,
    env_by_name: dict[str, EnvVar],
    result: ValidationResult | None = None,
) -> tuple[dict[str, Any], dict[str, tuple[str, str]]]:
    """Assemble the values dict the constraint pass feeds to the live model.

    Mirrors how pydantic-settings feeds the env source: raw strings for
    scalar fields, JSON-decoded values for complex fields (#472), and ``None``
    for ``env_parse_none_str``, skipping ciphertext (and empties when
    ``env_ignore_empty`` says they're unset).
    """
    bound = _bound_values(schema, env_by_name)
    read_by_key = {key: value for _, _, key, value in bound}
    values: dict[str, Any] = {}
    ciphertext_fields: dict[str, tuple[str, str]] = {}
    already_failed = result.type_errors if result is not None else {}

    for field_name, field_meta, model_input_key, value in bound:
        read = read_by_key[model_input_key]
        if _is_ciphertext(value) or _is_ciphertext(read):
            ciphertext_fields[field_name] = (
                model_input_key,
                value if _is_ciphertext(value) else read,
            )
            continue
        if field_name in already_failed:
            continue
        fed = _input_value(field_meta, model_input_key, value, schema)
        if fed is not _NOT_FED:
            values[model_input_key] = fed

    return values, ciphertext_fields


def _collect_nested_constraint_values(
    schema: SchemaMetadata,
    env_by_name: dict[str, EnvVar],
    values: dict[str, Any],
    ciphertext_fields: Mapping[str, tuple[str, str]],
    result: ValidationResult,
) -> tuple[set[str], set[tuple[str, tuple[str, ...]]]]:
    """Populate exploded ``env_nested_delimiter`` inputs into ``values``."""
    extra_left_out: set[str] = {
        field_name for field_name in schema.fields if field_name in result.type_errors
    }
    encrypted_nested_locs: set[tuple[str, tuple[str, ...]]] = set()
    if not schema.env_nested_delimiter or schema.model_class is None:
        return extra_left_out, encrypted_nested_locs

    dotenv_source: _ParsedDotEnvSource | None = None
    for field_name, field_meta in schema.fields.items():
        if field_name in ciphertext_fields or field_name in result.type_errors:
            continue
        nested_vars = _nested_env_vars_for_field(field_meta, env_by_name, schema)
        if not nested_vars:
            continue
        prefixes = _nested_prefixes_for_field(field_meta, schema)
        enc_vars = [ev for ev in nested_vars if _is_ciphertext(ev.value)]
        for ev in enc_vars:
            rel_path = _encrypted_nested_path(ev.name, prefixes, schema)
            if rel_path:
                encrypted_nested_locs.add((field_name, rel_path))
        if enc_vars and schema.has_own_checks:
            names = ", ".join(sorted(ev.name for ev in enc_vars))
            result.type_errors.setdefault(
                field_name,
                f"encrypted nested variable(s) ({names}), where envdrift cannot stand "
                "in for the value inside the nested model, so the model's own validators "
                "could not run",
            )
        if dotenv_source is None:
            plaintext_raw = {
                ev.name: ev.value for ev in env_by_name.values() if not _is_ciphertext(ev.value)
            }
            dotenv_source = _ParsedDotEnvSource(schema.model_class, plaintext_raw)
        try:
            found, field_key, prepared = dotenv_source.resolve_field(field_name)
        except (SettingsError, ValueError) as exc:
            cause = exc.__cause__ or exc
            result.type_errors.setdefault(field_name, str(cause))
            extra_left_out.add(field_name)
            continue
        if found:
            values[field_key] = prepared
        elif enc_vars:
            extra_left_out.add(field_name)

    return extra_left_out, encrypted_nested_locs


def _constraint_error_entry(
    schema: SchemaMetadata,
    alias_to_field: dict[str, str],
    err: Mapping[str, Any],
) -> tuple[str, str] | None:
    """Map one Pydantic error to its result key and display message."""
    loc = err.get("loc") or ()
    if not loc:
        return MODEL_ERROR_KEY, err.get("msg", "invalid model configuration")

    key = str(loc[0])
    field_name = alias_to_field.get(key, key)
    if field_name not in schema.fields:
        return None
    msg = str(err.get("msg", "invalid value"))
    if len(loc) > 1:
        nested_path = ".".join(str(part) for part in loc[1:])
        msg = f"{nested_path}: {msg}"
    return field_name, msg


def _stand_in_note(stand_ins: Collection[str]) -> str:
    """Say which encrypted values the model's checks did not see."""
    return f"envdrift stood in for the encrypted {', '.join(sorted(stand_ins))}"


_DROPPED_STAND_IN = (
    "encrypted, and a validator of the model removed or replaced envdrift's stand-in for it, "
    "so the model's own validators could not run on its value"
)


class _EncryptedValueReadError(Exception):
    """A check of the model read an encrypted value, whose plaintext envdrift does not have."""


class _StandIn:
    """What the model's checks see in place of an encrypted value: reading it raises.

    The ciphertext stood in before, and a check judged it: one that ran ``PORT`` only when
    ``POLICY == "strict"`` skipped it, and validate passed a file the app, given the
    decrypted ``strict``, rejects. No check can judge a value without its plaintext, so a
    read raises ``_EncryptedValueReadError``, and validation fails, saying so. ``is None`` is
    no read: a value its own validators can make None is checked as None too
    (``_checks_that_find_none``). Whether the value is true is: ``FLAG=false``
    decrypts as false, dotenvx encrypts an empty ``API_KEY=`` too, and
    ``str_strip_whitespace`` makes ``""`` of spaces. So is its type:
    ``isinstance(API_KEY, str)`` was false of the stand-in, which
    skipped a check run only for a key that is text. ``isinstance``, ``case str():``,
    ``type(API_KEY)``, and Python 3.11 ``typing.Union`` checks all raise
    ``_EncryptedValueReadError`` while ``_guard_stand_in_type`` is active (#1126). A read in
    C (``re.match``) raises TypeError instead, as for any value that is not a string.
    """

    __slots__ = ("names",)

    def __init__(self, names: str) -> None:
        self.names = names

    def __repr__(self) -> str:
        return f"<encrypted {self.names}>"

    def _read(self, *_args: object, **_kwargs: object) -> NoReturn:
        raise _EncryptedValueReadError(self.names)

    @property
    def __class__(self) -> NoReturn:
        raise _EncryptedValueReadError(self.names)

    __bool__ = __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __hash__ = _read
    __len__ = __iter__ = __contains__ = __getitem__ = __reversed__ = _read
    __str__ = __format__ = __bytes__ = __fspath__ = _read
    __int__ = __float__ = __index__ = __complex__ = __round__ = _read
    __add__ = __radd__ = __mul__ = __rmul__ = __mod__ = __rmod__ = _read

    def __getattr__(self, name: str) -> NoReturn:
        if name.startswith("__"):  # what Python and libraries probe a value for
            raise AttributeError(name)
        raise _EncryptedValueReadError(self.names)  # a method of the value: startswith, ...


_REAL_TYPE = builtins.type


def _raise_if_stand_in(obj: object) -> None:
    if _REAL_TYPE(obj) is _StandIn:
        raise _EncryptedValueReadError(obj.names)


class _GuardedTypeMeta(type):
    def __instancecheck__(cls, instance: object) -> bool:
        return _REAL_TYPE.__instancecheck__(_REAL_TYPE, instance)

    def __subclasscheck__(cls, subclass: type) -> bool:
        return _REAL_TYPE.__subclasscheck__(_REAL_TYPE, subclass)


class _GuardedType(type, metaclass=_GuardedTypeMeta):
    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        if len(args) == 1 and not kwargs:
            _raise_if_stand_in(args[0])
        return _REAL_TYPE(*args, **kwargs)


def _start_type_monitoring() -> tuple[Any, int] | None:
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:
        return None
    for tool_id in range(6):
        if monitoring.get_tool(tool_id) is not None:
            continue
        try:
            monitoring.use_tool_id(tool_id, "envdrift_stand_in")
        except ValueError:
            continue
        monitoring.register_callback(
            tool_id,
            monitoring.events.CALL,
            lambda _code, _offset, fn, arg0: _raise_if_stand_in(arg0) if fn is _REAL_TYPE else None,
        )
        monitoring.set_events(tool_id, monitoring.events.CALL)
        return monitoring, tool_id
    return None


def _stop_type_monitoring(active: tuple[Any, int] | None) -> None:
    if active is None:
        return
    monitoring, tool_id = active
    monitoring.set_events(tool_id, 0)
    monitoring.register_callback(tool_id, monitoring.events.CALL, None)
    monitoring.free_tool_id(tool_id)


def _code_names(code: types.CodeType) -> set[str]:
    names = set(code.co_names)
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            names.update(_code_names(const))
    return names


def _validator_functions(model_class: type[BaseSettings]) -> list[Any]:
    funcs: list[Any] = []
    decorators = getattr(model_class, "__pydantic_decorators__", None)
    if decorators is not None:
        for group in ("field_validators", "model_validators", "root_validators"):
            funcs.extend(dec.func for dec in getattr(decorators, group, {}).values())
    for cls in model_class.__mro__:
        if cls.__module__.startswith(("pydantic.", "pydantic_settings.")):
            continue
        post_init = cls.__dict__.get("model_post_init")
        if callable(post_init):
            funcs.append(post_init)
    return funcs


def _patch_saved_type_globals(model_class: type[BaseSettings]) -> list[tuple[dict[str, Any], str]]:
    patched: list[tuple[dict[str, Any], str]] = []
    for raw_fn in _validator_functions(model_class):
        fn = inspect.unwrap(raw_fn)
        code = getattr(fn, "__code__", None)
        ns = getattr(fn, "__globals__", None)
        if code is None or not isinstance(ns, dict):
            continue
        for name in _code_names(code):
            if ns.get(name) is _REAL_TYPE:
                ns[name] = _GuardedType
                patched.append((ns, name))
    return patched


@contextlib.contextmanager
def _guard_stand_in_type(model_class: type[BaseSettings], active: bool) -> Generator[None]:
    """Fail ``type(stand_in)`` and Python 3.11 ``Union`` checks while stand-ins are active."""
    if not active:
        yield
        return
    prev_type = builtins.type
    builtins.type = _GuardedType  # type: ignore[assignment]
    monitored = _start_type_monitoring()
    patched_globals = _patch_saved_type_globals(model_class) if monitored is None else []
    try:
        yield
    finally:
        for ns, name in reversed(patched_globals):
            ns[name] = _REAL_TYPE
        _stop_type_monitoring(monitored)
        builtins.type = prev_type  # type: ignore[assignment]


def _readers_by_key(
    ciphertext_fields: Mapping[str, tuple[str, str]], names: Collection[str]
) -> dict[str, list[str]]:
    """The fields of ``names`` by the input key each reads, in the order they are declared."""
    readers: dict[str, list[str]] = {}
    for field_name in [name for name in ciphertext_fields if name in names]:
        readers.setdefault(ciphertext_fields[field_name][0], []).append(field_name)
    return readers


def _fresh_input(values: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of the model's input that no run of its checks can change for another.

    A ``mode="before"`` validator may change in place what it gets (``data["HOSTS"].pop()``):
    the next run got the list it emptied, failed, and validate failed a file the app
    accepts. A stand-in is kept as it is, since copying one reads it.
    """
    return {
        key: value if isinstance(value, _StandIn) else copy.deepcopy(value)
        for key, value in values.items()
    }


def _add_stand_ins(
    values: dict[str, Any],
    ciphertext_fields: Mapping[str, tuple[str, str]],
    stand_ins: Collection[str],
) -> set[str]:
    """Put one ``_StandIn`` under each input key the fields of ``stand_ins`` read.

    Fields that read one key share its stand-in, which names them all: each stand-in went
    there unless one was, in the order of a set, so the verdict changed from one run of
    Python to the next. Never in place of a plaintext value the key holds (one field's name,
    another's alias): it is the value of the field declared last, which every field reading
    the key gets (``_collect_constraint_values``), and a stand-in there passed a file the app
    rejects. Returns the fields whose key now holds their stand-in.
    """
    readers = _readers_by_key(ciphertext_fields, stand_ins)
    free = {key: names for key, names in readers.items() if key not in values}
    values.update({key: _StandIn(", ".join(names)) for key, names in free.items()})
    return {name for names in free.values() for name in names}


def _report_lost_stand_ins(built: Any, placed: Collection[str], result: ValidationResult) -> None:
    """Fail each field of ``placed`` that the model did not end with its stand-in in.

    A ``mode="before"`` validator that drops what it cannot use (a value that is not text,
    say) dropped the stand-in without reading it. An optional field then took its default,
    ``""``, no error said it was missing, and a check run only once a key is set was
    skipped, though the decrypted key makes it run.
    """
    for field_name in placed:
        kept = getattr(built, field_name, None)
        if isinstance(kept, _StandIn):
            continue
        get_secret = getattr(type(kept), "get_secret_value", None)  # SecretStr keeps it inside
        if get_secret is None or not isinstance(get_secret(kept), _StandIn):
            result.type_errors.setdefault(field_name, _DROPPED_STAND_IN)


def _stand_in_model(
    model_class: type[BaseSettings],
    ciphertexts: Mapping[str, str],
    as_none: Collection[str] = (),
    none_given: Collection[str] = (),
) -> type[BaseSettings]:
    """A subclass of the model in which each field of ``ciphertexts`` accepts a stand-in.

    The model runs its ``mode="after"`` validators, ``model_post_init`` and the part of a
    ``"wrap"`` one after its handler only once every field is valid. A field left out
    because its value is encrypted was reported missing, so they never ran, and
    ``validate --ci`` passed what they reject (#1034). The subclass's wrap validator runs
    outside every other check of those fields, so a ``_StandIn`` never fails one: the
    field's own checks run on its ciphertext, and their verdict says nothing about the
    plaintext. Only a validation error is their verdict, which is dropped: anything else
    they raise is raised, a read of another field's stand-in through ``info.data``
    included, whether the stand-in raises it or Python refuses it (``re.fullmatch`` raises
    ``TypeError``): dropped with that verdict, it passed a check of ``PORT`` run only when
    the encrypted ``POLICY`` is ``strict``. Wrapped in a secret (``SecretStr``) when the
    field makes one of the ciphertext, the field keeps the stand-in (``_kept_stand_in``); a
    field of ``as_none`` gets None, and one of ``none_given`` is given None (``_own_none``).
    Any other value it judges as usual: another field's plaintext, read by the same input
    key, passed a check it fails. Raises whatever building the subclass raises.
    """
    from pydantic import ValidationInfo, ValidatorFunctionWrapHandler, create_model, field_validator

    def stand_in(value: Any, handler: ValidatorFunctionWrapHandler, info: ValidationInfo) -> Any:
        name = info.field_name or ""
        if value is None and name in none_given:
            return _own_none(handler, name, ciphertexts.get(name, ""))
        if not isinstance(value, _StandIn):
            return handler(value)
        if name in as_none:
            return None
        return _kept_stand_in(handler, value, ciphertexts.get(name, ""))

    first, *rest = sorted(ciphertexts)
    return create_model(
        model_class.__name__,
        __base__=model_class,
        __validators__={"_envdrift_stand_in": field_validator(first, *rest, mode="wrap")(stand_in)},
    )


def _kept_stand_in(handler: Any, value: _StandIn, ciphertext: str) -> Any:
    """The stand-in a field keeps once its own checks ran on its ``ciphertext``.

    Wrapped in a secret (``SecretStr``) when the field makes one of the ciphertext. Only a
    validation error is their verdict, which is dropped; anything else they raise is raised.
    """
    from pydantic import ValidationError

    try:
        made = handler(ciphertext)
    except ValidationError:
        return value
    return type(made)(value) if hasattr(made, "get_secret_value") else value


def _own_none(handler: Any, field_name: str, ciphertext: str) -> Any:
    """What a field given None holds: what its own checks make of None, or its stand-in.

    pydantic-settings makes None of the ``env_parse_none_str`` text for any field, before
    any validator runs. A field that cannot be None fails its own check of it, and that,
    like its check of the ciphertext, says nothing about the plaintext: it keeps its
    stand-in as the first run gave it (a ``SecretStr`` one too), so only the model's checks
    judge the file.
    """
    from pydantic import ValidationError

    try:
        return handler(None)
    except ValidationError:
        return _kept_stand_in(handler, _StandIn(field_name), ciphertext)


class _NoneRun(NamedTuple):
    """A run of the model's checks with an encrypted value None."""

    field_name: str
    as_none: frozenset[str]
    none_given: frozenset[str]
    values: dict[str, Any]


def _none_runs(
    schema: SchemaMetadata,
    ciphertext_fields: Mapping[str, tuple[str, str]],
    placed: Collection[str],
    given: Mapping[str, Any],
) -> list[_NoneRun]:
    """The runs that check an encrypted value of ``placed`` as None, each on its own input.

    One makes a field None after its own validators (``none_from_validators``). When the
    model sets ``env_parse_none_str`` (``parses_none_text``), one puts None in the input
    under each key, as pydantic-settings does for any field, for every field that reads it.
    """
    runs = [
        _NoneRun(name, frozenset({name}), frozenset(), _fresh_input(given))
        for name in sorted(placed)
        if schema.none_from_validators(name)
    ]
    if schema.parses_none_text:
        runs += [
            _NoneRun(names[0], frozenset(), frozenset(names), {**_fresh_input(given), key: None})
            for key, names in _readers_by_key(ciphertext_fields, placed).items()
        ]
    return runs


def _checks_that_find_none(
    schema: SchemaMetadata,
    ciphertext_fields: Mapping[str, tuple[str, str]],
    placed: Collection[str],
    given: Mapping[str, Any],
) -> dict[str, str]:
    """The model error when the model's checks judge the file otherwise with a value None.

    The stand-in is never None, and ``is None`` asks it nothing. A validator of the field's
    own can make the decrypted value None (``"disabled"``), and a check of ``PORT`` run
    only without a key passed a file the app rejects: the checks run again with the field
    None (``SchemaMetadata.none_from_validators``). ``env_parse_none_str`` makes None of
    the text itself, for any field, before any validator, so a ``mode="before"`` model
    validator sees it: the checks run again with None in the input
    (``SchemaMetadata.parses_none_text``). Each run gets its own copy of the input. A
    different verdict means they depend on what envdrift cannot see. Run only once the
    checks passed with the fields of ``placed`` holding their stand-ins, from ``given``,
    the input they were given; an empty dict when no run judges otherwise.
    """
    model_class = schema.model_class
    if model_class is None:
        return {}
    ciphertexts = {name: ciphertext_fields[name][1] for name in placed}
    for run in _none_runs(schema, ciphertext_fields, placed, given):
        model = _stand_in_model(model_class, ciphertexts, run.as_none, run.none_given)
        try:
            with _guard_stand_in_type(model_class, bool(placed)):
                model.model_validate(run.values)
        except Exception:
            return {
                MODEL_ERROR_KEY: f"a check of the model judges this file otherwise when the "
                f"encrypted {run.field_name} is None, which its own validators or "
                "env_parse_none_str can make it, so the model's own validators could not "
                "judge this file"
            }
    return {}


def _record_unfinished_checks(
    exc: Exception, placed: Collection[str], result: ValidationResult
) -> None:
    """Record that the model's checks raised ``exc``, no validation error, and did not finish.

    A model-level ``@model_validator`` or ``model_post_init`` can raise one; the base-type
    check already ran, so a constraint-pass failure must not crash validate (#443 review).
    With a stand-in in place (``placed``), it may be the cause (an encrypted int is its
    ciphertext text here), and either way the checks did not finish, which is no PASS
    (#1034). A stand-in made for a key that holds another field's plaintext is not in
    place, and the model never saw it.
    """
    if placed:
        result.type_errors.setdefault(
            MODEL_ERROR_KEY,
            f"the model's validators raised {type(exc).__name__} and did not "
            f"finish, so they did not check this file ({_stand_in_note(placed)})",
        )
    else:
        result.warnings.append(
            f"Model-level validation raised {type(exc).__name__}; "
            "re-run the model directly for details"
        )


_OWN_CHECKS_WITH_INFO = (
    "encrypted, and a validator of its own takes info, through which it can read the fields "
    "declared before it, while envdrift can give it only the ciphertext, so the model's own "
    "validators could not judge this file"
)


def _report_own_checks_with_info(
    schema: SchemaMetadata, placed: Collection[str], result: ValidationResult
) -> None:
    """Fail each field of ``placed`` whose own validators take ``info`` (#1127).

    With the field's stand-in in place, they run on its ciphertext, as its constraints do,
    and a validation error from them is no verdict on the plaintext, so it is dropped. One
    that takes ``info`` can read the fields declared before its own, and its verdict on them
    can turn on the plaintext: a check of ``PORT`` run only when the encrypted ``POLICY`` is
    ``strict`` was skipped, and a file the app rejects passed. Its verdict is unknown, which
    is no PASS. A field whose input key holds another field's plaintext has no stand-in
    (``_add_stand_ins``): its validators judge that plaintext, which the app gives it too,
    and failing it here failed a file the app accepts. A stand-in of an earlier field that
    they read still fails the file.
    """
    for field_name in sorted(placed):
        if schema.reads_other_fields(field_name):
            result.type_errors.setdefault(field_name, _OWN_CHECKS_WITH_INFO)


def _report_nested_stand_ins(
    schema: SchemaMetadata,
    ciphertext_fields: Mapping[str, tuple[str, str]],
    result: ValidationResult,
) -> set[str]:
    """The encrypted fields read from inside a JSON value, each reported as left unchecked.

    Such a field's variable is the first name of an ``AliasPath`` with more components, and
    no ciphertext stands in for the value inside it (``_model_with_stand_ins``).
    """
    nested = set()
    for field_name, (input_key, _) in ciphertext_fields.items():
        binding_name = _nested_binding_for_input_key(schema.fields[field_name], input_key)
        if binding_name is None:
            continue
        nested.add(field_name)
        result.type_errors.setdefault(
            field_name,
            f"encrypted, and the app reads it from inside the JSON value of {binding_name}, "
            "where envdrift cannot stand in for it, so the model's own validators could not run",
        )
    return nested


def _model_with_stand_ins(
    schema: SchemaMetadata,
    model_class: type[BaseSettings],
    ciphertext_fields: Mapping[str, tuple[str, str]],
    result: ValidationResult,
) -> tuple[type[BaseSettings], set[str]]:
    """The model the constraint pass validates with, and the fields given a stand-in.

    Every field whose value is encrypted gets one when the model has checks of its own:
    model-level ones (``SchemaMetadata.has_model_checks``) or a field validator, which can
    read another field through ``info.data`` (``SchemaMetadata.has_field_checks``). Left
    out, a required one was reported missing, which stopped the checks that run once every
    field is valid (#1034), and an optional one was judged by its default: a validator that
    requires the value failed a file whose value is only encrypted (#1032), and one that
    checks ``PORT`` only when ``POLICY`` is ``strict`` passed a file whose encrypted
    ``POLICY`` is.

    A field that reads its value from inside the JSON value of its variable (an
    ``AliasPath`` with more components) gets none: no ciphertext reaches it there, so the
    model reported it missing, which validate drops, and the checks never ran. When the
    subclass cannot be built, no field gets one. Each such field is left out, and fails
    validation, saying the model's own validators could not run: its default, even a valid
    one, is not the value the app reads.
    """
    if not ciphertext_fields or not schema.has_own_checks:
        return model_class, set()
    nested = _report_nested_stand_ins(schema, ciphertext_fields, result)
    needed = {name: ciphertext_fields[name][1] for name in ciphertext_fields.keys() - nested}
    if not needed:
        return model_class, set()
    try:
        return _stand_in_model(model_class, needed), set(needed)
    except Exception as exc:
        for field_name in needed:
            result.type_errors.setdefault(
                field_name,
                f"encrypted, and envdrift could not stand in for it "
                f"({type(exc).__name__}), so the model's own validators could not run",
            )
        return model_class, set()


def _is_encrypted_nested_loc(
    field_name: str,
    loc: tuple[Any, ...],
    encrypted_nested_locs: Collection[tuple[str, tuple[str, ...]]],
    case_sensitive: bool,
) -> bool:
    """Whether ``loc`` points at a nested attribute whose .env leaf value was ciphertext."""
    if not encrypted_nested_locs or len(loc) <= 1:
        return False
    norm_tail = tuple(_normalize_env_name(str(part), case_sensitive) for part in loc[1:])
    for enc_field, enc_path in encrypted_nested_locs:
        if enc_field == field_name and norm_tail[: len(enc_path)] == enc_path:
            return True
    return False


def _record_constraint_errors(
    schema: SchemaMetadata,
    exc: ValidationError,
    result: ValidationResult,
    ciphertext_fields: Collection[str] = (),
    stand_ins: Collection[str] = (),
    encrypted_nested_locs: Collection[tuple[str, tuple[str, ...]]] = (),
) -> None:
    """Map a constraint-pass ValidationError onto field or model type_errors.

    A field in ``ciphertext_fields`` was left out because its value is
    encrypted, so the model checked its default instead: an empty default
    failed ``min_length=1`` (or ``str_min_length=1``) and ``validate --ci``
    failed a file whose real value it never saw. Errors there are dropped. When
    the model has its own checks, such a field already has its error, which says
    they could not run on it (``_model_with_stand_ins``).

    A field in ``stand_ins`` was given a stand-in (``_constraint_message``).
    """
    alias_to_field = {
        input_key: name
        for name, fm in schema.fields.items()
        if fm.alias is not None
        for input_key in _field_input_keys(fm)
    }
    for err in exc.errors():
        entry = _constraint_error_entry(schema, alias_to_field, err)
        if entry is None:
            continue
        message = _constraint_message(
            err,
            entry,
            stand_ins,
            ciphertext_fields,
            encrypted_nested_locs=encrypted_nested_locs,
            case_sensitive=schema.case_sensitive,
        )
        if message is not None:
            # Don't override a base-type message the heuristic already set.
            result.type_errors.setdefault(entry[0], message)


def _constraint_message(
    err: Mapping[str, Any],
    entry: tuple[str, str],
    stand_ins: Collection[str],
    left_out: Collection[str],
    *,
    encrypted_nested_locs: Collection[tuple[str, tuple[str, ...]]] = (),
    case_sensitive: bool = False,
) -> str | None:
    """What to record for ``err`` of the constraint pass, ``entry`` mapped: None for nothing.

    Top-level missing and extra are reported via missing_required / extra_vars; nested ones
    (``len(loc) > 1``, e.g. under ``env_nested_delimiter`` or ``AliasPath``) are reported here
    unless the nested leaf was encrypted.
    """
    field_name, message = entry
    loc = tuple(err.get("loc") or ())
    if _is_encrypted_nested_loc(field_name, loc, encrypted_nested_locs, case_sensitive):
        return None
    is_nested_loc = len(loc) > 1
    kind = err.get("type")
    if kind == "missing":
        if is_nested_loc:
            return None if field_name in left_out else message
        return _DROPPED_STAND_IN if field_name in stand_ins else None
    if kind == "extra_forbidden":
        return message if (is_nested_loc and field_name not in left_out) else None
    if field_name == MODEL_ERROR_KEY and stand_ins:
        return f"{message} ({_stand_in_note(stand_ins)})"
    return None if field_name in left_out else message


class Validator:
    """Validate .env files against Pydantic schemas."""

    # Patterns that suggest a value is a secret
    SECRET_PATTERNS = [
        re.compile(r"^sk[-_]", re.IGNORECASE),  # API keys (Stripe, OpenAI)
        re.compile(r"^pk[-_]", re.IGNORECASE),  # Public/private keys
        re.compile(r"password", re.IGNORECASE),  # Passwords
        re.compile(r"secret", re.IGNORECASE),  # Secrets
        re.compile(r"^ghp_"),  # GitHub personal tokens
        re.compile(r"^gho_"),  # GitHub OAuth tokens
        re.compile(r"^ghu_"),  # GitHub user tokens
        re.compile(r"^xox[baprs]-"),  # Slack tokens
        re.compile(r"^AKIA[0-9A-Z]{16}$"),  # AWS access keys
        re.compile(r"^postgres://.*:.*@"),  # DB URLs with credentials
        re.compile(r"^postgresql://.*:.*@"),
        re.compile(r"^mysql://.*:.*@"),
        re.compile(r"^redis://.*:.*@"),
        re.compile(r"^mongodb://.*:.*@"),
        re.compile(r"^mongodb\+srv://.*:.*@"),
        re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ"),  # JWT tokens
    ]

    # Variable names that suggest sensitive content: the one list ``encrypt --check`` and
    # ``init`` use, so the checks cannot drift apart (#970).
    SENSITIVE_VAR_PATTERNS = EncryptionDetector.SENSITIVE_NAME_PATTERNS

    def validate(
        self,
        env_file: EnvFile,
        schema: SchemaMetadata,
        check_encryption: bool = True,
        check_extra: bool = True,
    ) -> ValidationResult:
        """Validate env file against schema.

        Checks:
        1. All required vars exist
        2. No unexpected vars (if schema has extra="forbid")
        3. Sensitive vars are encrypted
        4. Values match expected types (basic check)

        Args:
            env_file: Parsed env file
            schema: Schema metadata
            check_encryption: Whether to check if sensitive vars are encrypted
            check_extra: Whether to check for extra variables

        Returns:
            ValidationResult with all issues found
        """
        result = ValidationResult(valid=True)

        _warn_leading_bom(env_file, result)
        result.warnings.extend(_unparsed_line_warnings(env_file))

        # Pydantic Settings defaults to case_sensitive=False, loading e.g.
        # `API_KEY` from a conventional UPPERCASE .env into a lowercase
        # `api_key` field. Mirror that here by matching names case-insensitively
        # unless the model opts into exact-case matching. Binding candidates
        # also include ``env_prefix`` for plain fields and every explicit alias.
        schema_names = {
            lookup_key
            for fm in schema.fields.values()
            for lookup_key in _field_lookup_keys(fm, schema.case_sensitive)
        }
        _, env_by_name = _index_env_variables(env_file, result, schema.case_sensitive)

        self._check_missing(schema, env_by_name, result)
        if check_extra:
            _check_extra_vars(env_file, schema, schema_names, result)
        if check_encryption:
            self._check_sensitive_encryption(env_file, schema, env_by_name, result)
        self._check_base_types(schema, env_by_name, result)
        self._check_constraints(schema, env_by_name, result)

        # Determine overall validity
        # Note: unencrypted_secrets are warnings, not errors
        # Use `envdrift encrypt --check` for strict encryption enforcement
        result.valid = not (result.missing_required or result.type_errors or result.extra_vars)

        return result

    def _check_missing(
        self,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
    ) -> None:
        """Record required fields absent from the .env, and optional ones as warnings.

        With env_ignore_empty=True the real env source drops empty values
        entirely, so a required field assigned ``FIELD=`` is missing at startup
        exactly as if the line were absent (#517 review) — the empty-value skips
        in the other checks must not turn that crash into a false PASS.
        """
        for field_name, field_meta in schema.fields.items():
            if not field_meta.required:
                continue
            env_var = _bound_env_var(
                field_meta,
                env_by_name,
                schema.case_sensitive,
                ignore_empty=schema.env_ignore_empty,
            )
            if env_var is None and not _nested_env_vars_for_field(field_meta, env_by_name, schema):
                result.missing_required.add(field_name)

        for field_name, field_meta in schema.fields.items():
            env_var = _bound_env_var(
                field_meta,
                env_by_name,
                schema.case_sensitive,
                ignore_empty=schema.env_ignore_empty,
            )
            if (
                not field_meta.required
                and env_var is None
                and not _nested_env_vars_for_field(field_meta, env_by_name, schema)
            ):
                result.missing_optional.add(field_name)

    def _check_sensitive_encryption(
        self,
        env_file: EnvFile,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
    ) -> None:
        """Record schema-sensitive fields left in plaintext, and suspicious lookalikes."""
        for field_name, field_meta in schema.fields.items():
            if not field_meta.sensitive:
                continue

            # Every declared binding remains sensitive even when an earlier
            # AliasChoices candidate shadows it for model value selection.
            if any(
                (env_var := env_by_name.get(lookup_key)) is not None
                and env_var.encryption_status == EncryptionStatus.PLAINTEXT
                for lookup_key in _field_lookup_keys(field_meta, schema.case_sensitive)
            ):
                result.unencrypted_secrets.add(field_name)

        # Also check for suspicious plaintext values. The dotenvx public-key
        # artifact is, by definition, public — its ``*_KEY`` name must not
        # produce a bogus "mark it sensitive" warning (#472).
        sensitive_names = {
            lookup_key
            for field_meta in schema.fields.values()
            if field_meta.sensitive
            for lookup_key in _field_lookup_keys(field_meta, schema.case_sensitive)
        }
        for var_name, env_var in env_file.variables.items():
            if is_dotenvx_public_key_var(var_name):
                continue
            if env_var.encryption_status == EncryptionStatus.PLAINTEXT:
                if self.is_value_suspicious(env_var.value):
                    if _normalize_env_name(var_name, schema.case_sensitive) not in sensitive_names:
                        result.warnings.append(
                            f"'{var_name}' looks like a secret but "
                            "is not marked sensitive in schema"
                        )
                if self.is_name_suspicious(var_name):
                    if _normalize_env_name(var_name, schema.case_sensitive) not in sensitive_names:
                        result.warnings.append(
                            f"'{var_name}' has a name suggesting sensitive data "
                            "but is not marked sensitive in schema"
                        )

    def _check_base_types(
        self,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
    ) -> None:
        """Base type validation against the value pydantic-settings will see.

        Coercion runs through the shared env_semantics module (the same one
        diff uses) so the two commands cannot disagree (#472). An empty value
        is only "unset" when the schema says so (env_ignore_empty) — by
        default pydantic-settings passes '' through, so ``PORT=`` must fail
        an int field here exactly as it fails the real app at startup.
        """
        for field_name, field_meta in schema.fields.items():
            env_var = _bound_env_var(
                field_meta,
                env_by_name,
                schema.case_sensitive,
                ignore_empty=schema.env_ignore_empty,
            )
            if env_var is None:
                continue

            skip_post_decode = schema.model_class is not None and schema.has_pre_type_validator(
                field_name
            )
            type_error = self._check_type(
                env_var.value,
                field_meta.field_type,
                field_meta.type_metadata,
                enable_decoding=schema.enable_decoding,
                parse_none_str=schema.env_parse_none_str,
                skip_post_decode=skip_post_decode,
            )
            if type_error:
                result.type_errors[field_name] = type_error

    def _check_constraints(
        self,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
    ) -> None:
        """Field-constraint validation (ge/le, Literal, min_length, pattern, ...).

        The base-type check only parses base types, so a config the real schema
        rejects on a *constraint* used to pass as valid (#443). Instantiate the
        live Settings class the way pydantic-settings feeds it (see
        ``_collect_constraint_values``). Skipped for trivially-typed schemas
        (no constraints), where it would only add cost.
        """
        model_class = schema.model_class
        if model_class is None or not schema.has_constraints:
            return

        from pydantic import ValidationError

        values, ciphertext_fields = _collect_constraint_values(schema, env_by_name, result)
        extra_left_out, encrypted_nested_locs = _collect_nested_constraint_values(
            schema, env_by_name, values, ciphertext_fields, result
        )
        model, stand_ins = _model_with_stand_ins(schema, model_class, ciphertext_fields, result)
        placed = _add_stand_ins(values, ciphertext_fields, stand_ins)
        _report_own_checks_with_info(schema, placed, result)
        left_out = (ciphertext_fields.keys() - stand_ins) | extra_left_out
        given = _fresh_input(values)  # a mode="before" validator may change what it gets
        try:
            with _guard_stand_in_type(model_class, bool(placed)):
                built = model.model_validate(values)
            _report_lost_stand_ins(built, placed, result)
        except ValidationError as exc:
            _record_constraint_errors(
                schema,
                exc,
                result,
                left_out,
                stand_ins,
                encrypted_nested_locs=encrypted_nested_locs,
            )
        except _EncryptedValueReadError as exc:
            result.type_errors.setdefault(
                MODEL_ERROR_KEY,
                f"a check read the encrypted {exc}, which envdrift cannot decrypt, so the "
                "model's own validators could not judge this file",
            )
        except Exception as exc:
            _record_unfinished_checks(exc, placed, result)
        else:  # a field that lost its stand-in already fails the file
            kept = set(placed) - result.type_errors.keys()
            result.type_errors.update(
                _checks_that_find_none(schema, ciphertext_fields, kept, given)
            )

    def is_value_suspicious(self, value: str) -> bool:
        """
        Determine whether a plaintext value matches any known secret-like pattern.

        The patterns match from the start of the value, so a backtick-quoted value
        is judged inside its backticks, as dotenvx reads it (#964).

        Returns:
            `true` if the value matches any secret-like pattern, `false` otherwise.
        """
        if value.startswith("`"):  # most values hold none: they skip the call
            value = strip_backtick_quotes(value)
        for pattern in self.SECRET_PATTERNS:
            if pattern.search(value):
                return True
        return False

    def is_name_suspicious(self, name: str) -> bool:
        """
        Determine whether an environment variable name indicates it contains sensitive data.

        Parameters:
            name (str): Environment variable name to evaluate.

        Returns:
            bool: `True` if the variable name matches a sensitive pattern, `False` otherwise.
        """
        for pattern in self.SENSITIVE_VAR_PATTERNS:
            if pattern.match(name):
                return True
        return False

    def _check_type(
        self,
        value: str,
        expected_type: Any,
        metadata: tuple[Any, ...] = (),
        *,
        enable_decoding: bool = True,
        parse_none_str: str | None = None,
        skip_post_decode: bool = False,
    ) -> str | None:
        """
        Validate a plaintext .env value the way pydantic-settings would (#472, #953).

        Coercion is delegated to :mod:`envdrift.core.env_semantics` (shared with
        diff): scalars are validated with pydantic's lax string rules (the full
        bool alias set, ASCII-only int parsing, ...) and complex types are
        JSON-decoded first unless disabled by ``NoDecode`` / ``enable_decoding``,
        exactly like the real env source. Encrypted values and uncheckable
        annotations are skipped.
        """
        if expected_type is None or expected_type is type(None):
            return None

        # Skip type check for encrypted values (supports both dotenvx and SOPS)
        # dotenvx format: encrypted:..., also inside backticks (#964)
        # SOPS format: ENC[AES256_GCM,...
        if _is_ciphertext(value):
            return None

        coerced = coerce_env_value(
            expected_type,
            value,
            metadata,
            enable_decoding=enable_decoding,
            parse_none_str=parse_none_str,
            skip_post_decode=skip_post_decode,
        )
        if coerced.status != "fail":
            return None

        # Keep envdrift's friendly messages for the plain scalar types; fall
        # back to pydantic's own message everywhere else.
        type_name = getattr(expected_type, "__name__", str(expected_type))
        if type_name == "int":
            return f"Expected integer, got '{value}'"
        if type_name == "float":
            return f"Expected float, got '{value}'"
        if type_name == "bool":
            return f"Expected boolean, got '{value}'"
        return coerced.error or "invalid value"

    def generate_fix_template(self, result: ValidationResult, schema: SchemaMetadata) -> str:
        """
        Generate a .env snippet that provides assignments for any missing schema variables.

        Parameters:
            result (ValidationResult): Validation outcome containing `missing_required` and `missing_optional` sets.
            schema (SchemaMetadata): Schema metadata used to include field descriptions, defaults, and sensitivity flags.

        Returns:
            template (str): A newline-separated .env template. Required sensitive fields use the placeholder
            `encrypted:YOUR_VALUE_HERE`; optional fields include commented defaults when available.
            Each variable is written under the first name its field binds to that a plain
            value binds and a .env file can hold (``_template_key``): its alias, or its name
            after the `env_prefix`. The field's own name bound nothing under either (#951). A
            name with whitespace, `=` or `#` in it is written in single quotes, the only way
            python-dotenv reads it; a field no name of which a .env line can bind gets a
            comment saying so instead of a line that binds nothing (#951 review). Each line of
            a description or a default is a comment: a default spanning lines left its later
            lines live (#1010).
        """
        lines = []

        if result.missing_required:
            lines.append("# Missing required variables:")
            for var_name in sorted(result.missing_required):
                field_meta = schema.fields.get(var_name)
                env_key, no_key_note = _template_key(var_name, field_meta)
                if field_meta and field_meta.description:
                    lines.extend(_comment_lines(field_meta.description))
                if env_key is None:
                    lines.extend(no_key_note)
                elif field_meta and field_meta.sensitive:
                    lines.append(f'{env_key}="encrypted:YOUR_VALUE_HERE"')
                else:
                    lines.append(f"{env_key}=")
                lines.append("")

        if result.missing_optional:
            lines.append("# Missing optional variables (have defaults):")
            for var_name in sorted(result.missing_optional):
                field_meta = schema.fields.get(var_name)
                env_key, no_key_note = _template_key(var_name, field_meta)
                if field_meta and field_meta.description:
                    lines.extend(_comment_lines(field_meta.description))
                default = field_meta.default if field_meta else None
                if env_key is None:
                    lines.extend(no_key_note)
                elif default is not None:
                    lines.extend(_comment_lines(f"{env_key}={default}"))
                else:
                    # A quoted key can span lines: each of them stays a comment.
                    lines.extend(_comment_lines(f"{env_key}="))
                lines.append("")

        return "\n".join(lines)

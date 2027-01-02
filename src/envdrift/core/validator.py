"""Validation logic for .env files against Pydantic schemas."""

from __future__ import annotations

import contextlib
import contextvars
import copy
import functools
import inspect
import io
import itertools
import json
import re
import sys
import threading
from collections import OrderedDict, defaultdict, deque
from collections.abc import (
    Callable,
    Collection,
    Generator,
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    MutableSequence,
    MutableSet,
    Sequence,
)
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, is_dataclass, replace
from decimal import Decimal
from enum import Enum
from types import UnionType
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    Literal,
    NamedTuple,
    NoReturn,
    Union,
    cast,
    get_args,
    get_origin,
    is_typeddict,
)

import annotated_types
import pydantic
import pydantic_settings
import pydantic_settings.sources as _pydantic_settings_sources
from pydantic._internal._fields import PydanticMetadata  # pydantic's own Annotated markers
from pydantic._internal._utils import deep_update  # the merge pydantic-settings' sources use
from pydantic.fields import FieldInfo
from pydantic_core import core_schema
from pydantic_settings import DotEnvSettingsSource

from envdrift.core.alias_paths import (
    _PATH_HEAD,
    _choice_paths,
    _EncryptedKeys,
    _extra_key_read_by_path,
    _mapping_at,
    _missing_field_reads_encrypted,
    _model_field_for_key,
    _nested_model_class,
    _path_finds,
    _validates_by_name,
    _variable_keys,
)
from envdrift.core.encryption import EncryptionDetector, is_dotenvx_public_key_var
from envdrift.core.env_semantics import (
    DEFAULT_DECODE_OPTIONS,
    EnvDecodeOptions,
    _adapter_type,
    _peel_annotation_step,
    _resolve_adapter,
    _root_model_field,
    _unwrap_annotation,
    coerce_env_value,
    decoding_disabled,
    field_complexity,
)
from envdrift.core.parser import (
    EncryptionStatus,
    EnvFile,
    EnvParser,
    EnvVar,
    strip_backtick_quotes,
)
from envdrift.core.schema import (
    FieldMetadata,
    SchemaMetadata,
    _has_pre_type_model_validator,
    service_dir_on_path,
)

SettingsError: type[Exception] = getattr(
    pydantic_settings,
    "SettingsError",
    getattr(_pydantic_settings_sources, "SettingsError", ValueError),
)

EnvNoneType: Any
try:
    from pydantic_settings.sources.types import EnvNoneType
except ImportError:  # pragma: no cover - pydantic-settings < 2.3
    EnvNoneType = ()

_parse_env_vars: Any
try:
    from pydantic_settings.sources.utils import parse_env_vars as _parse_env_vars
except ImportError:  # pragma: no cover - pydantic-settings < 2.3
    _parse_env_vars = None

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


def _primary_lookup_keys(fm: FieldMetadata, case_sensitive: bool = False) -> tuple[str, ...]:
    """Return normalized primary env-var names extracted by ``_extract_field_info``."""
    return tuple(_normalize_env_name(name, case_sensitive) for name in _field_binding_names(fm))


def _field_lookup_keys(fm: FieldMetadata, case_sensitive: bool = False) -> tuple[str, ...]:
    """Return every normalized env-var name a schema field can bind to.

    Includes primary ``binding_names`` in first-match-wins order plus any
    ``dotenv_fallback_bindings`` passed through by ``DotEnvSettingsSource.__call__``.
    """
    seen: dict[str, None] = {}
    for name in _field_binding_names(fm):
        seen.setdefault(_normalize_env_name(name, case_sensitive), None)
    for env_name, _ in fm.dotenv_fallback_bindings:
        seen.setdefault(_normalize_env_name(env_name, case_sensitive), None)
    return tuple(seen)


def _env_var_is_unset(env_var: EnvVar | None, ignore_empty: bool) -> bool:
    """Whether ``env_var`` is absent or treated as unset under ``ignore_empty``."""
    if env_var is None:
        return True
    return ignore_empty and env_var.value == ""


class _EffectiveFieldBinding(NamedTuple):
    """Winning input entry ``DotEnvSettingsSource.__call__`` supplies for a field."""

    env_name: str
    input_key: str
    env_var: EnvVar
    raw_only: bool


def _uses_preferred_input_key(
    fm: FieldMetadata,
    binding_name: str,
    model_input_key: str,
    input_keys: tuple[str, ...],
    preferred_is_nested: bool,
) -> bool:
    """Whether ``binding_name`` populates ``input_keys[0]`` rather than ``model_input_key``."""
    if binding_name in fm.nested_binding_names or preferred_is_nested or not input_keys:
        return False
    return not (model_input_key == fm.name and len(set(input_keys)) > 1 and fm.alias is not None)


def _effective_field_entries(
    fm: FieldMetadata,
    env_by_name: Mapping[str, EnvVar],
    case_sensitive: bool = False,
    ignore_empty: bool = False,
) -> dict[str, _EffectiveFieldBinding]:
    """Input-dict entries ``DotEnvSettingsSource.__call__`` writes for ``fm``."""
    entries: dict[str, _EffectiveFieldBinding] = {}
    binding_names = _field_binding_names(fm)
    input_keys = _field_input_keys(fm)
    preferred_is_nested = bool(binding_names and binding_names[0] in fm.nested_binding_names)
    for binding_name, model_input_key in zip(binding_names, input_keys, strict=False):
        lookup_key = _normalize_env_name(binding_name, case_sensitive)
        env_var = env_by_name.get(lookup_key)
        if _env_var_is_unset(env_var, ignore_empty):
            continue
        assert env_var is not None  # nosec B101
        resolved_key = (
            input_keys[0]
            if _uses_preferred_input_key(
                fm, binding_name, model_input_key, input_keys, preferred_is_nested
            )
            else model_input_key
        )
        entries[resolved_key] = _EffectiveFieldBinding(binding_name, resolved_key, env_var, False)
        break
    if fm.dotenv_fallback_bindings:
        candidates = {
            _normalize_env_name(env_name, case_sensitive): (env_name, input_key)
            for env_name, input_key in fm.dotenv_fallback_bindings
        }
        for norm_key, env_var in env_by_name.items():
            if norm_key in entries:
                continue
            pair = candidates.get(norm_key)
            if pair is not None and env_var.value != "":
                entries[pair[1]] = _EffectiveFieldBinding(pair[0], pair[1], env_var, True)
    return entries


def _effective_field_binding(
    fm: FieldMetadata,
    env_by_name: Mapping[str, EnvVar],
    case_sensitive: bool = False,
    ignore_empty: bool = False,
) -> _EffectiveFieldBinding | None:
    """Winning ``_EffectiveFieldBinding`` Pydantic selects for ``fm``, or ``None``."""
    entries = _effective_field_entries(fm, env_by_name, case_sensitive, ignore_empty)
    return _winning_entry(fm, entries)


def _winning_entry(
    fm: FieldMetadata, entries: Mapping[str, _EffectiveFieldBinding]
) -> _EffectiveFieldBinding | None:
    """The entry the model reads ``fm`` from: its first input key's, else the first written."""
    for input_key in dict.fromkeys(_field_input_keys(fm)):
        if input_key in entries:
            return entries[input_key]
    return next(iter(entries.values()), None)


def _nested_prefixes_for_field(fm: FieldMetadata, schema: SchemaMetadata) -> tuple[str, ...]:
    """``<binding><delimiter>`` prefixes for a complex field, or ``()``."""
    delim = schema.env_nested_delimiter
    if not delim or not field_complexity(fm.field_type, fm.type_metadata)[0]:
        return ()
    return tuple(
        f"{lookup_key}{delim}" for lookup_key in _primary_lookup_keys(fm, schema.case_sensitive)
    )


def _merged_nested_prefixes(
    fm: FieldMetadata, env_by_name: Mapping[str, EnvVar], schema: SchemaMetadata
) -> tuple[str, ...]:
    """The ``<binding><delimiter>`` prefixes of the nested variables the source merges into ``fm``.

    A complex field's (``_nested_prefixes_for_field``), or, for a field it reads from inside a
    JSON value (``_merges_into_path_value``), those of each of the field's names: it merges
    ``PAYLOAD__TOKEN=abc`` into the value of ``PAYLOAD`` for ``AliasPath("PAYLOAD", "token")``
    (#1133). The source passes such a variable through as an extra too, so the extra-variable
    check still counts it (``_all_nested_prefixes`` leaves it out).
    """
    prefixes = _nested_prefixes_for_field(fm, schema)
    if prefixes or not _merges_into_path_value(fm, env_by_name, schema):
        return prefixes
    delim = schema.env_nested_delimiter
    return tuple(
        f"{lookup_key}{delim}" for lookup_key in _primary_lookup_keys(fm, schema.case_sensitive)
    )


def _merges_into_path_value(
    fm: FieldMetadata, env_by_name: Mapping[str, EnvVar], schema: SchemaMetadata
) -> bool:
    """Whether the env source reads ``fm`` by a multi-part ``AliasPath``, merging nested input.

    It reads a field by the first of its names the file sets, else by the last of them
    (``_reads_unset_field_by_path``), and merges nested input only when that name heads such a
    path: under ``AliasChoices(AliasPath("PAYLOAD", "token"), "TOKEN")`` it merges no
    ``PAYLOAD__TOKEN``, and the app reports ``token`` missing.
    """
    if not (fm.nested_binding_names and schema.env_nested_delimiter):
        return False
    winner = _effective_field_binding(
        fm, env_by_name, schema.case_sensitive, ignore_empty=schema.env_ignore_empty
    )
    if winner is None:
        return _reads_unset_field_by_path(fm, schema)
    return not winner.raw_only and winner.env_name in fm.nested_binding_names


def _reads_unset_field_by_path(fm: FieldMetadata, schema: SchemaMetadata) -> bool:
    """Whether the env source reads a field the file does not set by a multi-part ``AliasPath``.

    It reads such a field by the last of its names: its own name when the model validates
    by name, else its last alias choice.
    """
    model = schema.model_class
    info = model.model_fields.get(fm.name) if model is not None else None
    if model is None or info is None:
        return False
    config = model.model_config
    if config.get("validate_by_alias") is False or _validates_by_name(config):
        return False
    alias = info.validation_alias
    last = alias.choices[-1] if isinstance(alias, pydantic.AliasChoices) else alias
    return isinstance(last, pydantic.AliasPath) and len(last.path) > 1


def _nested_env_vars_for_field(
    fm: FieldMetadata,
    env_by_name: Mapping[str, EnvVar],
    schema: SchemaMetadata,
) -> list[EnvVar]:
    """Env vars matching ``fm`` via ``env_nested_delimiter`` (respecting ``env_ignore_empty``)."""
    prefixes = _merged_nested_prefixes(fm, env_by_name, schema)
    if not prefixes:
        return []
    return [
        ev
        for norm_name, ev in env_by_name.items()
        if norm_name.startswith(prefixes) and not _env_var_is_unset(ev, schema.env_ignore_empty)
    ]


def _fallback_parse_env_vars(
    raw_vars: Mapping[str, str | None],
    case_sensitive: bool,
    ignore_empty: bool,
    parse_none_str: str | None,
) -> Mapping[str, str | None]:
    """Normalize ``raw_vars`` when ``pydantic_settings.sources.utils`` is unavailable."""
    parsed: dict[str, str | None] = {}
    for key, val in raw_vars.items():
        if ignore_empty and val == "":
            continue
        norm_key = key if case_sensitive else key.lower()
        if parse_none_str is not None and val == parse_none_str:
            parsed[norm_key] = EnvNoneType(val) if isinstance(EnvNoneType, type) else None
        else:
            parsed[norm_key] = val
    return parsed


class _ParsedDotEnvSource(DotEnvSettingsSource):
    """In-memory ``DotEnvSettingsSource`` over envdrift's already-parsed variables."""

    def __init__(
        self, settings_cls: type[BaseSettings], raw_vars: Mapping[str, str | None]
    ) -> None:
        self._raw_vars = raw_vars
        super().__init__(settings_cls, env_file=None)

    def _load_env_vars(self) -> Mapping[str, str | None]:
        case_sensitive = bool(getattr(self, "case_sensitive", False))
        ignore_empty = bool(getattr(self, "env_ignore_empty", False))
        parse_none = getattr(self, "env_parse_none_str", None)
        if _parse_env_vars is not None:
            try:
                return _parse_env_vars(self._raw_vars, case_sensitive, ignore_empty, parse_none)
            except TypeError:  # pragma: no cover - 3-arg parse_env_vars in older 2.x
                return _parse_env_vars(self._raw_vars, case_sensitive, ignore_empty)
        return _fallback_parse_env_vars(self._raw_vars, case_sensitive, ignore_empty, parse_none)

    def _postprocess_field_value(self, field_info: Any, field_value: Any) -> Any:
        if getattr(self, "env_parse_none_str", None) is not None:
            replace_dict = getattr(self, "_replace_env_none_type_values", None)
            if isinstance(field_value, dict) and callable(replace_dict):
                field_value = replace_dict(field_value)
            elif EnvNoneType and isinstance(field_value, EnvNoneType):
                field_value = None
        replace_case = getattr(self, "_replace_field_names_case_insensitively", None)
        if not self.case_sensitive and isinstance(field_value, dict) and callable(replace_case):
            field_value = replace_case(field_info, field_value)
        return field_value

    def resolve_field(self, field_name: str) -> tuple[bool, str, Any]:
        """Resolve one field exactly as ``PydanticBaseEnvSettingsSource.__call__`` does."""
        field_info = self.settings_cls.model_fields[field_name]
        getter = getattr(self, "_get_resolved_field_value", self.get_field_value)
        field_value, field_key, value_is_complex = getter(field_info, field_name)
        field_value = self.prepare_field_value(
            field_name, field_info, field_value, value_is_complex
        )
        if field_value is None:
            return False, field_key, None
        return True, field_key, self._postprocess_field_value(field_info, field_value)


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


def _factory_note(fm: FieldMetadata | None) -> list[str]:
    """The comment naming the ``default_factory`` that makes ``fm``'s default, if one does.

    The template shows no default a factory makes: showing it would mean calling the
    factory, which is the app's code (#1099).
    """
    return ["# default: from default_factory"] if fm and fm.default_factory is not None else []


_DEFAULT_NOT_SHOWN = "# default: not shown (validate found no .env text the app reads back as it)"


def _default_spellings(
    adapter: pydantic.TypeAdapter[Any], default: Any, held: Any
) -> Iterator[str]:
    """The texts to try for a default: ``str()`` of it, then pydantic's JSON form of it."""
    yield str(default)
    as_json = adapter.dump_python(held, mode="json", warnings=False)
    yield as_json if isinstance(as_json, str) else json.dumps(as_json)


def _dotenv_spelling(text: str) -> str | None:
    """``text`` as a .env value python-dotenv reads back as ``text``, or None when none does.

    Bare where that holds, else in single quotes, else in double quotes with ``\\``,
    ``"`` and a carriage return escaped. Bare, ``label=changeme #1`` loaded as ``changeme``
    and ``sep=, `` as ``,``: a `` #`` starts a comment there, the spaces around a bare value
    are dropped and quotes around it are taken off. Each spelling is read by python-dotenv
    itself, as the app reads the file, so one it reads otherwise (``${NAME}``, which it
    expands) is not shown.
    """
    from dotenv import dotenv_values

    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r")
    spellings = (text, f"'{text}'", f'"{escaped}"')
    # The template's own lines end in "\n": a carriage return is kept only as its escape.
    for spelled in spellings[2:] if "\r" in text else spellings:
        if dotenv_values(stream=io.StringIO(f"K={spelled}\n")).get("K") == text:
            return spelled
    return None


_SCALAR_NOUNS = ((bool, "boolean"), (int, "integer"), (float, "float"))


def _scalar_noun(tp: Any) -> str | None:
    """What a value of ``tp`` is called, when ``tp`` is one of the built-in scalar types.

    By identity, not by name: a model class named ``int`` is no integer, and the message
    for a scalar quotes the value where the model's own may name none (#1201).
    """
    inner, _ = _unwrap_annotation(tp)
    return next((noun for scalar, noun in _SCALAR_NOUNS if inner is scalar), None)


def _model_config_adapter(
    fm: FieldMetadata, schema: SchemaMetadata
) -> pydantic.TypeAdapter[Any] | None:
    """An adapter for ``fm``'s type under the settings model's own configuration, if any.

    A model validates a field of a plain type under its configuration (``val_json_bytes``,
    ``str_to_upper``, ...), which an adapter of the type alone does not carry. None with
    no model class, and for a type that brings its own configuration (a model, a dataclass
    or a ``TypedDict``): pydantic gives those no other.
    """
    if schema.model_class is None:
        return None
    try:
        return pydantic.TypeAdapter(
            _adapter_type(fm.field_type, fm.type_metadata), config=schema.model_class.model_config
        )
    except Exception:  # pydantic refuses a configuration for a type that has its own
        return None


def _model_reads_back(
    fm: FieldMetadata, schema: SchemaMetadata, text: str, options: EnvDecodeOptions
) -> bool:
    """Whether ``text`` is still ``fm``'s default once the model's own configuration reads it.

    The type alone took ``ab`` for ``blob: bytes = b"ab"``. Under ``val_json_bytes="hex"``
    the app read that text as ``b"\\xab"``, and under ``str_to_upper`` it read ``abc`` as
    ``ABC``, which is not a default the model holds unvalidated. A check of the model's own
    (a field or model validator) can change what is read too, and is not run here: a default
    the model holds unvalidated is not shown beside one.
    """
    if not fm.default_validated and schema.has_own_checks:
        return False
    adapter = _model_config_adapter(fm, schema)
    if adapter is None:
        return True
    given = coerce_env_value(
        fm.field_type, text, fm.type_metadata, replace(options, skip_post_decode=True)
    )
    if given.status != "skip":
        return False
    held = adapter.validate_python(fm.default) if fm.default_validated else fm.default
    return adapter.validate_python(given.value) == held


def _default_text(fm: FieldMetadata, schema: SchemaMetadata) -> str | None:
    """The .env text the app reads back as ``fm``'s default, or None when validate finds none.

    ``str()`` of the default where that reads back as it, as for a plain scalar, else
    pydantic's JSON form of it. ``str()`` alone wrote ``['a', 'b']`` for a list and
    ``Color.RED`` for an Enum member, which stopped the app once the line was uncommented,
    and a ``SecretStr`` as its mask, which the app took as the secret (#1165). The text is
    read as validate reads a value of the file (``coerce_env_value``) and compared with the
    default as the model holds it: validated, as ``BaseSettings`` does, or as it is written
    where the field turns that off (``count: int = Field("5", validate_default=False)`` is
    the text, and ``count=5`` would load as the integer). A type of
    the app's own can raise anything there: its default is not shown. The model's own
    configuration must read the text back as the default too (``_model_reads_back``). The
    text is written as python-dotenv reads it back (``_dotenv_spelling``).
    """
    adapter = _resolve_adapter(fm.field_type, fm.type_metadata)
    if adapter is None:
        return None
    options = EnvDecodeOptions(
        enable_decoding=schema.enable_decoding, parse_none_str=schema.env_parse_none_str
    )
    try:
        held = adapter.validate_python(fm.default) if fm.default_validated else fm.default
        for text in _default_spellings(adapter, fm.default, held):
            read = coerce_env_value(fm.field_type, text, fm.type_metadata, options)
            if read.status != "ok" or read.value != held:
                continue
            if _model_reads_back(fm, schema, text, options):
                return _dotenv_spelling(text)
    except Exception:  # validating, serializing or comparing a value of the app's own type
        return None
    return None


def _default_lines(env_key: str, fm: FieldMetadata | None, schema: SchemaMetadata) -> list[str]:
    """The comment lines the --fix template writes for a missing optional variable.

    Its default as the text ``_default_text`` finds, else a line with no value, under a
    comment saying why none is shown.
    """
    if fm is None or fm.default is None:
        note = _factory_note(fm)
    elif (text := _default_text(fm, schema)) is not None:
        return _comment_lines(f"{env_key}={text}")
    else:
        note = [_DEFAULT_NOT_SHOWN]
    # A quoted key can span lines: each of them stays a comment.
    return [*note, *_comment_lines(f"{env_key}=")]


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
    # In python-dotenv's order: a key keeps the place it first appeared in, bare or not.
    ordered = sorted(
        env_file.variables.items(),
        key=lambda item: env_file.first_lines.get(item[0], item[1].line_number),
    )
    for name, env_var in ordered:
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


def _all_nested_prefixes(schema: SchemaMetadata) -> tuple[str, ...]:
    """All ``<binding><delimiter>`` prefixes across complex fields, or ``()``."""
    if not schema.env_nested_delimiter:
        return ()
    return tuple(
        prefix for fm in schema.fields.values() for prefix in _nested_prefixes_for_field(fm, schema)
    )


class _NestedNames(NamedTuple):
    """Nested variable names, as the schema reads them: ``exact`` ones, and all under ``prefixes``."""

    exact: frozenset[str] = frozenset()
    prefixes: tuple[str, ...] = ()

    def holds(self, name: str) -> bool:
        """Whether the normalized ``name`` is one of them."""
        return name in self.exact or name.startswith(self.prefixes)


def _sensitive_nested_names(schema: SchemaMetadata) -> _NestedNames:
    """The nested variables that may hold a sensitive field's value, across the schema."""
    held = [
        _secret_nested_names_for_field(fm, schema) for fm in schema.fields.values() if fm.sensitive
    ]
    return _NestedNames(
        frozenset(name for names in held for name in names.exact),
        tuple(prefix for names in held for prefix in names.prefixes),
    )


def _secret_nested_names_for_field(fm: FieldMetadata, schema: SchemaMetadata) -> _NestedNames:
    """The nested variables that may hold ``fm``'s value.

    Every variable under a complex field's names (``_nested_prefixes_for_field``). For a field
    read by a multi-part ``AliasPath``, the ones along the path: the env source merges the
    variables under each of the field's names into one value, and the path reads its keys in
    it. For ``AliasPath("CONFIG", "auth", "value")`` these are ``CONFIG__AUTH__VALUE``, the
    container ``CONFIG__AUTH`` it goes into, and any below ``CONFIG__AUTH__VALUE__``. Which
    names it merges depends on the file (``_merged_nested_prefixes``); a secret is looked
    for under all of them (#1180). ``CONFIG__REGION`` is another field's, or nobody's:
    counted, it failed ``encrypt --check`` beside an encrypted secret.
    """
    prefixes = _nested_prefixes_for_field(fm, schema)
    delim = schema.env_nested_delimiter
    if prefixes or not (delim and fm.nested_binding_names):
        return _NestedNames(prefixes=prefixes)
    return _names_along(
        [
            (head, *tail)
            for head in _primary_lookup_keys(fm, schema.case_sensitive)
            for tail in _path_tails(fm, schema)
        ],
        delim,
    )


def _names_along(paths: list[tuple[str, ...]], delim: str) -> _NestedNames:
    """The variables along ``paths``: each container a path goes into, its end, and any below."""
    return _NestedNames(
        frozenset(delim.join(keys[:depth]) for keys in paths for depth in range(2, len(keys) + 1)),
        tuple(delim.join((*keys, "")) for keys in paths),
    )


def _path_tails(fm: FieldMetadata, schema: SchemaMetadata) -> list[tuple[str, ...]]:
    """The keys each multi-part ``AliasPath`` of ``fm`` reads after its first, as variables name them.

    Without the model class no path is known, and the one empty tail given then counts every
    variable under the field's names.
    """
    model = schema.model_class
    info = model.model_fields.get(fm.name) if model is not None else None
    if model is None or info is None:
        return [()]
    return [
        tuple(_normalize_env_name(str(key), schema.case_sensitive) for key in path[1:])
        for path in _choice_paths(fm.name, info, model.model_config)
        if len(path) > 1
    ]


def _is_declared_or_exempt_var(
    name: str,
    env_var: EnvVar,
    schema: SchemaMetadata,
    schema_names: set[str],
    nested_prefixes: tuple[str, ...],
) -> bool:
    """Whether ``name`` is bound by the schema or exempt from extra-var reporting.

    ``DotEnvSettingsSource`` passes no empty value through as an extra, and, with an
    ``env_prefix`` set, no name that is a field's name as declared once folded (unless the
    schema is case-sensitive): ``PORT=5`` for ``port`` under ``env_prefix="APP_"`` was an
    extra, which failed a file the app loads under ``extra="forbid"`` (#1134).
    """
    norm_name = _normalize_env_name(name, schema.case_sensitive)
    if norm_name in schema_names:
        return True
    if is_dotenvx_public_key_var(name) or _skipped_as_empty(name, env_var, schema):
        return True
    if schema.env_prefix and norm_name in schema.fields:
        return True
    return bool(nested_prefixes) and norm_name.startswith(nested_prefixes)


def _unconsumed_field_entries(
    schema: SchemaMetadata, env_by_name: Mapping[str, EnvVar]
) -> list[_EffectiveFieldBinding]:
    """Input entries written by ``DotEnvSettingsSource`` that no field's winner consumes."""
    if not any(fm.dotenv_fallback_bindings for fm in schema.fields.values()):
        return []  # each field writes one entry at most, and it is that field's winner
    entries_per_field = [
        _effective_field_entries(
            fm, env_by_name, schema.case_sensitive, ignore_empty=schema.env_ignore_empty
        )
        for fm in schema.fields.values()
    ]
    winners = map(_winning_entry, schema.fields.values(), entries_per_field)
    winning_keys = {winner.input_key for winner in winners if winner is not None}
    return [
        entry
        for entries in entries_per_field
        for key, entry in entries.items()
        if key not in winning_keys
    ]


def _skipped_as_empty(name: str, env_var: EnvVar, schema: SchemaMetadata) -> bool:
    """Whether the dotenv source skips the undeclared ``name`` because its value is empty.

    It passes on no empty value as an extra, but for ``dotenv_filtering="match_prefix"``:
    there a name that starts with ``env_prefix`` goes on whatever it holds, unless
    ``env_ignore_empty`` dropped the value first. ``APP_OTHER=`` was skipped there too, and
    validate passed a file that ``extra="forbid"`` stops the app on.
    """
    if env_var.value != "":
        return False
    if schema.dotenv_filtering != "match_prefix" or schema.env_ignore_empty:
        return True
    return _dropped_by_filtering(name, schema)


def _dropped_by_filtering(name: str, schema: SchemaMetadata) -> bool:
    """Whether ``dotenv_filtering`` keeps the undeclared ``name`` from the model.

    ``DotEnvSettingsSource`` passes on no undeclared name under ``"only_existing"``, and
    under ``"match_prefix"`` only one that starts with ``env_prefix``, read in the model's
    case policy. So ``extra="forbid"`` never sees the others: validate counted each as an
    extra and failed a file the app loads (#1166).
    """
    if schema.dotenv_filtering == "only_existing":
        return True
    if schema.dotenv_filtering != "match_prefix":
        return False
    prefix = _normalize_env_name(schema.env_prefix, schema.case_sensitive)
    return not _normalize_env_name(name, schema.case_sensitive).startswith(prefix)


def _warn_of_filtered(
    extra: set[str], schema: SchemaMetadata, result: ValidationResult
) -> set[str]:
    """Warn of each name of ``extra`` that ``dotenv_filtering`` keeps from the model.

    Gives those names: the model never sees them, so they are not its extras.
    """
    dropped = sorted(name for name in extra if _dropped_by_filtering(name, schema))
    result.warnings.extend(f"Extra variable '{name}' not in schema" for name in dropped)
    return set(dropped)


def _check_extra_vars(
    env_file: EnvFile,
    schema: SchemaMetadata,
    schema_names: set[str],
    env_by_name: Mapping[str, EnvVar],
    result: ValidationResult,
) -> None:
    """Record variables the schema does not declare.

    dotenvx's DOTENV_PUBLIC_KEY* artifact is exempt: every dotenvx-encrypted
    file carries it, so flagging it would fail the documented
    init -> encrypt -> validate loop on an extra="forbid" schema (#472).
    Empty-valued unassigned variables are also skipped, matching
    ``DotEnvSettingsSource`` (#953), as are exploded ``env_nested_delimiter``
    variables consumed by complex fields. Under ``extra="forbid"``, a name
    ``dotenv_filtering`` keeps from the model is a warning, as an extra the model
    ignores is (``_dropped_by_filtering``).
    """
    nested_prefixes = _all_nested_prefixes(schema)
    extra = {
        name
        for name, env_var in env_file.variables.items()
        if not _is_declared_or_exempt_var(name, env_var, schema, schema_names, nested_prefixes)
    }
    if schema.extra_policy == "forbid":
        extra.update(entry.env_var.name for entry in _unconsumed_field_entries(schema, env_by_name))
        extra -= _warn_of_filtered(extra, schema, result)
    if not extra:
        return
    if schema.extra_policy == "forbid":
        result.extra_vars = extra
        return
    # A set iterates in hash-seed order, so the same file warned in a
    # different order on every process (#1167).
    for var_name in sorted(extra):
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
) -> list[tuple[str, FieldMetadata, str, str, bool]]:
    """The fields the file binds, in declaration order: name, metadata, input key, value, raw_only."""
    bound: list[tuple[str, FieldMetadata, str, str, bool]] = []
    for field_name, field_meta in schema.fields.items():
        effective = _effective_field_binding(
            field_meta,
            env_by_name,
            schema.case_sensitive,
            ignore_empty=schema.env_ignore_empty,
        )
        if effective is not None:
            bound.append(
                (
                    field_name,
                    field_meta,
                    effective.input_key,
                    effective.env_var.value,
                    effective.raw_only,
                )
            )
    return bound


_NOT_FED = object()


def _path_value_error(
    field_meta: FieldMetadata, env_var: EnvVar, schema: SchemaMetadata
) -> str | None:
    """Why the app fails to start on the JSON value it reads ``field_meta`` from inside, if it does.

    The env source JSON-decodes the variable that heads a multi-part ``AliasPath``, and a
    value that is not JSON fails to load (``SettingsError``) even for a field with a default
    (#1133): unless its decoding is off, or its union takes the raw text. Ciphertext and
    ``env_parse_none_str`` are not decoded.
    """
    value = env_var.value
    if _is_ciphertext(value) or value == schema.env_parse_none_str:
        return None
    _, allow_parse_failure = field_complexity(field_meta.field_type, field_meta.type_metadata)
    if allow_parse_failure or decoding_disabled(
        field_meta.type_metadata, schema.enable_decoding, field_meta.field_type
    ):
        return None
    try:
        json.loads(value)
    except (ValueError, RecursionError) as exc:  # the value may be a secret: say where, not what
        where = (
            f"{exc.msg} at line {exc.lineno}, column {exc.colno}"
            if isinstance(exc, json.JSONDecodeError)
            else "it does not parse"
        )
        return (
            f"Expected valid JSON in {env_var.name}, which the app reads this field from "
            f"inside ({where})"
        )
    return None


def _reads_inside_json(field_meta: FieldMetadata, effective: _EffectiveFieldBinding) -> bool:
    """Whether the file binds ``field_meta`` by a name the field is read from inside of."""
    return not effective.raw_only and effective.env_name in field_meta.nested_binding_names


def _check_json_value(
    field_meta: FieldMetadata,
    env_var: EnvVar,
    schema: SchemaMetadata,
    result: ValidationResult,
    deferred: set[str],
) -> None:
    """Fail a field whose JSON value the app cannot decode, else leave its type to the model."""
    error = _path_value_error(field_meta, env_var, schema)
    if error:
        result.type_errors[field_meta.name] = error
    elif not _is_ciphertext(env_var.value):  # no check of a ciphertext is deferred
        deferred.add(field_meta.name)


def _decode_json_or_not_fed(value: str, allow_failure: bool) -> Any:
    """JSON-decode ``value``, falling back to ``value`` or ``_NOT_FED`` on bad JSON."""
    try:
        return json.loads(value)
    except ValueError:
        return value if allow_failure else _NOT_FED


def _input_value(
    field_meta: FieldMetadata,
    model_input_key: str,
    value: str,
    schema: SchemaMetadata,
    *,
    raw_only: bool = False,
) -> Any:
    """The value the env source feeds the model for ``value``, or ``_NOT_FED``.

    Mirrors the env source: ``env_parse_none_str`` becomes ``None`` first, complex
    values and multi-part ``AliasPath`` bindings are JSON-decoded (unless ``NoDecode`` /
    ``enable_decoding=False`` disables decoding: the model then gets the JSON text, #1133),
    and a union with a complex member falls back to the raw string. A value that fails to
    decode otherwise was already reported by the base check, so it is not fed. Nor is JSON
    ``null``: the env source writes no field whose value decodes to ``None``, so another
    field writing the same input key keeps its value (``env_parse_none_str``'s ``None`` is
    written).
    """
    if raw_only:
        return value
    if schema.env_parse_none_str is not None and value == schema.env_parse_none_str:
        return None
    is_complex, allow_parse_failure = field_complexity(
        field_meta.field_type, field_meta.type_metadata
    )
    reads_inside = _nested_binding_for_input_key(field_meta, model_input_key) is not None
    if not (is_complex or reads_inside):
        return value
    if decoding_disabled(field_meta.type_metadata, schema.enable_decoding, field_meta.field_type):
        return value
    decoded = _decode_json_or_not_fed(value, allow_failure=allow_parse_failure)
    return _NOT_FED if decoded is None else decoded


def _encrypted_nested_path(
    var_name: str, prefixes: tuple[str, ...], schema: SchemaMetadata
) -> tuple[str, ...]:
    """Normalized relative key path inside a nested field for an encrypted delimiter var."""
    norm_name = _normalize_env_name(var_name, schema.case_sensitive)
    delim = schema.env_nested_delimiter or ""
    for prefix in prefixes:
        if norm_name.startswith(prefix):
            rest = norm_name[len(prefix) :]
            max_split = schema.env_nested_max_split
            # env_nested_max_split bounds the total splits including the top-level field;
            # the prefix already consumed the first split (0 and None both split fully).
            sub_splits = -1 if not max_split else max(max_split - 1, 0)
            parts = rest.split(delim, sub_splits) if sub_splits != 0 else [rest]
            # An empty part is a key too: the source writes ``DB__`` under "" in ``db``.
            return tuple(parts)
    return ()


def _merge_unconsumed_plaintext_entries(
    values: dict[str, Any],
    schema: SchemaMetadata,
    env_by_name: dict[str, EnvVar],
) -> None:
    """Add unconsumed dual-binding plaintext inputs so ``extra='forbid'`` rejects them."""
    for entry in _unconsumed_field_entries(schema, env_by_name):
        if entry.input_key not in values and not _is_ciphertext(entry.env_var.value):
            values[entry.input_key] = entry.env_var.value


def _ciphertext_fields(
    bound: list[tuple[str, FieldMetadata, str, str, bool]],
) -> dict[str, tuple[str, str]]:
    """The bound fields the model would get ciphertext for: name to (input key, ciphertext).

    A field gets ciphertext when its own value is ciphertext, or when a later field that
    writes the same input key leaves ciphertext there.
    """
    read_by_key = {key: value for _, _, key, value, _ in bound}
    found: dict[str, tuple[str, str]] = {}
    for field_name, _, key, value, _ in bound:
        if _is_ciphertext(value):
            found[field_name] = (key, value)
        elif _is_ciphertext(read_by_key[key]):
            found[field_name] = (key, read_by_key[key])
    return found


def _collect_constraint_values(
    schema: SchemaMetadata,
    env_by_name: dict[str, EnvVar],
    result: ValidationResult | None = None,
    key_owners: dict[str, set[str]] | None = None,
    *,
    feed_unconsumed: bool = True,
) -> tuple[dict[str, Any], dict[str, tuple[str, str]]]:
    """Assemble the values dict the constraint pass feeds to the live model.

    Mirrors how pydantic-settings feeds the env source: raw strings for
    scalar fields, JSON-decoded values for complex fields (#472), and ``None``
    for ``env_parse_none_str``, skipping ciphertext (and empties when
    ``env_ignore_empty`` says they're unset).
    """
    bound = _bound_values(schema, env_by_name)
    ciphertext_fields = _ciphertext_fields(bound)
    # Ciphertext is not judged, and a field that already failed its type check is not fed.
    already_failed = result.type_errors if result is not None else {}
    to_feed = [
        entry
        for entry in bound
        if entry[0] not in ciphertext_fields and entry[0] not in already_failed
    ]
    owners = key_owners if key_owners is not None else {}
    values: dict[str, Any] = {}
    for field_name, field_meta, model_input_key, value, raw_only in to_feed:
        fed = _input_value(field_meta, model_input_key, value, schema, raw_only=raw_only)
        if fed is not _NOT_FED:
            values[model_input_key] = fed
            owners.setdefault(model_input_key, set()).add(field_name)

    if feed_unconsumed:
        # Under ``check_extra=False`` an extra is ignored, so it must not stop the model's
        # other checks: ``extra="forbid"`` rejects it before any after-validator runs.
        _merge_unconsumed_plaintext_entries(values, schema, env_by_name)
    return values, ciphertext_fields


@dataclass
class _NestedConstraintState:
    """Tracking sets populated while collecting ``env_nested_delimiter`` inputs."""

    left_out: set[str] = field(default_factory=set)
    no_stand_in: set[str] = field(default_factory=set)
    encrypted_locs: set[tuple[str, tuple[str, ...]]] = field(default_factory=set)
    nested_var_order: list[tuple[str, tuple[str, ...], bool]] = field(default_factory=list)
    encrypted_nested_fields: set[str] = field(default_factory=set)
    seeded_dict_fields: set[str] = field(default_factory=set)
    # Fields whose direct value reaches the model whole (``DB=null``, ``env_parse_none_str``),
    # with no nested input merged into it, as the env source merges only into a mapping.
    unmerged_fields: set[str] = field(default_factory=set)
    # The value each field's nested pass feeds the model, ancestors of encrypted leaves seeded.
    field_inputs: dict[str, Any] = field(default_factory=dict)
    # The input key each field's nested pass writes its value under.
    field_keys: dict[str, str] = field(default_factory=dict)
    # Each field's encrypted nested variables, which the model's own checks cannot run on:
    # reported once the pass knows the model reads them, and which fields the file supplies
    # (``_record_nested_own_checks_errors``).
    own_check_vars: dict[str, list[EnvVar]] = field(default_factory=dict)
    # Fields whose nested input the source merges into a JSON value they read by a multi-part
    # ``AliasPath`` (#1133). The path matches its keys as the variables give them, exactly.
    path_fields: set[str] = field(default_factory=set)
    # The model's input in the build the constraint pass judges: which of a field's alias
    # choices the model read it by (``_member_at``).
    model_input: Mapping[str, Any] = field(default_factory=dict)
    # The paths of each field's encrypted nested variables that the source writes
    # (``_probed_writes``).
    probed_writes: dict[str, set[tuple[str, ...]]] = field(default_factory=dict)


def _partition_nested_vars(
    field_name: str,
    prefixes: tuple[str, ...],
    nested_vars: list[EnvVar],
    schema: SchemaMetadata,
    state: _NestedConstraintState,
) -> tuple[list[EnvVar], list[EnvVar]]:
    """Split ``nested_vars`` into encrypted and plaintext lists and record their paths.

    ``nested_vars`` come in the order the app applies them (``_index_env_variables``): a
    repeated key takes the place of its first line, not its last, so a parent assigned
    before and after ``DB__OPTIONS__PORT=bad`` comes before it, and the app rejects
    ``bad``.
    """
    enc_vars: list[EnvVar] = []
    plain_vars: list[EnvVar] = []
    for ev, rel_path, is_enc in _applied_nested_vars(nested_vars, prefixes, schema):
        if is_enc:
            enc_vars.append(ev)
            state.encrypted_nested_fields.add(field_name)
            if rel_path:
                state.encrypted_locs.add((field_name, rel_path))
        else:
            plain_vars.append(ev)
        if rel_path:
            state.nested_var_order.append((field_name, rel_path, is_enc))
    if enc_vars:
        state.probed_writes[field_name] = _probed_writes(schema, field_name, nested_vars, prefixes)
    return enc_vars, plain_vars


# What an encrypted nested variable is written as when the source is asked where its value
# lands: JSON text, so that a container's decode takes it too.
_PROBE = '"envdrift-probe"'
_PROBED = frozenset({_PROBE, "envdrift-probe"})


def _probed_writes(
    schema: SchemaMetadata, field_name: str, nested_vars: list[EnvVar], prefixes: tuple[str, ...]
) -> set[tuple[str, ...]]:
    """The paths of the field's encrypted nested variables whose values the source writes.

    The real source explodes the field's nested variables in the file's order, each encrypted
    one as a probe, and a probe found at its path is a write the model reads. A later parent
    overwrites it, and a scalar a variable left above it, its own value or inside the JSON it
    holds, stops it: ``DB__OUTER={"conn": "null"}`` before ``DB__OUTER__CONN__PORT`` (#1171
    review). The field's own JSON is no part of this: the source merges the variables over
    it, so a scalar it holds stops nothing, while one variable's mapping above that scalar
    had failed ``DB={"outer": {"conn": "null"}}`` with ``DB__OUTER={"x": "1"}`` (#1171 review).
    """
    model = schema.model_class
    if model is None:  # pragma: no cover - the nested pass runs only with a model
        return set()
    raw = {ev.name: _PROBE if _is_ciphertext(ev.value) else ev.value for ev in nested_vars}
    tree = _exploded(_ParsedDotEnvSource, model, raw, field_name)
    if tree is None:
        tree = _exploded(_UncoercedProbeSource, model, raw, field_name)
    if tree is None:  # no explode ran: no encrypted write is known to land
        return set()
    encrypted = [ev for ev in nested_vars if _is_ciphertext(ev.value)]
    paths = {_encrypted_nested_path(ev.name, prefixes, schema) for ev in encrypted}
    return {path for path in paths if _holds_probe(tree, path)}


def _exploded(
    source_cls: type[_ParsedDotEnvSource],
    model: type[BaseSettings],
    raw: Mapping[str, str | None],
    field_name: str,
) -> dict[str, Any] | None:
    """The source's exploded nested variables of ``field_name``, or None if it raised.

    Under ``strict=True`` the source coerces a text value through the field's type, which runs
    the model's own code on the probe: a ``mode="before"`` validator that indexed it raised
    ``TypeError`` out of validate (#1171 review). Any error counts as no result.
    """
    try:
        source = source_cls(model, raw)
        return source.explode_env_vars(field_name, model.model_fields[field_name], source.env_vars)
    except Exception:
        return None


class _UncoercedProbeSource(_ParsedDotEnvSource):
    """The source without its strict coercion, which runs no code of the model's own.

    Coercion changes a value, not where it lands, so this explode still says which encrypted
    writes land, when the coerced one could not run.
    """

    def _coerce_env_val_strict(self, field: Any, value: Any) -> Any:
        return value


def _holds_probe(tree: Any, path: tuple[str, ...]) -> bool:
    """Whether the exploded ``tree`` holds a probe at ``path``, its keys matched exactly."""
    cursor = tree
    for step in path:
        if not isinstance(cursor, Mapping) or step not in cursor:
            return False
        cursor = cursor[step]
    return isinstance(cursor, str) and cursor in _PROBED


def _applied_nested_vars(
    nested_vars: list[EnvVar], prefixes: tuple[str, ...], schema: SchemaMetadata
) -> list[tuple[EnvVar, tuple[str, ...], bool]]:
    """Each nested variable the app applies, with its path and whether it is encrypted.

    An ancestor assigned later replaces what was under it, so an encrypted
    ``DB__OPTIONS__X`` before ``DB__OPTIONS={"y":"v"}`` never reaches the model, and is
    left out; so is one whose key a later variable assigns again (``_replaced_later``).
    """
    entries = [
        (ev, _encrypted_nested_path(ev.name, prefixes, schema), _is_ciphertext(ev.value))
        for ev in nested_vars
    ]
    return [
        (ev, rel_path, is_enc)
        for index, (ev, rel_path, is_enc) in enumerate(entries)
        if not (
            is_enc and _replaced_later(rel_path, entries[index + 1 :], schema.env_parse_none_str)
        )
    ]


def _replaced_later(
    rel_path: tuple[str, ...],
    later: list[tuple[EnvVar, tuple[str, ...], bool]],
    none_text: str | None,
) -> bool:
    """Whether a variable after this one assigns ``rel_path`` again, or an ancestor of it whole.

    The same key comes again through another of the field's aliases: ``LEGACY__HOST`` after
    ``PRIMARY__HOST`` under ``AliasChoices("PRIMARY", "LEGACY")``. ``env_parse_none_str``
    assigns nothing here: the source writes it only where a key is missing or ``{}``, and
    this variable already put one there.
    """
    return any(
        0 < len(path) <= len(rel_path) and rel_path[: len(path)] == path and ev.value != none_text
        for ev, path, _ in later
    )


def _undeclared_nested_key(
    tp: Any, rel_path: tuple[str, ...], case_sensitive: bool
) -> tuple[str, ...]:
    """The leading part of ``rel_path`` a nested model with ``extra="forbid"`` does not declare.

    Empty when the model declares every key, or allows extras, or the path leaves nested
    models (a ``dict``, a union of models, the mapping an ``AliasPath`` reads into): there
    the value decides, and it is encrypted.
    """
    for depth, key in enumerate(rel_path):
        model = _nested_model_class(tp)
        if model is None:
            return ()
        info = _model_field_for_key(model, key, case_sensitive)
        if info is None:
            forbids = model.model_config.get("extra") == "forbid"
            return rel_path[: depth + 1] if forbids else ()
        if info is _PATH_HEAD:
            return ()
        tp = info.annotation
    return ()


def _record_undeclared_encrypted_keys(
    schema: SchemaMetadata, state: _NestedConstraintState, result: ValidationResult
) -> None:
    """Fail an encrypted nested key that a nested model with ``extra="forbid"`` does not declare.

    The key is left out of the model's input because its value is encrypted, but the model
    rejects it whatever its value: ``DB__TYPO=encrypted:...`` under a ``Db`` that forbids
    extras passed a file the app rejects.
    """
    for field_name, rel_path in sorted(state.encrypted_locs):  # of fields the model reads
        field_meta = schema.fields.get(field_name)
        if field_meta is None:  # pragma: no cover - locations come from the schema's fields
            continue
        undeclared = _undeclared_nested_key(field_meta.field_type, rel_path, schema.case_sensitive)
        if undeclared:
            where = ".".join(key or '""' for key in undeclared)
            result.type_errors.setdefault(field_name, f"{where}: Extra inputs are not permitted")


def _record_encrypted_mapping_key_errors(
    schema: SchemaMetadata, state: _NestedConstraintState, result: ValidationResult
) -> None:
    """Fail a mapping that rejects an encrypted key's name, or that its encrypted keys overfill.

    The keys are left out of the model's input because their values are encrypted, but their
    names are plain text, and the app reads and counts them, whatever they hold. ``DB__ABC``
    under a ``dict[int, str]`` is a key it cannot read as an ``int``, and ``DB__HOST=x`` with
    an encrypted ``DB__PASSWORD`` give a ``dict[str, str]`` with ``max_length=1`` two keys:
    validate passed both files, which the app rejects. A key the mapping already holds as
    written counts once, and under a union one member must read the whole mapping.
    """
    for at, keys in sorted(_encrypted_keys_by_mapping(state).items()):
        mapping = _plain_mapping(schema, state, at)
        if mapping is None:
            continue  # a parent read as null (``DB__OPTIONS=null``) gets none of its keys
        message = _rejected_key_message(schema, at, keys, set(mapping)) or (
            _reading_message(schema, state, at, keys)
        )
        if message is not None:
            result.type_errors.setdefault(at[0], message)


def _plain_mapping(
    schema: SchemaMetadata, state: _NestedConstraintState, at: tuple[str, tuple[str, ...]]
) -> Mapping[str, Any] | None:
    """The mapping at ``at`` as the file's plain entries give it to the model, if one is."""
    field_name, parent = at
    if field_name not in state.field_inputs:
        return None
    given = _over_partial_default(schema, state, field_name)
    return _mapping_at(given, parent, schema.case_sensitive)


def _rejected_key_message(
    schema: SchemaMetadata,
    at: tuple[str, tuple[str, ...]],
    keys: set[str],
    plain_keys: set[str],
) -> str | None:
    """Why the mapping ``at`` rejects its encrypted ``keys`` beside its ``plain_keys``, if it does.

    A union takes the mapping by one member that takes every key: ``DB__ABC`` under
    ``dict[int, str] | dict[str, str]`` is a ``str`` key, and a model member takes a key as
    a field, or as an extra unless it forbids them. ``DB__1=v`` beside an encrypted
    ``DB__Y`` under ``dict[int, str] | Db`` passed, though no one member takes both keys.
    """
    field_name, parent = at
    info, owner = _mapping_field(schema, field_name, parent)
    readers = _key_readers(getattr(info, "annotation", None))
    if readers.unknown or not readers.key_types:
        return None
    judge = _UnionKeyJudge(readers, owner, schema.case_sensitive)
    if not judge.members_taking_all(plain_keys):
        return None  # no member takes the plain keys alone: the model's own build says why
    for key in sorted(keys):
        message = _key_rejection(judge, key)
        if message is not None:
            return f"{'.'.join((*parent, key))}: {message}"
    if judge.members_taking_all(plain_keys | keys):
        return None
    where = f"{'.'.join(parent)}: " if parent else ""
    every_key = ", ".join(sorted(plain_keys | keys))
    return f"{where}no member of its union takes all of its keys ({every_key})"


class _UnionKeyJudge:
    """Which members of a mapping's union take a key: its mappings by key type, models as fields.

    Each member reads a key once. A key validator is user code, and a second look need not
    answer as the first did: asking again for a rejected key's message once raised a
    ``TypeError`` out of validate.
    """

    def __init__(self, readers: _KeyReaders, owner: Any, case_sensitive: bool) -> None:
        self.adapters = [_key_adapter(key_type, owner) for key_type in readers.key_types]
        self.models = readers.models
        self.case_sensitive = case_sensitive
        self._verdicts: dict[str, tuple[frozenset[int], str | None]] = {}

    def members_taking(self, key: str) -> frozenset[int]:
        """The members that take ``key``, by index, mappings first; a key validator may raise."""
        return self._verdict(key)[0]

    def rejection(self, key: str) -> str | None:
        """Why the union's first mapping rejects ``key``, when no member takes it."""
        taking, first_error = self._verdict(key)
        return None if taking else first_error

    def _verdict(self, key: str) -> tuple[frozenset[int], str | None]:
        """The members that take ``key``, and the first mapping's error, read once per key."""
        if key not in self._verdicts:
            errors = [_key_error(adapter, key) for adapter in self.adapters]
            mappings = [i for i, error in enumerate(errors) if error is None]
            models = [
                len(self.adapters) + i
                for i, model in enumerate(self.models)
                if _model_takes_key(model, key, self.case_sensitive)
            ]
            self._verdicts[key] = (frozenset(mappings + models), next(iter(errors), None))
        return self._verdicts[key]

    def members_taking_all(self, keys: Collection[str]) -> frozenset[int]:
        """The members that take every one of ``keys``; none if a key's validator raises."""
        viable = frozenset(range(len(self.adapters) + len(self.models)))
        try:
            for key in keys:
                viable &= self.members_taking(key)
        except Exception:  # a key validator is user code, and may raise anything
            return frozenset()
        return viable


def _key_rejection(judge: _UnionKeyJudge, key: str) -> str | None:
    """Why every member of the union rejects ``key`` on its own, if each does."""
    try:
        return judge.rejection(key)
    except Exception as exc:  # a key validator is user code, and may raise anything
        return (
            f"the key's validator raised {type(exc).__name__} and did not finish, so it did "
            "not check this key"
        )


def _key_error(adapter: pydantic.TypeAdapter[Any], key: str) -> str | None:
    """Why ``adapter`` rejects the key ``key``, if it does."""
    try:
        adapter.validate_python(key)
    except pydantic.ValidationError as exc:
        return str(exc.errors()[0]["msg"])
    return None


def _reading_message(
    schema: SchemaMetadata,
    state: _NestedConstraintState,
    at: tuple[str, tuple[str, ...]],
    keys: set[str],
) -> str | None:
    """Why the mapping ``at`` cannot take its encrypted ``keys`` beside its plain entries.

    No member of its union may read it whole (``_union_reading``), or its key count breaks a
    length limit, its own or its members', whichever member its union picks
    (``_possible_key_counts``).
    """
    field_name, parent = at
    info, owner = _mapping_field(schema, field_name, parent)
    plain = _plain_mapping(schema, state, at)
    if info is None or plain is None:
        return None
    reading = _union_reading(info, plain, keys, owner, schema.case_sensitive)
    if reading.mappings or reading.unjudged:
        if not _counts_matter(info):
            return None
    elif not _plain_entries_read(info, plain, keys, owner, schema.case_sensitive):
        return None  # no member takes even the plain entries: the model's build says why
    entries = _file_entries(plain, keys)
    message = _count_verdict(info, _reading_counts(info, reading, entries, owner), set(entries))
    where = f"{'.'.join(parent)}: " if parent else ""
    return None if message is None else f"{where}{message}"


def _count_verdict(info: Any, counts: set[int] | None, keys: set[str]) -> str | None:
    """Why a mapping that may hold any of ``counts`` keys breaks its length limits, if it does.

    It fails when no member of its union takes ``keys`` with the plain values beside them
    and within the member's own limits, or when every count breaks a limit. When some counts
    pass and some do not, the encrypted values decide, and its length cannot be checked,
    which fails it too.
    """
    if counts is None:
        return _UNJUDGED_COUNT
    if not counts:
        listed = ", ".join(sorted(keys))
        return (
            f"no member of its union takes all of its keys ({listed}) with their plain "
            "values, within its own limits"
        )
    problems = [_length_problem(info, count) for count in sorted(counts)]
    failing = [problem for problem in problems if problem is not None]
    if not failing:
        return None
    if len(failing) < len(problems):
        return _UNDECIDED_COUNT
    return f"{failing[0]}, counting its encrypted keys"


def _length_problem(info: Any, count: int) -> str | None:
    """How a mapping of ``count`` keys breaks its ``max_length`` or ``min_length``, if it does."""
    max_len, min_len = _field_limit(info, "max_length"), _field_limit(info, "min_length")
    if max_len is not None and count > max_len:
        limit, bound = max_len, "most"
    elif min_len is not None and count < min_len:
        limit, bound = min_len, "least"
    else:
        return None
    items = "item" if limit == 1 else "items"
    return f"Dictionary should have at {bound} {limit} {items} after validation, not {count}"


_UNDECIDED_COUNT = (
    "the mappings of its union count its keys apart, and its encrypted values decide which "
    "one reads them, so validate could not check its length"
)
_UNJUDGED_COUNT = (
    "a member of its union may read its keys in a way validate does not judge, so validate "
    "could not check its length"
)


def _encrypted_keys_by_mapping(
    state: _NestedConstraintState,
) -> dict[tuple[str, tuple[str, ...]], set[str]]:
    """The encrypted keys under each mapping a field's nested pass feeds the model."""
    children: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    for field_name, rel_path, is_enc in state.nested_var_order:
        if is_enc and field_name in state.field_inputs:
            children.setdefault((field_name, rel_path[:-1]), set()).add(rel_path[-1])
    return children


def _over_partial_default(
    schema: SchemaMetadata, state: _NestedConstraintState, field_name: str
) -> Any:
    """A field's nested input as the app merges it over the field's default model.

    With ``nested_model_default_partial_update`` the default source gives the dump of a
    default model, under the file's values: ``DB__OPTIONS__PASSWORD`` beside a default
    ``options={"host": "x"}`` is two keys.
    """
    given = state.field_inputs[field_name]
    model = schema.model_class
    if not (model and model.model_config.get("nested_model_default_partial_update")):
        return given
    defaults = _pydantic_settings_sources.DefaultSettingsSource(model).defaults
    default = defaults.get(state.field_keys.get(field_name, field_name))
    if isinstance(default, dict) and isinstance(given, dict):
        return deep_update(default, given)
    return given


def _mapping_field(
    schema: SchemaMetadata, field_name: str, parent: tuple[str, ...]
) -> tuple[Any | None, Any | None]:
    """The field info of the mapping at ``parent`` under a field, and the model it is on."""
    owner: Any = schema.model_class
    info: Any = owner.model_fields.get(field_name) if owner else None
    for key in parent:
        owner = _nested_model_class(info.annotation) if info is not None else None
        info = _model_field_for_key(owner, key, schema.case_sensitive) if owner else None
        if info is None or info is _PATH_HEAD:
            return None, None
    return info, owner


def _field_limit(info: Any, limit: str) -> int | None:
    """The ``limit`` (``max_length`` or ``min_length``) a field holds its mapping to.

    pydantic applies the field's markers in order (``_field_markers``). On a lone mapping a
    later limit replaces an earlier one; on a union each one checks the member it picks,
    and the strictest holds.
    """
    return _limit_of(_field_markers(info), limit, each=_on_union(info))


def _field_markers(info: Any) -> tuple[Any, ...]:
    """The markers a field sets on its mapping, in the order pydantic applies them.

    Its type's own come first (an alias of ``Annotated[dict[str, str], MaxLen(1)]``), then
    the field's. A lone mapping's own markers (``Optional[Annotated[dict[str, str],
    MinLen(2)]]``) limit the same mapping, and come before both.
    """
    tp, layers = _applied_markers(info.annotation)
    members = _non_none_members(tp)
    own = _applied_markers(members[0])[1] if len(members) == 1 else ()
    return (*own, *layers, *info.metadata)


def _on_union(info: Any) -> bool:
    """Whether a field's type is a union of two or more types, ``None`` aside."""
    return len(_non_none_members(_unwrap_annotation(info.annotation)[0])) > 1


def _non_none_members(tp: Any) -> tuple[Any, ...]:
    """The members of a union type but ``None``; a type that is not a union is its own."""
    members = get_args(tp) if get_origin(tp) in (Union, UnionType) else (tp,)
    return tuple(member for member in members if member is not type(None))


def _applied_markers(tp: Any) -> tuple[Any, tuple[Any, ...]]:
    """An annotation's type and its ``Annotated`` markers, in the order pydantic applies them.

    pydantic builds an alias's own markers into it before the ones around it:
    ``Annotated[Alias, MinLen(1)]`` over an alias of ``Annotated[dict[int, str], MinLen(2)]``
    takes one key.
    """
    layers: list[tuple[Any, ...]] = []
    seen: set[int] = set()
    while id(tp) not in seen and (step := _peel_annotation_step(tp)) is not None:
        seen.add(id(tp))
        tp, meta = step
        layers.append(meta)
    return tp, tuple(marker for layer in reversed(layers) for marker in layer)


def _limit_of(markers: Iterable[Any], limit: str, *, each: bool = False) -> int | None:
    """The ``limit`` (``max_length`` or ``min_length``) ``Annotated`` markers set, in order.

    The last one holds, as pydantic sets each on the mapping in turn; with ``each`` (a
    union's limits) every one holds, so the strictest does. Only the markers pydantic reads
    set one (``_applied_constraints``).
    """
    limits = [
        value
        for name, value in _applied_constraints(markers)
        if name == limit and isinstance(value, int)
    ]
    if not limits:
        return None
    if not each:
        return limits[-1]
    return max(limits) if limit == "min_length" else min(limits)


def _opened_markers(markers: Iterable[Any]) -> Iterator[Any]:
    """``Annotated`` markers as pydantic reads them: a ``Len`` or a ``Field`` as the ones it holds.

    ``Len(0, 5)`` holds only ``MaxLen(5)``: it sets no ``min_length`` over an earlier one.
    """
    for marker in markers:
        if isinstance(marker, annotated_types.GroupedMetadata):
            yield from marker
        elif isinstance(marker, FieldInfo):
            yield from marker.metadata
        else:
            yield marker


# The ``annotated_types`` markers pydantic reads as length limits, matched by exact type.
_LENGTH_MARKERS = {annotated_types.MinLen: "min_length", annotated_types.MaxLen: "max_length"}


def _applied_constraints(markers: Iterable[Any]) -> Iterator[tuple[str, Any]]:
    """The constraints pydantic reads from ``Annotated`` markers, in order: ``(name, value)``.

    It reads ``MinLen``, ``MaxLen`` and its own metadata (``Field(union_mode=...)``), with a
    ``Field`` or a ``Len`` opened into the ones they hold (``_opened_markers``). Its own
    metadata class may be the marker itself, unmade (``Annotated[int, Strict]``): then its
    public class attributes are what it sets. An app's own marker that has a
    ``min_length`` attribute sets nothing.
    """
    for marker in _opened_markers(markers):
        name = _LENGTH_MARKERS.get(type(marker))
        if name is not None:
            yield name, getattr(marker, name)
        else:
            yield from _metadata_constraints(marker)


def _metadata_constraints(marker: Any) -> Iterator[tuple[str, Any]]:
    """The constraints a marker sets if it is pydantic's own metadata, else none.

    An instance sets its fields; the class itself, unmade, its public class attributes.
    """
    if isinstance(marker, type) and issubclass(marker, PydanticMetadata):
        given = vars(marker)
    elif isinstance(marker, PydanticMetadata):
        given = getattr(marker, "__dict__", {})
    else:
        return
    yield from (
        (key, value)
        for key, value in given.items()
        if value is not None and not key.startswith("_")
    )


def _has_length_limit(markers: Iterable[Any]) -> bool:
    """Whether ``Annotated`` markers set a ``max_length`` or a ``min_length``."""
    markers = tuple(markers)
    return any(_limit_of(markers, limit) is not None for limit in ("max_length", "min_length"))


def _counts_matter(info: Any) -> bool:
    """Whether a mapping's key count meets a limit: its own, or one of its union's members'."""
    members = _mapping_members(info.annotation)
    own = _has_length_limit(_field_markers(info))
    return own or any(_has_length_limit(m.metadata) for m in members)


class _UnionReading(NamedTuple):
    """The members of a mapping's union that may read the file's mapping whole."""

    mappings: list[_MappingMember]  # each takes its keys, plain values and own limits at once
    unjudged: bool  # a model, or a member validate does not read (``Any``), may take it


def _union_reading(
    info: Any, plain: Mapping[str, Any], keys: set[str], owner: Any, case_sensitive: bool
) -> _UnionReading:
    """The members of a mapping's union that may read its ``plain`` entries and encrypted ``keys``.

    pydantic validates the whole mapping against each member and takes one that reads all of
    it at once: each key name, plain or encrypted, each plain value, and the member's own
    length limits on the keys it reads. ``DB__1=notint`` beside an encrypted ``DB__ABC``
    under ``dict[int, str] | dict[str, int]`` passed, though the member that takes ``abc``
    rejects ``notint``. A mapping alone is left whole, as the model's build judges it.
    """
    readers = _key_readers(info.annotation)
    members = _mapping_members(info.annotation)
    if len(members) + len(readers.models) + int(readers.unknown) < 2:
        return _UnionReading(members, readers.unknown or bool(readers.models))
    entries = _file_entries(plain, keys)
    mappings = [member for member in members if _member_reads(member, entries, owner)]
    models = [m for m in readers.models if _model_reads(m, plain, keys, case_sensitive)]
    return _UnionReading(mappings, readers.unknown or bool(models))


class _EncryptedValue:
    """A stand-in for an encrypted value in a union member's mapping: any member reads it.

    Validate cannot decrypt it, so it judges the member on its keys and plain values. An
    instance validates as itself, which pydantic counts as an exact read.
    """

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: Any) -> core_schema.CoreSchema:
        return core_schema.is_instance_schema(cls)


_ENCRYPTED_VALUE = _EncryptedValue()


def _file_entries(plain: Mapping[str, Any], keys: set[str]) -> dict[str, Any]:
    """The mapping as the app gets it: its plain values, and a stand-in for each encrypted one."""
    return {**plain, **dict.fromkeys(keys, _ENCRYPTED_VALUE)}


class _OrEncrypted:
    """An ``Annotated`` marker: the value may also be an encrypted stand-in (``_EncryptedValue``).

    It is built into the value's schema, not as ``Union[_EncryptedValue, V]``: ``typing.Union``
    hashes its members, and on CPython 3.11 before gh-112281 one with an unhashable marker
    (``Annotated[dict[int, str], {"note": "x"}]``) raised ``TypeError`` out of validate.
    """

    def __get_pydantic_core_schema__(self, source: Any, handler: Any) -> core_schema.CoreSchema:
        return core_schema.union_schema(
            [core_schema.is_instance_schema(_EncryptedValue), handler(source)]
        )


class _StandInUnion:
    """An ``Annotated`` marker: a union of stand-in members, in the field's union mode.

    Built as a schema rather than with ``typing.Union``, which hashes its members
    (``_OrEncrypted``).
    """

    def __init__(self, members: tuple[Any, ...], left_to_right: bool) -> None:
        self.members = members
        self.mode: Any = "left_to_right" if left_to_right else "smart"

    def __get_pydantic_core_schema__(self, source: Any, handler: Any) -> core_schema.CoreSchema:
        choices = [handler.generate_schema(member) for member in self.members]
        return core_schema.union_schema(choices, mode=self.mode)


def _member_reads(member: _MappingMember, entries: Mapping[str, Any], owner: Any) -> bool:
    """Whether a union's mapping member takes ``entries``: keys, values and its own limits."""
    try:
        _key_adapter(_stand_in_member(member), owner).validate_python(dict(entries))
    except Exception:  # a key or value validator is user code: any exception rejects
        return False
    return True


def _model_reads(
    model: type[pydantic.BaseModel], plain: Mapping[str, Any], keys: set[str], case_sensitive: bool
) -> bool:
    """Whether a union's model member takes every key name, and the plain values beside them."""
    takes_names = all(_model_takes_key(model, str(key), case_sensitive) for key in (*plain, *keys))
    return takes_names and _model_takes_values(model, plain, keys, case_sensitive)


def _model_takes_values(
    model: type[pydantic.BaseModel], plain: Mapping[str, Any], keys: set[str], case_sensitive: bool
) -> bool:
    """Whether a union's model member takes the plain values, but where ``keys`` are encrypted.

    A field whose input is encrypted is missing from the plain values; its error is no fault.
    """
    try:
        model.model_validate(dict(plain))
    except pydantic.ValidationError as exc:
        return all(_at_encrypted_key(err, keys, case_sensitive) for err in exc.errors())
    except Exception:  # a model validator is user code: any exception rejects
        return False
    return True


def _plain_entries_read(
    info: Any, plain: Mapping[str, Any], keys: set[str], owner: Any, case_sensitive: bool
) -> bool:
    """Whether a member of the mapping's union takes its plain entries alone, as the build does.

    When none does, the model's build fails on them, and says why.
    """
    readers = _key_readers(info.annotation)
    bare = (member._replace(metadata=()) for member in _mapping_members(info.annotation))
    return any(_member_reads(member, plain, owner) for member in bare) or any(
        _model_takes_values(model, plain, keys, case_sensitive) for model in readers.models
    )


def _at_encrypted_key(err: Mapping[str, Any], keys: set[str], case_sensitive: bool) -> bool:
    """Whether a model's error is at one of the encrypted ``keys``, which it does not get."""
    loc = err.get("loc") or ()
    return bool(loc) and _normalize_env_name(str(loc[0]), case_sensitive) in keys


def _reading_counts(
    info: Any, reading: _UnionReading, entries: Mapping[str, Any], owner: Any
) -> set[int] | None:
    """The key counts ``entries`` may make by the members that may read them; None if unjudged."""
    if reading.unjudged:
        return None
    return _possible_key_counts(info, reading.mappings, entries, owner)


class _ProbeFailedError(Exception):
    """A stand-in count could not run: a key validator raised, or a member did not build."""


def _possible_key_counts(
    info: Any, members: list[_MappingMember], entries: Mapping[str, Any], owner: Any
) -> set[int] | None:
    """The key counts ``entries`` may make in the mapping: one for each member its union may pick.

    ``members`` are those that may read the mapping (``_union_reading``). pydantic picks
    among them by validating it, so validate has it pick among stand-ins that keep each
    member's key type and own limits, as the app's union does: ``"1"`` and ``"+1"`` are one
    ``int`` key (``_union_picks``). Empty when no member reads the keys; None when a pick
    could not be checked, which fails the file as unchecked.
    """
    if not members:
        return set()
    if not _on_union(info):  # a lone mapping's own limits are the field's (``_field_markers``)
        members = [member._replace(metadata=()) for member in members]
    left_to_right = _reads_left_to_right(info)
    try:
        counts = [
            _stand_in_count(group, left_to_right, entries, owner)
            for group in _union_picks(members, left_to_right)
        ]
    except _ProbeFailedError:
        return None
    return {count for count in counts if count is not None}


def _union_picks(members: list[_MappingMember], left_to_right: bool) -> list[list[_MappingMember]]:
    """The groups of members a union may pick from, each picked the way pydantic picks.

    The encrypted values stay unknown. When the members take different value types, any of
    them may be the one picked. Else ``union_mode="left_to_right"`` picks the first. Smart
    mode picks by how exactly each member reads the mapping: when the encrypted values read
    exactly (``str`` or ``Literal`` values, ``_value_reads``), pydantic weighs the members
    on their keys and plain values (``"1"`` is an exact ``str`` key, a coerced ``int``);
    when they are coerced (numbers, enums), every member reads them alike, and the first
    wins.
    """
    if any(member.value_type != members[0].value_type for member in members):
        return [[member] for member in members]
    if left_to_right:
        return [members[:1]]
    exactly, coerced = _value_reads(members[0].value_type)
    return [group for group, may in ((members, exactly), (members[:1], coerced)) if may]


class _MappingMember(NamedTuple):
    """One mapping of a field's union."""

    key_type: Any
    value_type: Any
    metadata: tuple[Any, ...]  # its own markers: ``Annotated[dict[int, str], Field(...)]``


def _mapping_members(annotation: Any) -> list[_MappingMember]:
    """Each mapping an annotation's union holds, in its order, with its own markers.

    The markers are in the order pydantic applies them (``_applied_markers``).
    """
    tp, _ = _unwrap_annotation(annotation)
    members = []
    for member in get_args(tp) if get_origin(tp) in (Union, UnionType) else (tp,):
        inner, metadata = _applied_markers(member)
        if get_origin(inner) in (dict, Mapping) or inner in (dict, Mapping):
            key_type, value_type = (*get_args(inner), Any, Any)[:2]
            members.append(_MappingMember(key_type, value_type, metadata))
    return members


def _value_reads(value_type: Any) -> tuple[bool, bool]:
    """Whether a variable's string may read as ``value_type`` exactly, and whether coerced.

    A ``Literal`` reads it exactly when it is one of its values, else not at all; a number
    or an enum coerces it. Another type may do either.
    """
    tp, _ = _unwrap_annotation(value_type)
    if tp in (str, Any, object) or get_origin(tp) is Literal:
        return True, False
    if isinstance(tp, type) and issubclass(tp, (int, float, Decimal, Enum)):
        return False, True
    return True, True


def _stand_in_count(
    members: list[_MappingMember], left_to_right: bool, entries: Mapping[str, Any], owner: Any
) -> int | None:
    """How many keys a union of ``members`` makes of ``entries``, as pydantic picks among them.

    None when no member takes them. A probe that cannot run raises ``_ProbeFailedError``.
    """
    stand_ins = tuple(_stand_in_member(member) for member in members)
    if len(stand_ins) == 1:
        union: Any = stand_ins[0]
    else:
        union = Annotated[Any, _StandInUnion(stand_ins, left_to_right)]
    try:
        read = _key_adapter(union, owner).validate_python(dict(entries))
    except pydantic.ValidationError:
        return None
    except Exception as exc:  # a key validator is user code, or a member did not build
        raise _ProbeFailedError from exc
    return len(read)


def _stand_in_member(member: _MappingMember) -> Any:
    """``member`` as validate reads it: its key type, its values or a stand-in, its own limits.

    Of its own markers only its length limits are kept, the ones that hold (``_limit_of``),
    rebuilt as ``MinLen``/``MaxLen``: its own validators would read the stand-in values (a
    model with one fails closed on an encrypted input anyway,
    ``_record_nested_own_checks_errors``), and a dict member's other markers do not change
    how it reads its keys.
    """
    mapping = dict[member.key_type, Annotated[member.value_type, _OrEncrypted()]]
    limits = _length_markers(member.metadata)
    return Annotated[(mapping, *limits)] if limits else mapping


def _length_markers(metadata: tuple[Any, ...]) -> list[Any]:
    """The ``min_length`` and ``max_length`` that hold among a member's own markers."""
    min_len, max_len = _limit_of(metadata, "min_length"), _limit_of(metadata, "max_length")
    markers: list[Any] = []
    if min_len is not None:
        markers.append(annotated_types.MinLen(min_len))
    if max_len is not None:
        markers.append(annotated_types.MaxLen(max_len))
    return markers


def _reads_left_to_right(info: Any) -> bool:
    """Whether a field's union takes its first member that validates, not the best one.

    ``Field(union_mode=...)`` may be on the field or in its type, as an alias's marker; the
    last one pydantic applies holds.
    """
    constraints = _applied_constraints(_field_markers(info))
    modes = [value for name, value in constraints if name == "union_mode"]
    return bool(modes) and modes[-1] == "left_to_right"


def _keys_read_as(adapter: pydantic.TypeAdapter[Any], keys: set[str]) -> set[Any] | None:
    """``keys`` as ``adapter`` reads them; None if it rejects one (or its validator raises)."""
    read: set[Any] = set()
    for key in keys:
        try:
            read.add(adapter.validate_python(key))
        except Exception:  # a key validator is user code: any exception rejects the key
            return None
    return read


def _key_adapter(key_type: Any, owner: Any) -> pydantic.TypeAdapter[Any]:
    """A validator for a mapping's keys, under the config of the model the mapping is on.

    A key type with a config of its own (a model or a dataclass) keeps it: ``TypeAdapter``
    takes no other config for one, and raised.
    """
    try:
        return pydantic.TypeAdapter(key_type, config=_key_config(owner))
    except pydantic.PydanticUserError:
        return pydantic.TypeAdapter(key_type)


def _key_config(owner: Any) -> pydantic.ConfigDict:
    """The pydantic config of the model a mapping is on, which its key validator reads."""
    config = getattr(owner, "model_config", None) or {}
    known = pydantic.ConfigDict.__annotations__  # a settings model's config has more keys
    return cast(pydantic.ConfigDict, {k: v for k, v in config.items() if k in known})


class _KeyReaders(NamedTuple):
    """How the members of a field's union read a nested key."""

    key_types: list[Any]  # each mapping's key type; ``Any`` for one that names none
    models: list[type[pydantic.BaseModel]]  # each model, which takes a key as a field
    unknown: bool  # a member that may take a mapping in a way not judged here


def _key_readers(annotation: Any) -> _KeyReaders:
    """How each member of an annotation's union may read a nested key.

    Each member is a way the app may read the value. None (``Optional``), a scalar and a
    list take no mapping, and a model takes its keys as fields (``_model_takes_key``).
    """
    tp, _ = _unwrap_annotation(annotation)
    key_types: list[Any] = []
    models: list[type[pydantic.BaseModel]] = []
    unknown = False
    for member in get_args(tp) if get_origin(tp) in (Union, UnionType) else (tp,):
        inner, metadata = _unwrap_annotation(member)
        if get_origin(inner) in (dict, Mapping) or inner in (dict, Mapping):
            key_types.append(next(iter(get_args(inner)), Any))
        elif _takes_mapping_unjudged(inner, metadata):
            unknown = True
        elif isinstance(inner, type) and issubclass(inner, pydantic.BaseModel):
            models.append(inner)
    return _KeyReaders(key_types, models, unknown)


# The validators a union member may carry, which may turn a mapping into its type.
_MEMBER_VALIDATORS = (pydantic.BeforeValidator, pydantic.PlainValidator, pydantic.WrapValidator)


def _takes_mapping_unjudged(tp: Any, metadata: tuple[Any, ...]) -> bool:
    """Whether a union member may take a mapping in a way validate does not judge.

    ``Any``, a dataclass and a ``TypedDict`` may, as may a member with a validator of its own
    or a model with a ``mode="before"`` or ``"wrap"`` validator, which reads the raw input.
    """
    if tp in (Any, object) or any(isinstance(m, _MEMBER_VALIDATORS) for m in metadata):
        return True
    if not isinstance(tp, type):
        return False
    if issubclass(tp, pydantic.BaseModel):
        return _has_pre_type_model_validator(tp)
    return is_dataclass(tp) or is_typeddict(tp)


def _model_takes_key(model: type[pydantic.BaseModel], key: str, case_sensitive: bool) -> bool:
    """Whether ``model`` takes the nested key ``key``: as a field, or as an extra it allows.

    With ``extra="forbid"``, ``DB__ABC`` under ``dict[int, str] | Db`` is rejected by both
    members unless ``Db`` declares ``abc``.
    """
    if model.model_config.get("extra") != "forbid":
        return True
    return _model_field_for_key(model, key, case_sensitive) is not None


def _record_nested_own_checks_errors(
    schema: SchemaMetadata,
    state: _NestedConstraintState,
    supplied: Collection[str],
    result: ValidationResult,
) -> None:
    """Fail closed on the encrypted nested inputs the model reads, if it has its own checks.

    Recorded once the nested pass knows what the model reads: ``DB=NIL`` reaches it as
    None, whole, so an encrypted ``DB__TYPO`` beside it stops no check from running. And
    once it knows the fields the file supplies (``supplied``), whose factories never run:
    a ``label`` given by ``LABEL__X=ready`` was not yet known to be, and its data factory
    failed a file the app loads (#1160 review).
    """
    for field_name, enc_vars in state.own_check_vars.items():
        if schema.own_checks_read(field_name, supplied):
            _record_nested_own_checks_error(field_name, enc_vars, result)


def _record_nested_own_checks_error(
    field_name: str, enc_vars: list[EnvVar], result: ValidationResult
) -> None:
    """Fail closed when custom validators coexist with encrypted nested inputs."""
    names = ", ".join(sorted(ev.name for ev in enc_vars))
    result.type_errors.setdefault(
        field_name,
        f"encrypted nested variable(s) ({names}), where envdrift cannot stand "
        "in for the value inside the nested model, so the model's own validators "
        "could not run",
    )


def _resolve_nested_source_field(
    dotenv_source: _ParsedDotEnvSource,
    field_name: str,
    state: _NestedConstraintState,
    result: ValidationResult,
) -> tuple[bool, str, Any] | None:
    """Resolve ``field_name`` from ``dotenv_source``, recording any decode error."""
    try:
        return dotenv_source.resolve_field(field_name)
    except (SettingsError, ValueError) as exc:
        cause = exc.__cause__ or exc
        result.type_errors.setdefault(field_name, str(cause))
        state.left_out.add(field_name)
        return None


def _seed_encrypted_nested_containers(
    dotenv_source: _ParsedDotEnvSource,
    field_name: str,
    target: dict[str, Any],
    encrypted_locs: Collection[tuple[str, tuple[str, ...]]],
    case_sensitive: bool,
) -> dict[str, Any]:
    """Ensure ancestor dict containers exist for multi-level encrypted leaves (#953)."""
    added = False
    for loc_field, rel_path in encrypted_locs:
        if loc_field != field_name or len(rel_path) < 2:
            continue
        cursor: Any = target
        for part in rel_path[:-1]:
            if not isinstance(cursor, dict):
                break
            match_key = next(
                (
                    k
                    for k in cursor
                    if isinstance(k, str)
                    and _normalize_env_name(k, case_sensitive)
                    == _normalize_env_name(part, case_sensitive)
                ),
                None,
            )
            if match_key is not None:
                cursor = cursor[match_key]
            else:
                cursor = cursor.setdefault(part, {})
                added = True
    if added:
        field_info = dotenv_source.settings_cls.model_fields[field_name]
        post = dotenv_source._postprocess_field_value(field_info, target)
        if isinstance(post, dict):
            return post
    return target


class _NestedWrite(NamedTuple):
    """What the nested pass resolved for one field, and how it may write it."""

    field_key: str
    found: bool
    prepared: Any
    has_enc_vars: bool
    # The file binds the field directly too (``DATABASE=...``), even to JSON null.
    has_direct_input: bool
    # A field declared later writes the same input key (``_key_written_later``).
    written_later: bool

    @property
    def merges_nested_input(self) -> bool:
        """Whether the env source merges nested input into the value: only into a mapping."""
        return not self.has_direct_input or isinstance(self.prepared, dict)


def _store_nested_field_value(
    dotenv_source: _ParsedDotEnvSource,
    field_name: str,
    field_meta: FieldMetadata,
    write: _NestedWrite,
    state: _NestedConstraintState,
    case_sensitive: bool,
    values: dict[str, Any],
    key_owners: dict[str, set[str]],
) -> None:
    """Store resolved nested input, seeding ancestor containers for encrypted leaves (#953).

    Nothing is stored when a field declared after this one writes the same input key: the
    model reads that field's value there. Nor is a container seeded for encrypted leaves
    when the file sets the field directly: ``DATABASE=null`` merges no nested input in the
    app, which reports ``DATABASE`` missing.
    """
    state.field_keys[field_name] = write.field_key
    if not write.merges_nested_input:
        state.unmerged_fields.add(field_name)
    _drop_own_direct_inputs(field_name, field_meta, values, key_owners)
    if write.written_later:
        return
    prepared = write.prepared
    if write.found:
        if write.has_enc_vars and isinstance(prepared, dict):
            prepared = _seed_encrypted_nested_containers(
                dotenv_source, field_name, prepared, state.encrypted_locs, case_sensitive
            )
            state.seeded_dict_fields.add(field_name)
        values[write.field_key] = state.field_inputs[field_name] = prepared
        key_owners.setdefault(write.field_key, set()).add(field_name)
    elif write.has_enc_vars and not write.has_direct_input:
        values[write.field_key] = state.field_inputs[field_name] = (
            _seed_encrypted_nested_containers(
                dotenv_source, field_name, {}, state.encrypted_locs, case_sensitive
            )
        )
        state.seeded_dict_fields.add(field_name)
        key_owners.setdefault(write.field_key, set()).add(field_name)


def _drop_own_direct_inputs(
    field_name: str,
    field_meta: FieldMetadata,
    values: dict[str, Any],
    key_owners: dict[str, set[str]],
) -> None:
    """Drop the direct inputs of ``field_name`` its nested value replaces.

    A key another field also writes keeps that field's value.
    """
    for stale_key in _field_input_keys(field_meta):
        owners = key_owners.get(stale_key)
        if owners is not None and field_name in owners:
            owners.discard(field_name)
            if not owners:
                values.pop(stale_key, None)


def _key_written_later(
    field_key: str,
    later_fields: Collection[str],
    key_owners: Mapping[str, set[str]],
    ciphertext_fields: Mapping[str, tuple[str, str]],
) -> bool:
    """Whether a field declared after this one writes ``field_key`` as well, and so last.

    pydantic-settings writes each field's input under its key in declaration order. With
    ``db`` holding ``APP_DB__PORT=1`` and a later ``other`` (alias ``db``) holding
    ``DB={"port":0}``, the model reads ``{"port": 0}`` at ``db``: storing the nested value
    of ``db`` over it passed a file the app rejects.
    """
    if key_owners.get(field_key, set()).intersection(later_fields):
        return True
    return any(
        key == field_key and name in later_fields for name, (key, _) in ciphertext_fields.items()
    )


def _ciphertext_parent_overrides(
    field_name: str,
    nested_vars: list[EnvVar],
    plain_vars: list[EnvVar],
    dotenv_source: _ParsedDotEnvSource,
    schema: SchemaMetadata,
    state: _NestedConstraintState,
    result: ValidationResult,
) -> tuple[str, Any] | None:
    """The plaintext nested overrides of a ciphertext parent, to validate: key and value."""
    state.no_stand_in.add(field_name)
    if schema.own_checks_read(field_name):
        state.own_check_vars[field_name] = nested_vars
    if not plain_vars:
        return None
    resolved = _resolve_nested_source_field(dotenv_source, field_name, state, result)
    if resolved is None or not resolved[0]:
        return None
    return resolved[1], resolved[2]


def _collect_nested_constraint_values(
    schema: SchemaMetadata,
    env_by_name: dict[str, EnvVar],
    values: dict[str, Any],
    ciphertext_fields: Mapping[str, tuple[str, str]],
    result: ValidationResult,
    key_owners: dict[str, set[str]] | None = None,
) -> _NestedConstraintState:
    """Populate exploded ``env_nested_delimiter`` inputs into ``values``."""
    state = _NestedConstraintState(
        left_out={field_name for field_name in schema.fields if field_name in result.type_errors}
    )
    if not schema.env_nested_delimiter or schema.model_class is None:
        return state
    owners = key_owners if key_owners is not None else {k: set() for k in values}

    dotenv_source: _ParsedDotEnvSource | None = None
    declared = list(schema.fields)
    for index, (field_name, field_meta) in enumerate(schema.fields.items()):
        if field_name in result.type_errors:
            continue
        nested_vars = _nested_env_vars_for_field(field_meta, env_by_name, schema)
        if not nested_vars:
            continue
        prefixes = _merged_nested_prefixes(field_meta, env_by_name, schema)
        # A field read by a path, complex or not, reads its keys as written (#1171 review).
        if _merges_into_path_value(field_meta, env_by_name, schema):
            state.path_fields.add(field_name)
        enc_vars, plain_vars = _partition_nested_vars(
            field_name, prefixes, nested_vars, schema, state
        )
        if dotenv_source is None:
            plaintext_raw = {
                ev.name: ev.value for ev in env_by_name.values() if not _is_ciphertext(ev.value)
            }
            dotenv_source = _ParsedDotEnvSource(schema.model_class, plaintext_raw)
        later = declared[index + 1 :]
        if field_name in ciphertext_fields:
            overrides = _ciphertext_parent_overrides(
                field_name, nested_vars, plain_vars, dotenv_source, schema, state, result
            )
            # A field declared later that writes the same key writes it last, as the app does.
            if overrides and not _key_written_later(overrides[0], later, owners, ciphertext_fields):
                values[overrides[0]] = overrides[1]
            continue
        if enc_vars and schema.own_checks_read(field_name):
            state.own_check_vars[field_name] = enc_vars
        resolved = _resolve_nested_source_field(dotenv_source, field_name, state, result)
        if resolved is not None:
            found, field_key, prepared = resolved
            write = _NestedWrite(
                field_key,
                found,
                prepared,
                bool(enc_vars),
                _binds_directly(field_meta, env_by_name, schema),
                _key_written_later(field_key, later, owners, ciphertext_fields),
            )
            _store_nested_field_value(
                dotenv_source,
                field_name,
                field_meta,
                write,
                state,
                schema.case_sensitive,
                values,
                owners,
            )

    _forget_unread_nested_inputs(state, declared, owners, ciphertext_fields)
    return state


def _binds_directly(
    field_meta: FieldMetadata, env_by_name: dict[str, EnvVar], schema: SchemaMetadata
) -> bool:
    """Whether the file binds the field directly too (``DATABASE=...``), even to JSON null."""
    binding = _effective_field_binding(
        field_meta, env_by_name, schema.case_sensitive, ignore_empty=schema.env_ignore_empty
    )
    return binding is not None


def _forget_unread_nested_inputs(
    state: _NestedConstraintState,
    declared: list[str],
    key_owners: Mapping[str, set[str]],
    ciphertext_fields: Mapping[str, tuple[str, str]],
) -> None:
    """Forget the nested input of each field the model does not read it for.

    The env source merges nested input only into a mapping (``unmerged_fields``: ``DB=null``
    reaches the model whole). And a field declared later that writes the same input key
    writes it last: the model reads that field's ``DB={"port": 2}`` at ``db``, not the
    ``APP_DB__TYPO`` of ``db`` before it. Such encrypted keys neither fail the file nor hide
    an error in the value the model reads: ``port`` missing from a later ``APP_DB={}``
    passed.
    """
    keys = {**state.field_keys, **{name: key for name, (key, _) in ciphertext_fields.items()}}
    written_over = {
        name
        for index, name in enumerate(declared)
        if name in keys
        and _key_written_later(keys[name], declared[index + 1 :], key_owners, ciphertext_fields)
    }
    unread = state.unmerged_fields | written_over
    state.encrypted_locs = {loc for loc in state.encrypted_locs if loc[0] not in unread}
    state.nested_var_order = [entry for entry in state.nested_var_order if entry[0] not in unread]
    state.encrypted_nested_fields -= unread
    state.seeded_dict_fields -= unread
    for name in unread:
        state.field_inputs.pop(name, None)
        state.own_check_vars.pop(name, None)


def _constraint_error_entry(
    schema: SchemaMetadata,
    alias_to_field: Mapping[str, str],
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


_GUARD_LOCK = threading.Lock()
_GUARD_STATE = threading.local()
_GUARD_ACTIVE_COUNT = 0
_ACTIVE_MONITOR: tuple[Any, int] | None = None


def _is_guard_active() -> bool:
    return getattr(_GUARD_STATE, "depth", 0) > 0


def _raise_if_stand_in(obj: object) -> None:
    if _is_guard_active() and type(obj) is _StandIn:
        raise _EncryptedValueReadError(obj.names)


def _on_monitored_call(_code: Any, _offset: Any, fn: Any, arg0: Any) -> None:
    if fn is type:
        _raise_if_stand_in(arg0)
        return
    if not isinstance(fn, functools.partial):
        return
    bound_args: list[Any] = []
    target: Any = fn
    while isinstance(target, functools.partial):
        bound_args.extend(target.args)
        target = target.func
    if target is type:
        _raise_if_stand_in(bound_args[0] if bound_args else arg0)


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
        try:
            monitoring.register_callback(tool_id, monitoring.events.CALL, _on_monitored_call)
            monitoring.set_events(tool_id, monitoring.events.CALL)
        except Exception:
            monitoring.register_callback(tool_id, monitoring.events.CALL, None)
            monitoring.free_tool_id(tool_id)
            raise
        return monitoring, tool_id
    return None


def _stop_type_monitoring(active: tuple[Any, int] | None) -> None:
    if active is None:
        return
    monitoring, tool_id = active
    monitoring.set_events(tool_id, 0)
    monitoring.register_callback(tool_id, monitoring.events.CALL, None)
    monitoring.free_tool_id(tool_id)


class _StandInMonitoringUnavailableError(Exception):
    """Raised on Python 3.12+ when all ``sys.monitoring`` tool IDs are already occupied."""


@contextlib.contextmanager
def _guard_stand_in_type(active: bool) -> Generator[None]:
    """Fail ``type(stand_in)`` on Python 3.12+ via ``sys.monitoring`` without touching builtins."""
    global _GUARD_ACTIVE_COUNT, _ACTIVE_MONITOR
    if not active:
        yield
        return
    entered = False
    incremented_depth = False
    try:
        with _GUARD_LOCK:
            if _GUARD_ACTIVE_COUNT == 0:
                _ACTIVE_MONITOR = _start_type_monitoring()
            _GUARD_ACTIVE_COUNT += 1
            entered = True
            unmonitored_on_312 = (
                getattr(sys, "monitoring", None) is not None and _ACTIVE_MONITOR is None
            )
        if unmonitored_on_312:
            raise _StandInMonitoringUnavailableError
        _GUARD_STATE.depth = getattr(_GUARD_STATE, "depth", 0) + 1
        incremented_depth = True
        yield
    finally:
        if incremented_depth:
            _GUARD_STATE.depth = max(getattr(_GUARD_STATE, "depth", 1) - 1, 0)
        if entered:
            with _GUARD_LOCK:
                _GUARD_ACTIVE_COUNT -= 1
                if _GUARD_ACTIVE_COUNT == 0:
                    _stop_type_monitoring(_ACTIVE_MONITOR)
                    _ACTIVE_MONITOR = None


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


class _FileValuesSource(_pydantic_settings_sources.PydanticBaseSettingsSource):
    """The values collected from the file, as the one source the model is built from.

    They are what the app's dotenv source hands over: each under the key the field reads.
    """

    def __init__(self, settings_cls: type[BaseSettings], values: dict[str, Any]) -> None:
        super().__init__(settings_cls)
        self.gave = values
        self.found: dict[str, Any] | None = None  # the build's record of sources, when it ran
        self.runs = 0

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        return None, field_name, False  # pragma: no cover - never asked: __call__ is overridden

    def __call__(self) -> dict[str, Any]:
        self.runs += 1
        self.found = dict(self.settings_sources_data)
        return self.gave


class _ModelDefaultsSource(_pydantic_settings_sources.DefaultSettingsSource):
    """The model's defaults, the last source, as in the app, noting the record it found."""

    found: dict[str, Any] | None = None
    gave: dict[str, Any] | None = None
    runs = 0

    def __call__(self) -> dict[str, Any]:
        self.runs += 1
        self.found = dict(self.settings_sources_data)
        self.gave = super().__call__()
        return self.gave


class _ModelNotBuiltFromFileError(Exception):
    """The model's own constructor did not build it from the file's values alone."""


def _build_model(model: type[BaseSettings], values: dict[str, Any]) -> Any:
    """Build ``model`` from ``values`` alone, as the app builds it from its dotenv source.

    ``model.model_validate(values)`` ran ``BaseSettings.__init__`` with them as init kwargs.
    There ``InitSettingsSource`` remapped the keys and ``_settings_restore_init_kwarg_names``
    picked one with ``next(iter(set))``: when two fields shared an alias, the verdict
    changed with Python's hash seed (#1139). ``__init__`` also read the process environment
    and the model's own ``env_file``, so an exported ``PORT=0`` failed a file without
    ``PORT``. The default source stays, for ``nested_model_default_partial_update``.

    Raises ``_ModelNotBuiltFromFileError`` when the model's own constructor cannot take the
    sources (``_takes_build_sources``), or takes them and does not build from them alone:
    one that accepts ``**kwargs`` but calls ``super().__init__()``, or adds an
    ``EnvSettingsSource`` to them, read the process environment.
    """
    if not _takes_build_sources(model):
        raise _ModelNotBuiltFromFileError
    file_source = _FileValuesSource(model, values)
    defaults = _ModelDefaultsSource(model)
    try:
        built = model(_build_sources=((file_source, defaults), {}))
    finally:
        if not _built_from_these_alone(file_source, defaults):
            raise _ModelNotBuiltFromFileError from None
    return built


def _built_from_these_alone(file_source: _FileValuesSource, defaults: _ModelDefaultsSource) -> bool:
    """Whether the build ran the file's values, then the model's defaults, and no other source.

    pydantic-settings records each source it runs, and what it gave, in a dict all of a
    build's sources share (``settings_sources_data``). A source the model's own constructor
    added shows up there. Unless it has the name of one of ours, which it can copy: its entry
    and ours then take each other's place, and an exported ``TOKEN`` passed the file. So each
    of ours notes the record as it found it, and the record must end with what each gave.
    Each must have run once: a constructor that built the model with another source, then
    ran ours again on their own, left the record of that second run.
    """
    file_entry = {_recorded_name(file_source): file_source.gave}
    return (
        file_source.runs == defaults.runs == 1
        and file_source.found == {}
        and _holds_just(defaults.found, file_entry)
        and _holds_just(
            file_source.settings_sources_data,
            {**file_entry, _recorded_name(defaults): defaults.gave},
        )
    )


def _recorded_name(source: Any) -> str:
    """The name pydantic-settings records a source under: its ``__name__``, else its class's."""
    return getattr(source, "__name__", type(source).__name__)


def _holds_just(record: Mapping[str, Any] | None, entries: Mapping[str, Any]) -> bool:
    """Whether ``record`` holds each of ``entries``, the very value, and nothing else."""
    return (
        record is not None
        and record.keys() == entries.keys()
        and all(record[name] is value for name, value in entries.items())
    )


def _takes_build_sources(model: type[BaseSettings]) -> bool:
    """Whether ``model``'s constructor accepts ``_build_sources``.

    ``BaseSettings.__init__`` does, and so does an override that passes ``**kwargs`` on. One
    with a fixed signature (``def __init__(self, port=None, _env_file=None)``) raised
    ``TypeError`` before any check ran, and validate reported a pass. It can take the values
    only as init kwargs, which also read the process environment and the model's own
    ``env_file``: an exported ``TOKEN`` passed a file the app rejects without it.
    """
    init = model.__init__
    if init is pydantic_settings.BaseSettings.__init__:
        return True
    try:
        params = inspect.signature(init).parameters.values()
    except (TypeError, ValueError):  # pragma: no cover - a builtin or C-level __init__
        return False
    return any(p.kind is p.VAR_KEYWORD or p.name == "_build_sources" for p in params)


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


# Where one ciphertext goes: the rest of its field's ``AliasPath`` after the key, the
# ciphertext, and the kinds of JSON the field reads where the path ends (``_shape_of``).
_Placement = tuple[tuple[Any, ...], str, frozenset[Any]]

# The shape of a field that reads a scalar where its path ends.
_SCALAR: frozenset[Any] = frozenset({"scalar"})

# The kinds of JSON a container is, and every kind a field that takes any value reads.
_CONTAINER_KINDS = frozenset({"mapping", "list"})
_EVERY_KIND: frozenset[Any] = frozenset({"scalar", "mapping", "list", "null"})

# What the items of a container read that its type does not say (``_said_of``): any kind,
# for all validate knows, but no null it can vouch for (``_takes_null_at``).
_UNSAID: frozenset[Any] = _EVERY_KIND | {"unsaid"}

# What lays out the value of one spot (``_layouts``): its placements, then those going on.
_LayoutKind = Callable[[list[_Placement], list[_Placement]], Iterator[Any]]

# The most layouts of the factory fields' ciphertexts the model is built on
# (``_input_the_model_loads``).
_MAX_LAYOUTS = 64

# The farthest index, from either end, into a list of an encrypted JSON value that a layout
# makes room for (``_too_far``).
_MAX_INDEX = 1000


class _LaidOutText(str):
    """A ciphertext a layout put where the paths reaching it end (``_leaf_layouts``)."""

    __slots__ = ()


class _LaidOutDict(dict):
    """A mapping a layout made up for the paths that go on through it by key.

    ``omitted`` holds the keys left out of it on purpose: the paths through them miss.
    ``accepted`` holds the kinds every field that reads it whole takes (``_accepted_here``),
    and ``name`` the key or index it sits under (``_name_children``).
    """

    def __init__(
        self,
        entries: Iterable[tuple[Any, Any]] = (),
        omitted: Iterable[Any] = (),
        accepted: frozenset[Any] = frozenset(),
    ):
        super().__init__(entries)
        self.omitted = frozenset(omitted)
        self.accepted = accepted
        self.name: Any = None


class _LaidOutList(list):
    """A list a layout made up for the paths that go on through it by index.

    ``omitted``, ``accepted`` and ``name`` are as for a ``_LaidOutDict``. ``closed`` marks a
    list in which an index from the start and one from the end share an item: with more
    items, they would read two (``_wants_what_was_omitted``).
    """

    def __init__(
        self,
        items: Iterable[Any] = (),
        omitted: Iterable[Any] = (),
        accepted: frozenset[Any] = frozenset(),
        closed: bool = False,
    ):
        super().__init__(items)
        self.omitted = frozenset(omitted)
        self.accepted = accepted
        self.closed = closed
        self.name: Any = None


# The kind of JSON each container a layout makes up is.
_KIND_OF: dict[type, str] = {_LaidOutDict: "mapping", _LaidOutList: "list"}


@dataclass(frozen=True)
class _LayoutTrial:
    """A build of the model on one layout, judged as the constraint pass judges its errors."""

    model: type[BaseSettings]
    schema: SchemaMetadata
    left_out: Collection[str]
    stand_ins: Collection[str]
    nested_state: _NestedConstraintState
    missing_required: Collection[str]
    guarded: bool

    def build(self, values: Mapping[str, Any]) -> _BuildOutcome:
        """What building the model on ``values`` gives: the model, or what the build raised.

        Built on a copy (``_fresh_input``), as a ``mode="before"`` validator may change what
        it gets.
        """
        try:
            with _guard_stand_in_type(self.guarded):
                built = _build_model(self.model, _fresh_input(values))
                return _BuildOutcome(built=built, given=values)
        except Exception as exc:
            return _BuildOutcome(error=exc, given=values)

    def loads(self, outcome: _BuildOutcome) -> bool:
        """Whether a build that gave ``outcome`` loaded the model but for errors validate drops.

        A build that raised anything but a validation error did not.
        """
        from pydantic import ValidationError

        if outcome.error is None:
            return True
        if not isinstance(outcome.error, ValidationError):
            return False
        judged = ValidationResult(valid=False, missing_required=set(self.missing_required))
        _record_constraint_errors(
            self.schema,
            outcome.error,
            judged,
            self.left_out,
            self.stand_ins,
            replace(self.nested_state, model_input=outcome.given),
        )
        return not judged.type_errors


@dataclass(frozen=True)
class _BuildOutcome:
    """What one build of the model gave: the model built, or what the build raised."""

    built: Any = None
    error: Exception | None = None
    given: Mapping[str, Any] = field(default_factory=dict)  # the input it was built from

    def result(self) -> Any:
        """The model built, or what the build raised, raised again."""
        if self.error is not None:
            raise self.error
        return self.built


def _built(
    outcome: _BuildOutcome | None, model: type[BaseSettings], values: dict[str, Any], guarded: bool
) -> Any:
    """The model built from ``values``: the build a layout trial already ran, else a new one.

    A model is built once per layout: built again, a ``default_factory`` or hook that keeps
    state ran twice where the app runs it once (#1160 review).
    """
    if outcome is not None:
        return outcome.result()
    with _guard_stand_in_type(guarded):
        return _build_model(model, values)


def _factory_placements(
    schema: SchemaMetadata,
    ciphertext_fields: Mapping[str, tuple[str, str]],
    stand_ins: Collection[str],
    present: Collection[str] = (),
) -> dict[str, list[_Placement]]:
    """Where the ciphertext of each encrypted field a ``default_factory`` serves goes, by key.

    Only for a field with no stand-in. Left out, the field took its default in the build, so
    its factory ran where the app, which reads the decrypted value, never calls it: a factory
    that raised failed a file the app loads (#1098 review). The ciphertext keeps the factory
    from running. What the field makes of it is dropped with the field's other errors, as it
    stays left out. It goes where the field reads it: for a key that heads the field's
    ``AliasPath``, at the end of the path (``{"token": ...}`` under ``PAYLOAD`` for
    ``AliasPath("PAYLOAD", "token")``). An encrypted nested leaf needs none of this: its
    field's key holds the container seeded for it (``_store_nested_field_value``), so its
    factory does not run.
    """
    by_key: dict[str, list[_Placement]] = {}
    for field_name, (input_key, ciphertext) in ciphertext_fields.items():
        field_meta = schema.fields[field_name]
        if field_name in stand_ins or field_meta.default_factory is None:
            continue
        tail = _alias_path_tail(schema, field_name, input_key)
        by_key.setdefault(input_key, []).append((tail, ciphertext, _shape_of(field_meta)))
    return {
        key: placements if _key_decoded(schema, key, present) else _as_text(placements)
        for key, placements in by_key.items()
    }


def _as_text(placements: list[_Placement]) -> list[_Placement]:
    """One leaf for all of ``placements``: the key's value is text, not JSON.

    Every ``AliasPath`` into it misses, and the factories of those fields run, in the app
    too: where the app does not JSON-decode the key (``_key_decoded``), or past
    ``_MAX_INDEX`` (``_too_far``), where validate fails the file anyway.
    """
    return [((), ciphertext, _SCALAR) for _, ciphertext, _ in placements]


def _key_decoded(schema: SchemaMetadata, key: str, present: Collection[str] = ()) -> bool:
    """Whether the app JSON-decodes the value of ``key`` before its fields read it.

    pydantic-settings prepares the value for each field that reads the key, in the order the
    fields are declared, and keeps the last one's. It is decoded for a complex field, or one
    that reads inside it through an ``AliasPath``, unless ``NoDecode`` or
    ``enable_decoding=False`` keeps it text for that field: there an ``AliasPath`` into it
    missed in the app, while validate laid out a value for it (#1160 review).
    """
    readers = [fm for fm in schema.fields.values() if _key_read(fm, key, present) == key]
    if not readers:
        return True
    last = readers[-1]
    if decoding_disabled(last.type_metadata, schema.enable_decoding, last.field_type):
        return False
    complex_value = field_complexity(last.field_type, last.type_metadata)[0]
    return complex_value or bool(_alias_path_tail(schema, last.name, key))


def _key_read(field_meta: FieldMetadata, key: str, present: Collection[str]) -> str | None:
    """The key the app reads ``field_meta`` by, where ``key`` is one of its input keys.

    The first of its input keys the file holds (``present``): a later ``AliasChoices("OTHER",
    "PAYLOAD")`` field the file serves through ``OTHER`` leaves ``PAYLOAD`` to the fields
    before it, and the app decodes it for them (#1160 review). ``key`` itself when
    ``present`` is not known.
    """
    keys = _field_input_keys(field_meta)
    if key not in keys:
        return None
    return next((name for name in keys if name in present), key)


def _shape_of(field_meta: FieldMetadata) -> frozenset[Any]:
    """The kinds of JSON the field reads where its path ends (``_container_kinds``).

    Only ``"scalar"`` for a ``Json`` field, which decodes text of its own.
    """
    if _decodes_text(field_meta.type_metadata):
        return _SCALAR
    return _container_kinds(field_meta.field_type)


def _decodes_text(metadata: Iterable[Any]) -> bool:
    """Whether ``metadata`` holds pydantic's ``Json``, whose field reads JSON text."""
    return any(isinstance(marker, pydantic.Json) for marker in metadata)  # type: ignore[misc]


def _container_kinds(annotation: Any, items: bool = True) -> frozenset[Any]:
    """The kinds of JSON the app's value for ``annotation`` can be, one per union member.

    ``"mapping"``, ``"list"``, ``"scalar"`` or ``"null"`` (``_kinds_of_one``), with markers
    beside ``"list"`` for the items (``_fixed_items``, ``_item_kinds``) unless ``items`` is
    false. A ``RootModel`` reads what its ``root`` reads, and a union what each member reads,
    ``None`` null (``_union_kinds``). The kinds of an item carry no markers of their own: only
    its kinds are asked of it, and a type that holds itself, as ``type Tree = list[Tree]``
    or a ``RootModel[list[Tree]]``, told its items' items until ``RecursionError`` (#1160
    review).
    """
    inner, markers = _unwrap_annotation(annotation)
    if _decodes_text(markers):
        return _SCALAR
    root = _root_model_field(inner)
    if root is not None and root.annotation is not None:
        return _container_kinds(root.annotation, items)
    if get_origin(inner) in (Union, UnionType):
        return _union_kinds(get_args(inner), items)
    return _kinds_of_one(inner, items)


def _union_kinds(members: tuple[Any, ...], items: bool) -> frozenset[Any]:
    """The kinds of JSON a union reads: those of any member, and with ``items`` each member's
    own beside them (``("members", ...)``), as a layout must suit one member whole
    (``_members_of``)."""
    kinds = [_container_kinds(member, items) for member in members]
    merged = frozenset().union(*kinds)
    return merged | {("members", tuple(kinds))} if items else merged


def _kinds_of_one(annotation: Any, items: bool = True) -> frozenset[Any]:
    """The kinds of JSON one type that is no union reads.

    Null for ``None``, every kind for ``Any`` or ``object``, a ``Literal``'s values' kinds.
    A ``str | None`` and a ``list[str] | None`` share null: where they read one item, the
    app loads ``[null]``, and taken for a scalar and a list alone they shared nothing (#1160
    review). A ``NamedTuple`` reads a list or a mapping (``_NAMED_TUPLE``).
    """
    if annotation in (Any, object):
        return _ANY_KINDS
    if annotation in (None, type(None)):
        return frozenset({"null"})
    if get_origin(annotation) is Literal:
        return frozenset("null" if value is None else "scalar" for value in get_args(annotation))
    if _is_named_tuple(annotation):
        return _NAMED_TUPLE
    told = _item_kinds(annotation) if items else ()
    return frozenset({_kind_of(annotation), *_fixed_items(annotation), *told})


# The kinds of JSON ``Any`` reads: every one, holding any value.
_ANY_KINDS = _EVERY_KIND | {("each", _EVERY_KIND), ("values", _EVERY_KIND)}

# The kinds of JSON a ``NamedTuple`` reads: pydantic takes its items in order or a mapping of
# them by name, and what each reads its arguments do not say (``_UNSAID``). Taken for a list
# alone, ``{"a": "x"}`` for one read whole beside a ``list[str]`` at ``[0]`` failed (#1160
# review).
_NAMED_TUPLE: frozenset[Any] = frozenset(
    {"list", "mapping", ("each", _UNSAID), ("values", _UNSAID)}
)


def _is_named_tuple(annotation: Any) -> bool:
    """Whether ``annotation`` is a ``NamedTuple`` class: a tuple with named fields."""
    return (
        isinstance(annotation, type)
        and issubclass(annotation, tuple)
        and hasattr(annotation, "_fields")
    )


def _item_kinds(annotation: Any) -> tuple[tuple[Any, ...], ...]:
    """What the items of a container type read, beside its kind (``_kinds_said``).

    ``("at", i, kinds)`` for each item of a fixed tuple, ``("model", model)`` for a model,
    whose fields say what each key reads (``_model_kinds_at``), and what every item of
    another container reads (``_uniform_items``).
    """
    args = get_args(annotation)
    origin = get_origin(annotation) or annotation
    if origin is tuple and _fixed_arguments(args):
        return tuple(("at", index, _container_kinds(arg, False)) for index, arg in enumerate(args))
    model = _nested_model_class(origin)
    if model is not None:
        return (("model", model),)
    return _uniform_items(_kind_of(annotation), origin, args)


def _uniform_items(kind: str, origin: Any, args: tuple[Any, ...]) -> tuple[tuple[Any, ...], ...]:
    """``("each", kinds)`` for the items of a list type and ``("values", kinds)`` for the
    values of a mapping type, as its arguments say (``_said_of``); nothing for a scalar."""
    if kind == "list":
        return (("each", _said_of(origin, _PLAIN_LISTS, args[:1])),)
    if kind == "mapping":
        return (("values", _said_of(origin, _PLAIN_MAPPINGS, args[1:2])),)
    return ()


# The list and mapping types whose items all read the one type they are given.
_PLAIN_LISTS = frozenset(
    {list, tuple, set, frozenset, deque, Sequence, MutableSequence, AbstractSet, MutableSet}
)
_PLAIN_MAPPINGS = frozenset({dict, Mapping, MutableMapping, defaultdict, OrderedDict})


def _said_of(origin: Any, plain: frozenset[Any], args: tuple[Any, ...]) -> frozenset[Any]:
    """The kinds of JSON the items of a container read: those of the type in ``args``.

    Every kind for a bare one, and ``_UNSAID`` for a container that is no ``plain`` one,
    such as a ``TypedDict``, a ``Counter`` or a subclass of ``list``, whose items read what
    the arguments do not say.
    """
    if origin not in plain:
        return _UNSAID
    return _container_kinds(args[0], False) if args else _EVERY_KIND


def _fixed_items(annotation: Any) -> tuple[tuple[str, int], ...]:
    """``(("items", n),)`` for a tuple of ``n`` fixed items, whose JSON list has ``n``, else ``()``."""
    if get_origin(annotation) is not tuple:
        return ()
    args = get_args(annotation)
    return (("items", len(args)),) if _fixed_arguments(args) else ()


def _fixed_arguments(args: tuple[Any, ...]) -> bool:
    """Whether a tuple's arguments fix its items: some, and no ``...`` among them."""
    return bool(args) and ... not in args


def _kind_of(annotation: Any) -> str:
    """The kind of JSON the app's value for one type is (``_container_kinds``).

    ``"scalar"`` for a type the app takes no JSON for. A complex one is a container
    (``field_complexity``): a sequence or a set reads a list, and a model, a mapping or a
    dataclass a mapping.
    """
    if not field_complexity(annotation)[0]:
        return "scalar"
    origin = get_origin(annotation) or annotation
    sequence = isinstance(origin, type) and issubclass(origin, (Sequence, AbstractSet))
    return "list" if sequence else "mapping"


def _with_factory_ciphertexts(
    trial: _LayoutTrial,
    values: dict[str, Any],
    ciphertext_fields: Mapping[str, tuple[str, str]],
    result: ValidationResult,
) -> tuple[dict[str, Any], _BuildOutcome | None]:
    """``values`` with the ciphertexts of ``_factory_placements`` laid out under their keys.

    All the paths that read one key are laid out at once (``_layouts``), so no field's place
    hangs on the order the fields are declared in, and a value already under the key is kept
    (``_kept_over``). The paths can find their values in more than one shape of the key's
    JSON: the input is the first the model loads, else the likeliest
    (``_input_the_model_loads``). One shape alone failed a file the app loads in another, and
    an error against a shape it made up was dropped, which passed a file no JSON serves
    (#1160 review). Past ``_MAX_LAYOUTS`` shapes, none of which loads, validate cannot judge
    the file, which fails. With the input comes the trial's build of it, when one ran, for
    ``_built`` to keep.
    """
    present = {*values, *(input_key for input_key, _ in ciphertext_fields.values())}
    by_key = _factory_placements(trial.schema, ciphertext_fields, trial.stand_ins, present)
    far = _too_far(by_key)
    if far:
        result.type_errors.setdefault(MODEL_ERROR_KEY, _too_far_message(far))
        by_key = {key: _as_text(by_key[key]) if key in far else by_key[key] for key in by_key}
    cut: list[bool] = []
    token = _SEARCH_CUT.set(cut)
    try:
        inputs = _factory_inputs(values, by_key)
        chosen, outcome, untried = _input_the_model_loads(trial, inputs, cut)
    finally:
        _SEARCH_CUT.reset(token)
    if untried:
        result.type_errors.setdefault(MODEL_ERROR_KEY, _untried_layouts(by_key))
    return chosen, outcome


def _too_far(by_key: Mapping[str, list[_Placement]]) -> list[str]:
    """The keys a path reads at an index past ``_MAX_INDEX``, from either end.

    A list that long is laid out item by item: ``AliasPath("PAYLOAD", 10_000_000)`` made one
    of ten million items, which validate cannot judge in reasonable time (#1160 review).
    """
    steps = {
        key: [step for tail, _, _ in placements for step in tail]
        for key, placements in by_key.items()
    }
    return sorted(key for key, found in steps.items() if any(_far(step) for step in found))


def _far(step: Any) -> bool:
    """Whether ``step`` is an index past ``_MAX_INDEX`` from either end."""
    return isinstance(step, int) and abs(step) > _MAX_INDEX


def _too_far_message(keys: Collection[str]) -> str:
    """Why the file fails when a path reads past ``_MAX_INDEX`` (``_too_far``)."""
    return (
        f"a field with a default_factory reads the encrypted {', '.join(keys)} at an index past "
        f"{_MAX_INDEX}, more items than validate lays out, so it could not judge this file"
    )


def _input_the_model_loads(
    trial: _LayoutTrial, inputs: Iterator[dict[str, Any]], cut: Collection[bool] = ()
) -> tuple[dict[str, Any], _BuildOutcome | None, bool]:
    """The first of ``inputs`` the model loads, else the first; its build; whether some went untried.

    With one input, nothing is built here. Else the first, the likeliest layout, is built
    first, and the others only when the model does not load it, ``_MAX_LAYOUTS`` in all at
    most. The file passes when the model loads any: the app loads it when its decrypted
    JSON has that shape. A model whose own code keeps state across builds sees one build
    per layout tried. When the search left layouts out (``cut``, ``_live``), the first is
    built even alone, and the ones tried not loading say some went untried.
    """
    first = next(inputs)
    others = itertools.islice(inputs, _MAX_LAYOUTS)
    second = next(others, None)
    if second is None and not cut:
        return first, None, False
    first_outcome = trial.build(first)
    if trial.loads(first_outcome):
        return first, first_outcome, False
    rest = others if second is None else itertools.chain([second], others)
    for tried, values in enumerate(rest, start=2):
        if tried > _MAX_LAYOUTS:
            return first, first_outcome, True
        outcome = trial.build(values)
        if trial.loads(outcome):
            return values, outcome, False
    return first, first_outcome, bool(cut)


def _untried_layouts(by_key: Mapping[str, list[_Placement]]) -> str:
    """Why the file fails when ``_input_the_model_loads`` stopped before the model loaded."""
    return (
        "the fields with a default_factory that read the encrypted "
        f"{', '.join(sorted(by_key))} can find their values in more than {_MAX_LAYOUTS} shapes "
        "of its JSON, and the model loads none of those validate tried, so it could not judge "
        "this file"
    )


def _factory_inputs(
    values: dict[str, Any], by_key: Mapping[str, list[_Placement]]
) -> Iterator[dict[str, Any]]:
    """``values`` with each key of ``by_key`` holding a layout of its placements, likeliest first."""
    options = [functools.partial(_layouts, group) for group in by_key.values()]
    for laid_out in _each_combination(options):
        held = dict(zip(by_key, laid_out, strict=True))
        _name_children(held)
        yield {
            **values,
            **{key: _kept_over(values.get(key, _UNSET), value) for key, value in held.items()},
        }


def _alias_path_tail(schema: SchemaMetadata, field_name: str, input_key: str) -> tuple[Any, ...]:
    """What follows ``input_key`` in the ``AliasPath`` the field reads it by, or ``()``.

    Empty for a key the field reads whole: its name, a plain alias, or a path of one name.
    """
    field_meta = schema.fields[field_name]
    if schema.model_class is None or _nested_binding_for_input_key(field_meta, input_key) is None:
        return ()
    info = schema.model_class.model_fields[field_name]
    alias = info.validation_alias if info.validation_alias is not None else info.alias
    choices = alias.choices if isinstance(alias, pydantic.AliasChoices) else [alias]
    paths = (c.path for c in choices if isinstance(c, pydantic.AliasPath))
    return next((tuple(path[1:]) for path in paths if path[0] == input_key), ())


_UNSET = object()


def _layouts(placements: list[_Placement]) -> Iterator[Any]:
    """Each JSON value this spot can hold for the placements that reach it, likeliest first.

    A leaf (``_leaf_layouts``), in which every path that goes on misses, or a container for
    the paths that go on: a mapping for those that go on by key (``_keyed_layouts``), a list
    for those that go on by index (``_indexed_layouts``), and the others miss. The likeliest
    comes first (``_kinds_here``). Nothing here depends on the order of ``placements``.
    """
    going_on = [placement for placement in placements if placement[0]]
    for kind in _kinds_here(placements, going_on):
        yield from kind(placements, going_on)


def _kinds_here(placements: list[_Placement], going_on: list[_Placement]) -> list[_LayoutKind]:
    """The kinds of value this spot can hold, the likeliest first.

    A leaf (``_leaf_first``), else the container more of the paths going on need, a mapping
    on a tie. The others follow, the containers first: the model may load one shape alone.
    """
    by_index = sum(isinstance(tail[0], int) for tail, _, _ in going_on)
    counts = [(_keyed_layouts, len(going_on) - by_index), (_indexed_layouts, by_index)]
    containers = [kind for kind, count in sorted(counts, key=lambda kind: -kind[1]) if count]
    if _leaf_first(placements, going_on):
        return [_leaf_layouts, *containers]
    return [*containers, _leaf_layouts]


def _leaf_first(placements: list[_Placement], going_on: list[_Placement]) -> bool:
    """Whether the likeliest value here is a leaf.

    It is when a path that ends here has a field that takes no container, or when no path
    goes on: the app's JSON then has a scalar here, the paths that go on miss, and their
    factories run, in the app too.
    """
    return not going_on or any(
        not tail and not shape & _CONTAINER_KINDS for tail, _, shape in placements
    )


# The empty container of each kind a leaf can be, and the type of the steps by which a path
# goes on into it.
_EMPTY_CONTAINERS: dict[str, tuple[type, type]] = {
    "mapping": (_LaidOutDict, str),
    "list": (_LaidOutList, int),
}


def _leaf_layouts(placements: list[_Placement], going_on: list[_Placement]) -> Iterator[Any]:
    """Each leaf this spot can hold, in which every path that goes on misses.

    Fields whose paths end at one spot read one value, as they read one ciphertext: one whose
    field reads a scalar, when one does. Fields that all take only containers read an empty
    one, of each kind they all take (``_empty_leaf``): a container read whole above them sees
    what they read. A ciphertext passed there as the ``str`` a ``dict[str, str]`` read whole
    wants, while the field it served reads a list (#1160 review).
    """
    accepted = _accepted_here(placements)
    kinds = [kind for kind in _EMPTY_CONTAINERS if kind in accepted]
    if kinds and "scalar" not in accepted:
        yield from (_empty_leaf(kind, going_on, accepted) for kind in kinds)
        return
    yield _ciphertext_leaf(placements)


def _ciphertext_leaf(placements: list[_Placement]) -> _LaidOutText:
    """The ciphertext of a field that takes no container here, when one does, else of any path."""
    scalars = [
        leaf for tail, leaf, shape in placements if not tail and not shape & _CONTAINER_KINDS
    ]
    return _LaidOutText(min(scalars or [leaf for _, leaf, _ in placements]))


def _empty_leaf(kind: str, going_on: list[_Placement], accepted: frozenset[Any]) -> Any:
    """An empty container of ``kind``, which every field ending at its spot takes.

    It leaves out on purpose (``omitted``) the steps the paths going on into it take, so an
    error that wants them back is no error the decrypted JSON can avoid.
    """
    container, step = _EMPTY_CONTAINERS[kind]
    omitted = (tail[0] for tail, _, _ in going_on if isinstance(tail[0], step))
    return container((), omitted, accepted)


def _keyed_layouts(placements: list[_Placement], going_on: list[_Placement]) -> Iterator[Any]:
    """Each mapping in which every key the paths go on by holds a layout of those paths.

    Under a field that reads this spot whole, a key can be left out too (``omitted``): the
    paths through it then miss, and their factories run, as in the app with that JSON. The
    field read whole may refuse the key, as a ``dict[str, str]`` refuses a list in it. Each
    key holds a value of a kind both take (``_item_plans``, ``_item_choices``).
    """
    keyed = [placement for placement in going_on if not isinstance(placement[0][0], int)]
    by_key = _by_first_step(keyed, lambda key: key)
    accepted = _accepted_here(placements)
    omittable = _read_whole_here(placements)
    readers = _whole_readers(placements, "mapping")
    for plans in _item_plans(by_key, readers, "mapping", omittable):
        options = [
            functools.partial(_item_choices, group, plan, omittable)
            for group, plan in zip(by_key.values(), plans, strict=True)
        ]
        for laid_out in _each_combination(options):
            yield _mapping_of(dict(zip(by_key, laid_out, strict=True)), accepted)


def _whole_readers(placements: list[_Placement], kind: str) -> list[frozenset[Any]]:
    """The shapes of the fields whose paths end here and that read a ``kind`` here, whole."""
    return [shape for tail, _, shape in placements if not tail and kind in shape]


def _read_whole_here(placements: list[_Placement]) -> bool:
    """Whether a path that ends here has a field that reads a container here, whole."""
    return any(not tail and shape & _CONTAINER_KINDS for tail, _, shape in placements)


def _accepted_here(placements: list[_Placement]) -> frozenset[Any]:
    """The kinds of JSON every field whose path ends here takes: none when no path does."""
    ending = [shape for tail, _, shape in placements if not tail]
    return frozenset.intersection(*ending) if ending else frozenset()


def _mapping_of(held: dict[Any, Any], accepted: frozenset[Any]) -> _LaidOutDict:
    """The mapping of the layouts in ``held``, which leaves out each key held as ``_UNSET``."""
    omitted = [key for key, value in held.items() if value is _UNSET]
    kept = {key: value for key, value in held.items() if value is not _UNSET}
    _name_children(kept)
    return _LaidOutDict(kept.items(), omitted, accepted)


def _name_children(held: Mapping[Any, Any]) -> None:
    """Tell each container a layout made up in ``held`` the key or index it sits under."""
    for name, value in held.items():
        if type(value) in _KIND_OF:
            value.name = name


def _indexed_layouts(placements: list[_Placement], going_on: list[_Placement]) -> Iterator[Any]:
    """Each list in which every index the paths go on by holds a layout of those paths.

    Positive indices take the first slots and negative ones the last, in each length the
    app's JSON can have (``_list_lengths``). The slots no path reads are JSON nulls.
    """
    indexed = [placement for placement in going_on if isinstance(placement[0][0], int)]
    accepted = _accepted_here(placements)
    readers = _whole_readers(placements, "list")
    for size in _list_lengths(indexed, placements):
        yield from _lists_of_size(indexed, size, accepted, readers)


def _list_lengths(indexed: list[_Placement], placements: list[_Placement]) -> list[int]:
    """The lengths a list laid out for the indices of ``indexed`` can have, likeliest first.

    First a list just long enough that no two different indices share a slot. Then each
    shorter one in which every index still has an item, where a positive and a negative
    index share one (``_lists_of_size``). Then a list as long as a fixed-length tuple read
    whole here (``_fixed_lengths``), up to ``_MAX_INDEX``. Last each shorter one still, in
    which the indices past its end miss, and their factories run, as in the app with that
    JSON: a list of at most one item, or a ``tuple[str]``, read whole beside ``[0]`` and
    ``[1]``, where only ``[1]``'s factory makes a value, loads ``["a"]``, and every longer
    list failed the file (#1160 review). A length in which some item can hold no value the
    fields reading it all take yields no list (``_item_choices``).
    """
    first, last = _list_ends(indexed)
    kept = range(first + last - 1, 0, -1)
    reach = max(first, last)
    longer = _longer_lengths(placements, first + last)
    return [
        first + last,
        *(s for s in kept if s >= reach),
        *longer,
        *(s for s in kept if s < reach),
    ]


def _longer_lengths(placements: list[_Placement], size: int) -> list[int]:
    """The lengths of fixed-length tuples read whole here past ``size``, up to ``_MAX_INDEX``."""
    return sorted(length for length in _fixed_lengths(placements) if size < length <= _MAX_INDEX)


def _fitting(indexed: list[_Placement], size: int) -> list[_Placement]:
    """The placements of ``indexed`` whose index has an item in a list of ``size``."""
    return [placement for placement in indexed if -size <= placement[0][0] < size]


def _fixed_lengths(placements: list[_Placement]) -> set[int]:
    """The lengths of the fixed-length tuples read whole here (``_fixed_items``).

    The app's JSON list then has that length, with the items no path reads between the ones
    counted from the start and from the end: ``tuple[dict[str, str], str, list[str]]`` read
    whole beside ``t[0].x`` and ``t[-1][0]`` loads ``[{"x": "a"}, "middle", ["b"]]``, while
    in a list of two items the last list stood where the tuple wants its ``str`` (#1160
    review).
    """
    shapes = [shape for tail, _, shape in placements if not tail]
    return {item[1] for shape in shapes for item in shape if _counts_items(item)}


def _counts_items(item: Any) -> bool:
    """Whether ``item`` of a shape is a fixed tuple's ``("items", n)`` (``_fixed_items``)."""
    return isinstance(item, tuple) and item[0] == "items"


def _list_ends(indexed: list[_Placement]) -> tuple[int, int]:
    """How far the indices of ``indexed`` reach: from the start, and from the end."""
    first = max((tail[0] + 1 for tail, _, _ in indexed if tail[0] >= 0), default=0)
    return first, max((-tail[0] for tail, _, _ in indexed if tail[0] < 0), default=0)


def _lists_of_size(
    indexed: list[_Placement], size: int, accepted: frozenset[Any], readers: list[frozenset[Any]]
) -> Iterator[Any]:
    """Each list of ``size`` items whose every index of ``indexed`` holds a layout of its paths.

    Where a positive and a negative index reach one item, their paths share it: with
    ``tuple[str]`` read whole, ``t[0]`` and ``t[-1]`` are one item of ``["x"]``, which the app
    loads, and the list of two separate items failed the tuple (#1160 review). An index past
    the end is left out on purpose (``omitted``): a reader that wants more items would make
    its path reach one.
    """
    fits = _fitting(indexed, size)
    omitted = {placement[0][0] for placement in indexed} - {placement[0][0] for placement in fits}
    by_slot = _by_first_step(fits, lambda index: index % size)
    for plans in _item_plans(by_slot, readers, "list"):
        options = [
            functools.partial(_item_choices, group, plan, False)
            for group, plan in zip(by_slot.values(), plans, strict=True)
        ]
        for laid_out in _each_combination(options):
            held = dict(zip(by_slot, laid_out, strict=True))
            _name_children(held)
            items = (held.get(slot) for slot in range(size))
            yield _LaidOutList(items, omitted, accepted, _closed(fits, size, readers))


def _closed(fits: list[_Placement], size: int, readers: list[frozenset[Any]]) -> bool:
    """Whether a list of ``size`` holds all the items it can: more would move the items an
    index from the end reaches.

    Where it shares an item with an index from the start (``_shares_an_item``), or is
    shorter than a tuple of fixed length read whole, which is tried at its own length: a
    ``tuple[str, str, list[str]]`` read whole beside a ``str`` at ``t[-1]`` passed on
    ``[C]``, while its ``t[-1]`` must be a list (#1160 review).
    """
    from_the_end = any(index < 0 for (index, *_), _, _ in fits)
    fixed = [item[1] for shape in readers for item in shape if _counts_items(item)]
    return _shares_an_item(fits, size) or (from_the_end and size < max(fixed, default=0))


def _shares_an_item(fits: list[_Placement], size: int) -> bool:
    """Whether an index from the start and one from the end reach one item of ``size``."""
    slots = [
        {index % size for (index, *_), _, _ in fits if (index < 0) is end} for end in (False, True)
    ]
    return bool(slots[0] & slots[1])


def _by_first_step(
    placements: list[_Placement], slot: Callable[[Any], Any]
) -> dict[Any, list[_Placement]]:
    """The placements by the slot their first step reaches, each with that step taken."""
    groups: dict[Any, list[_Placement]] = {}
    for tail, leaf, holds_object in placements:
        groups.setdefault(slot(tail[0]), []).append((tail[1:], leaf, holds_object))
    return groups


def _each_combination(options: list[Callable[[], Iterator[Any]]]) -> Iterator[tuple[Any, ...]]:
    """Each choice of one value per item, the likeliest of each first, made as it is asked.

    ``options[i]()`` starts the choices of item ``i`` anew (``_item_choices``).
    ``itertools.product`` makes every choice of each item before the first combination, and
    their number grows with each spot the paths share. One iterator per item on a stack, not
    one call: a call per item raised ``RecursionError`` for 1200 encrypted fields (#1160
    review). An item that can hold nothing leaves no combination, found before any is
    made: else the items before it were combined in every way, each time to no end, 2**26
    times for a list of 27 (#1160 review). The choices started to find that out are the
    first the combinations use (``_started_choices``): started anew, each level of a path of
    24 keys found its first choice twice, 2**24 times in all (#1160 review).
    """
    if not options:
        yield ()
        return
    fresh = _started_choices(options)
    if fresh is None:
        return
    stack = [fresh[0]]
    deepest = 0  # the items below it are started anew, the first time from ``fresh``
    chosen: list[Any] = []
    while stack:
        head = next(stack[-1], _SPENT)
        if head is _SPENT:
            stack.pop()
            del chosen[len(stack) - 1 :]
        elif len(stack) == len(options):
            yield (*chosen, head)
        else:
            chosen.append(head)
            depth = len(stack)
            stack.append(fresh[depth] if depth > deepest else options[depth]())
            deepest = max(deepest, depth)


def _started_choices(options: list[Callable[[], Iterator[Any]]]) -> list[Iterator[Any]] | None:
    """The choices of each item, started, the first found: None when an item has none."""
    started: list[Iterator[Any]] = []
    for option in options:
        choices = option()
        first = next(choices, _SPENT)
        if first is _SPENT:
            return None
        started.append(itertools.chain([first], choices))
    return started


# What an iterator of ``_each_combination`` gives once it has given every choice.
_SPENT = object()


# What an item of a container can hold (``_item_plan``): the kinds of JSON every field that
# reads it takes, and whether null can stand there.
_ItemPlan = tuple[frozenset[Any], bool]


def _item_plans(
    by_step: Mapping[Any, list[_Placement]],
    readers: list[frozenset[Any]],
    kind: str,
    omittable: bool = False,
) -> Iterator[tuple[_ItemPlan, ...]]:
    """The plan of each item of a container (``_item_plan``), for each choice of one member of
    each union read whole that reads a ``kind`` (``_members_of``), no plan twice.

    The value laid out must suit one member whole: taken item by item, a ``tuple[str,
    list[str]] | tuple[list[str], str]`` took a ``str`` at both of its items, which no member
    takes, and passed a file no JSON serves (#1160 review). The members are combined reader
    by reader, each way they narrow the items once (``_member_view``): 24 readers of
    ``list[int] | list[str]`` were combined 2**24 ways, to one plan (#1160 review). A way in
    which an item can hold no value is dropped at once (``_live``), before the rest are cut
    to ``_MAX_LAYOUTS``: cut first, the only way 7 readers of two 7-item tuples left the
    items their ``list[str]`` fields need was lost, and the file failed on a factory (#1160
    review).
    """
    groups = list(by_step.values())
    steps = list(by_step)
    above: list[tuple[tuple[frozenset[Any] | None, bool], ...]] = [((None, True),) * len(steps)]
    for shape in readers:
        views = dict.fromkeys(_member_view(member, steps) for member in _members_of(shape, kind))
        narrowed = dict.fromkeys(_narrowed(state, view) for state in above for view in views)
        above = _live(list(narrowed), groups, omittable)
    seen: set[tuple[_ItemPlan, ...]] = set()
    for state in above:
        told = zip(by_step.values(), state, strict=True)
        plans = tuple(_item_plan(group, *narrowed) for group, narrowed in told)
        if plans not in seen:
            seen.add(plans)
            yield plans


def _live(
    states: list[tuple[Any, ...]], groups: list[list[_Placement]], omittable: bool
) -> list[tuple[Any, ...]]:
    """The first ``_MAX_LAYOUTS`` of ``states`` in which every item can hold a value.

    Under a reader of a mapping whole, an item can be left out (``omittable``), so every
    state can. A search that leaves some out past the bound is told (``_SEARCH_CUT``), so
    that a file no layout tried loads fails as one validate could not judge, not on a
    factory that ran in a layout that dropped them.
    """
    live = [state for state in states if omittable or _all_hold_values(state, groups)]
    cut = _SEARCH_CUT.get()
    if cut is not None and len(live) > _MAX_LAYOUTS:
        cut.append(True)
    return live[:_MAX_LAYOUTS]


def _all_hold_values(state: tuple[Any, ...], groups: list[list[_Placement]]) -> bool:
    """Whether every item of ``state`` can hold a value (``_item_plan``, ``_item_choices``)."""
    plans = (_item_plan(group, *told) for group, told in zip(groups, state, strict=True))
    return all(common & (_CONTAINER_KINDS | {"scalar"}) or null for common, null in plans)


# The layout searches under way (``_with_factory_ciphertexts``), each told when a layout was
# left out past ``_MAX_LAYOUTS`` (``_live``).
_SEARCH_CUT: contextvars.ContextVar[list[bool] | None] = contextvars.ContextVar(
    "_SEARCH_CUT", default=None
)


def _member_view(member: frozenset[Any], steps: list[Any]) -> tuple[Any, ...]:
    """What a member read whole says each item ``steps`` names takes (``_item_kinds_at``,
    ``None`` for nothing), and whether it is known to take null there (``_takes_null_at``)."""
    return tuple((_item_kinds_at(member, step), _takes_null_at(member, step)) for step in steps)


def _narrowed(state: tuple[Any, ...], view: tuple[Any, ...]) -> tuple[Any, ...]:
    """What every reader so far, and then the member of ``view``, lets each item hold."""
    return tuple(
        (_both(kinds, told), vouched and takes)
        for (kinds, vouched), (told, takes) in zip(state, view, strict=True)
    )


def _both(kinds: frozenset[Any] | None, told: frozenset[Any] | None) -> frozenset[Any] | None:
    """The kinds both allow, where ``None`` allows any."""
    if kinds is None or told is None:
        return told if kinds is None else kinds
    return kinds & told


def _members_of(shape: frozenset[Any], kind: str) -> list[frozenset[Any]]:
    """The members of a union read whole, of ``shape``, that read a ``kind`` (``_union_kinds``):
    the shape itself for a type that is no union."""
    unions = [item[1] for item in shape if isinstance(item, tuple) and item[0] == "members"]
    if not unions:
        return [shape]
    return [
        member for nested in unions[0] for member in _members_of(nested, kind) if kind in member
    ]


def _item_plan(group: list[_Placement], above: frozenset[Any] | None, vouched: bool) -> _ItemPlan:
    """What an item of a container can hold: the kinds of JSON the fields ending there and the
    readers of the container whole all take (``_common_kinds``, ``above`` for the readers),
    and whether null can stand there, which every reader must be known to take
    (``vouched``)."""
    common = _common_kinds(group, above)
    return common, "null" in common and vouched


def _item_choices(group: list[_Placement], plan: _ItemPlan, omittable: bool) -> Iterator[Any]:
    """The values an item of a container can hold, likeliest first, then none.

    The fields ending at the item and the readers of the container whole read one value
    there, of a kind they all take (``plan``). A scalar or a container is laid out
    (``_layouts``), and the readers judge it. Null is not: it stands as a ciphertext, only
    where every reader is known to take null there: a ``str | None`` and a ``list[str] |
    None`` read ``[null]``, under a ``tuple[None]`` too (#1160 review). With no kind in
    common, the item holds nothing, as a ``str`` under a ``tuple[None]``. Under a reader of
    a mapping whole, the item can be left out (``omittable``), as ``_UNSET``.
    """
    common, null_stands = plan
    if common & (_CONTAINER_KINDS | {"scalar"}):
        yield from _layouts(group)
    elif null_stands:
        yield _ciphertext_leaf(group)
    if omittable:
        yield _UNSET


def _common_kinds(group: list[_Placement], above: frozenset[Any] | None) -> frozenset[Any]:
    """The kinds of JSON every field ending at an item takes, and the readers above (``above``).

    Every kind when no field ends there: the item then holds what the paths through it need.
    Readers that say nothing of the item (``_item_kinds_at``) take any: ``above`` is None.
    """
    ending = [shape & _EVERY_KIND for tail, _, shape in group if not tail]
    if not ending:
        return _EVERY_KIND
    return frozenset.intersection(*ending, *([above] if above is not None else []))


def _item_kinds_at(shape: frozenset[Any], step: Any) -> frozenset[Any] | None:
    """The kinds of JSON a reader of a container whole, of ``shape``, takes at item ``step``.

    Any of a union's members' (``_kinds_said``); None when the reader says nothing of it.
    """
    said = _all_said(shape, step)
    return frozenset().union(*said) if said else None


def _takes_null_at(shape: frozenset[Any], step: Any) -> bool:
    """Whether a reader of a container whole, of ``shape``, is known to take null at ``step``.

    It must say what the item takes, and every member of a union that says must take null,
    none leaving it unsaid (``_UNSAID``): a ``NamedTuple`` whose one item reads a ``str``
    passed a ``[null]`` it refuses, and a model a key its field refuses null at (#1160
    review).
    """
    said = _all_said(shape, step)
    return bool(said) and all("null" in kinds and "unsaid" not in kinds for kinds in said)


def _all_said(shape: frozenset[Any], step: Any) -> list[frozenset[Any]]:
    """What each marker of ``shape`` says item ``step`` of its container takes, where it says."""
    said = (_kinds_said(item, step) for item in shape if isinstance(item, tuple))
    return [kinds for kinds in said if kinds is not None]


def _kinds_said(item: tuple[Any, ...], step: Any) -> frozenset[Any] | None:
    """The kinds of JSON the marker ``item`` says item ``step`` of its container takes, or None."""
    if isinstance(step, int):
        return item[-1] if item[0] == "each" or item[:2] == ("at", step) else None
    if item[0] == "model":
        return _model_kinds_at(item[1], step)
    return item[-1] if item[0] == "values" else None


def _model_kinds_at(model: type[pydantic.BaseModel], key: str) -> frozenset[Any]:
    """The kinds of JSON ``model`` takes at its key ``key``: what its field there reads.

    Every kind at a key it ignores, none at one it forbids, and ``_UNSAID`` at one it keeps as
    an extra or reads into through an ``AliasPath`` (``_model_field_for_key``).
    """
    info = _model_field_for_key(model, key, case_sensitive=True)
    if info is None:
        return _EXTRA_KINDS.get(model.model_config.get("extra"), _EVERY_KIND)
    if info is _PATH_HEAD:
        return _UNSAID
    return _SCALAR if _decodes_text(info.metadata) else _container_kinds(info.annotation, False)


# What a model takes at a key it has no field for, by its ``extra``: any kind where it ignores
# the key.
_EXTRA_KINDS: dict[Any, frozenset[Any]] = {"forbid": frozenset(), "allow": _UNSAID}


def _kept_over(existing: Any, laid_out: Any) -> Any:
    """``laid_out`` under ``existing``: what ``existing`` holds wins, mapping by mapping.

    ``existing`` is ``_UNSET`` where nothing is. A stand-in is kept as it is: its type is read
    with ``type()``, since ``isinstance`` reads its ``__class__``, which raises. A mapping
    both hold is the file's, not one a layout made up.
    """
    if existing is _UNSET:
        return laid_out
    if type(existing) is not dict or not isinstance(laid_out, dict):
        return existing
    kept = {key: _kept_over(value, laid_out.get(key, _UNSET)) for key, value in existing.items()}
    return {**laid_out, **kept}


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
            with _guard_stand_in_type(bool(placed)):
                _build_model(model, run.values)
        except Exception:
            return {
                MODEL_ERROR_KEY: f"a check of the model judges this file otherwise when the "
                f"encrypted {run.field_name} is None, which its own validators or "
                "env_parse_none_str can make it, so the model's own validators could not "
                "judge this file"
            }
    return {}


def _unjudged(exc: Exception, model_class: type[BaseSettings], placed: Collection[str]) -> str:
    """Why the model's own validators could not judge the file, when its build raised ``exc``.

    ``exc`` is a ``_ModelNotBuiltFromFileError``, an ``_EncryptedValueReadError`` or a
    ``_StandInMonitoringUnavailableError``.
    """
    if isinstance(exc, _ModelNotBuiltFromFileError):
        return (
            f"{model_class.__name__}.__init__ does not build the model from only the "
            "pydantic-settings sources envdrift gives it, so the model's own validators "
            "could not judge this file"
        )
    if isinstance(exc, _EncryptedValueReadError):
        return (
            f"a check read the encrypted {exc}, which envdrift cannot decrypt, so the "
            "model's own validators could not judge this file"
        )
    return (
        "all Python sys.monitoring tool IDs are in use, so envdrift could not guard "
        f"encrypted stand-ins ({', '.join(sorted(placed))}) while running the model's "
        "own validators"
    )


def _record_unfinished_checks(
    exc: Exception,
    placed: Collection[str],
    deferred_fields: Collection[str],
    result: ValidationResult,
) -> None:
    """Record that the model's checks raised ``exc``, no validation error, and did not finish.

    A model-level ``@model_validator`` or ``model_post_init`` can raise one; the base-type
    check already ran, so a constraint-pass failure must not crash validate (#443 review).
    With a stand-in in place (``placed``), it may be the cause (an encrypted int is its
    ciphertext text here), and either way the checks did not finish, which is no PASS
    (#1034). Likewise, when ``_check_base_types`` deferred post-decode type checking to a
    pre-type validator or nested delimiter resolution (``deferred_fields``), an unfinished
    validator run must fail closed rather than turn a crashed check into a PASS. With
    neither, ``exc`` came from the model's own code run on the file's values: a validator,
    ``model_post_init``, the ``default_factory`` of a field the file leaves unset or of an
    encrypted one whose path misses in every layout of its key's JSON
    (``_with_factory_ciphertexts``), or a model pydantic cannot build yet.
    The app runs that code when it builds its settings from the file, so a warning passed a
    file it may not start with, and ``--ci`` with it (#1098). Each error names only the
    exception's type, since its message may hold setting values.
    """
    if placed:
        result.type_errors.setdefault(
            MODEL_ERROR_KEY,
            f"the model's validators raised {type(exc).__name__} and did not "
            f"finish, so they did not check this file ({_stand_in_note(placed)})",
        )
    elif deferred_fields:
        result.type_errors.setdefault(
            MODEL_ERROR_KEY,
            f"the model's validators raised {type(exc).__name__} and did not "
            "finish before deferred field checks completed",
        )
    else:
        result.type_errors.setdefault(
            MODEL_ERROR_KEY,
            f"building the model from this file raised {type(exc).__name__} and did not "
            "finish (re-run the model directly for details)",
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


def _read_by_own_checks(
    schema: SchemaMetadata,
    ciphertext_fields: Mapping[str, tuple[str, str]],
    supplied: Collection[str] = (),
) -> dict[str, tuple[str, str]]:
    """The encrypted fields that a check of the model's own can read.

    Every one, when the model has checks of its own (``SchemaMetadata.has_own_checks``).
    Else the ones a ``default_factory`` that takes the validated data can read: those
    declared before the last such factory that runs, one whose own field the file does not
    supply (``SchemaMetadata.fields_read_by_data_factories``, ``_supplied_fields``). A later
    field needs no stand-in: a stand-in it could not get, inside a JSON value, failed a file
    the app loads (#1190).
    """
    if schema.has_own_checks:
        return dict(ciphertext_fields)
    readable = schema.fields_read_by_data_factories(supplied)
    return {name: entry for name, entry in ciphertext_fields.items() if name in readable}


def _supplied_fields(
    schema: SchemaMetadata,
    values: Mapping[str, Any],
    ciphertext_fields: Mapping[str, tuple[str, str]],
) -> set[str]:
    """The fields the file gives a value: the app reads it, and never calls their factories.

    A plaintext value the field reads whole, or one its ``AliasPath`` reaches in the decoded
    JSON (``_reaches``), or an encrypted value it reads whole: not an encrypted one its path
    goes into, which the decrypted JSON may not hold. ``META={"label": "ready"}`` supplies
    a field read at ``META.label``, while validate still asked stand-ins of the fields its
    factory could have read (#1160 review).
    """
    encrypted = {
        name
        for name, (key, _) in ciphertext_fields.items()
        if not _alias_path_tail(schema, name, key)
    }
    plain = {
        name
        for name, field_meta in schema.fields.items()
        if any(
            key in values and _reaches(values[key], _alias_path_tail(schema, name, key))
            for key in _field_input_keys(field_meta)
        )
    }
    return encrypted | plain


def _reaches(value: Any, tail: tuple[Any, ...]) -> bool:
    """Whether pydantic's ``AliasPath`` finds a value at ``tail`` inside ``value``."""
    for step in tail:
        found = _step_into(value, step)
        if found is _UNSET:
            return False
        value = found
    return True


def _step_into(value: Any, step: Any) -> Any:
    """``value[step]``, an index of a list or a key of a mapping, else ``_UNSET``."""
    if isinstance(step, int):
        return _item_at(value, step) if isinstance(value, list) else _UNSET
    return value.get(step, _UNSET) if isinstance(value, Mapping) else _UNSET


def _item_at(items: list[Any], index: int) -> Any:
    """``items[index]``, counted from either end, else ``_UNSET``."""
    return items[index] if -len(items) <= index < len(items) else _UNSET


def _model_with_stand_ins(
    schema: SchemaMetadata,
    model_class: type[BaseSettings],
    ciphertext_fields: Mapping[str, tuple[str, str]],
    result: ValidationResult,
    excluded_fields: Collection[str] = (),
    supplied: Collection[str] = (),
) -> tuple[type[BaseSettings], set[str]]:
    """The model the constraint pass validates with, and the fields given a stand-in.

    Every field whose value is encrypted gets one when the model has checks of its own:
    model-level ones (``SchemaMetadata.has_model_checks``) or a field validator, which can
    read another field through ``info.data`` (``SchemaMetadata.has_field_checks``). A
    ``default_factory`` that takes the validated data gets them for the fields declared
    before it (``_read_by_own_checks``). Left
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
    read = _read_by_own_checks(schema, ciphertext_fields, supplied)
    if not read:
        return model_class, set()
    nested = _report_nested_stand_ins(schema, read, result)
    eligible = read.keys() - nested - set(excluded_fields)
    needed = {name: ciphertext_fields[name][1] for name in eligible}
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


@dataclass(frozen=True)
class _ConstraintErrorContext:
    """Context controlling which constraint-pass errors are suppressed vs reported."""

    left_out: Collection[str] = ()
    stand_ins: Collection[str] = ()
    nested_state: _NestedConstraintState | None = None
    case_sensitive: bool = False
    missing_required: Collection[str] = ()
    schema: SchemaMetadata | None = None


def _record_constraint_errors(
    schema: SchemaMetadata,
    exc: ValidationError,
    result: ValidationResult,
    ciphertext_fields: Collection[str] = (),
    stand_ins: Collection[str] = (),
    nested_state: _NestedConstraintState | None = None,
    key_writers: Mapping[str, str] | None = None,
) -> None:
    """Map a constraint-pass ValidationError onto field or model type_errors.

    A field in ``ciphertext_fields`` was left out because its value is
    encrypted, so the model checked its default instead: an empty default
    failed ``min_length=1`` (or ``str_min_length=1``) and ``validate --ci``
    failed a file whose real value it never saw. Errors there are dropped. When
    the model has its own checks, such a field already has its error, which says
    they could not run on it (``_model_with_stand_ins``).

    A field in ``stand_ins`` was given a stand-in (``_constraint_message``). An error at an
    input key several fields read is judged on the value of ``key_writers``' field there
    (``_shared_key_message``).
    """
    ctx = _ConstraintErrorContext(
        left_out=ciphertext_fields,
        stand_ins=stand_ins,
        nested_state=nested_state,
        case_sensitive=schema.case_sensitive,
        missing_required=result.missing_required,
        schema=schema,
    )
    writers = key_writers or {}
    readers = _input_key_readers(schema, writers)
    field_at = _fields_at_keys(schema, readers, writers)
    shared = _shared_keys(schema, readers, writers)
    errors = exc.errors()
    unions = {name for name, fm in schema.fields.items() if _is_union_of_several(fm.field_type)}
    # An error at a shared key may be any reader's: no one union's members judge it.
    own = [err for err in errors if _error_key(err) not in shared]
    passing = _unions_passing_with_encrypted_inputs(own, field_at, unions, ctx)
    mapping = _ErrorMapping(field_at, shared, unions, passing)
    for err in errors:
        recorded = _recorded_error(err, schema, ctx, mapping)
        if recorded is not None:
            # Don't override a base-type message the heuristic already set.
            result.type_errors.setdefault(*recorded)


def _fields_at_keys(
    schema: SchemaMetadata, readers: Mapping[str, list[str]], writers: Mapping[str, str]
) -> dict[str, str]:
    """The field an error at each input key is reported under.

    The field that writes the value the model reads there, else the aliased field that reads
    the key, else the field the key names.
    """
    alias_to_field = {
        input_key: name
        for name, fm in schema.fields.items()
        if fm.alias is not None
        for input_key in _field_input_keys(fm)
    }
    return {
        **alias_to_field,
        **{
            key: writers[key]
            for key in readers
            if key in writers and _writes_whole_value(schema, writers[key], key)
        },
    }


class _ErrorMapping(NamedTuple):
    """How the constraint pass judges an error by the input key it is at."""

    field_at: Mapping[str, str]  # the field an error at each key is reported under
    shared: Mapping[str, tuple[str, list[str]]]  # keys read with several types: writer, readers
    unions: Collection[str]  # fields whose errors name a union member
    passing: Collection[str]  # union fields a member of which passes with the encrypted inputs


def _recorded_error(
    err: Mapping[str, Any],
    schema: SchemaMetadata,
    ctx: _ConstraintErrorContext,
    mapping: _ErrorMapping,
) -> tuple[str, str] | None:
    """The field and the message to record for ``err``, or None when nothing is recorded."""
    entry = _constraint_error_entry(schema, mapping.field_at, err)
    if entry is None:
        return None
    key = _error_key(err)
    if key in mapping.shared:
        message = _shared_key_message(err, entry, ctx, mapping.shared[key])
    else:
        at = _member_at(ctx, entry[0], tuple(err.get("loc") or ()))
        judged = _as_judged(err, entry, mapping.unions, mapping.passing, at)
        message = None if judged is None else _constraint_message(judged, entry, ctx)
    return None if message is None else (entry[0], message)


def _error_key(err: Mapping[str, Any]) -> str | None:
    """The input key a constraint-pass error is at, or None for a model-level error."""
    loc = err.get("loc") or ()
    return str(loc[0]) if loc else None


def _input_key_readers(schema: SchemaMetadata, present: Collection[str]) -> dict[str, list[str]]:
    """The fields that read each input key, given the keys the model's input holds.

    pydantic reads a field by the first of its keys the input holds, so a field whose earlier
    key is set does not read a later one: ``AliasChoices("legacy_db", "db")`` with
    ``LEGACY_DB`` set reads no ``db`` (#1171 review). A key the field reads into by an
    ``AliasPath`` may lack the path, and pydantic then tries the next one, so it stops nothing;
    nor is the field one of the key's readers: it reads a value inside the key's, and the
    layouts of an encrypted one judge it (``_writes_whole_value``).
    """
    readers: dict[str, list[str]] = {}
    for name, fm in schema.fields.items():
        for key in dict.fromkeys(_field_input_keys(fm)):
            if _nested_binding_for_input_key(fm, key) is not None:
                continue
            readers.setdefault(key, []).append(name)
            if key in present:
                break
    return readers


def _writes_whole_value(schema: SchemaMetadata, name: str, key: str) -> bool:
    """Whether field ``name`` reads ``key``'s whole value, not one inside it by an AliasPath.

    Fields that read different paths into one key read no value in common, and an error's
    location names the path: the key is not shared, and ``_as_judged`` marks an error against
    a shape a layout made up there (#1160). Judged as one key's readers, ``whole: list[str]``
    at ``PAYLOAD.a`` and ``inner: str`` at ``PAYLOAD.a.b`` excused ``whole``'s error on the
    mapping laid out for ``inner``, and validate passed a file no decrypted value loads.
    """
    fm = schema.fields.get(name)
    return fm is not None and _nested_binding_for_input_key(fm, key) is None


def _shared_keys(
    schema: SchemaMetadata, readers: Mapping[str, list[str]], writers: Mapping[str, str]
) -> dict[str, tuple[str, list[str]]]:
    """Each input key its readers read with several types: its writer, and its readers.

    One field's name can be another's alias (``db``, and ``other`` with ``alias="db"``). Fields
    that read a key as the writer's type raise the same errors on its value, so an error there
    is the writer's own, judged as one field's, union members and all (#1171 review).
    """
    return {
        key: (writers[key], names)
        for key, names in readers.items()
        if key in writers
        and _writes_whole_value(schema, writers[key], key)
        and not all(_read_alike(schema, name, writers[key]) for name in names)
    }


def _read_alike(schema: SchemaMetadata, name: str, other: str) -> bool:
    """Whether two fields read a value as one type, with the same constraints."""
    first, second = schema.fields[name], schema.fields[other]
    return first.field_type == second.field_type and first.type_metadata == second.type_metadata


def _key_writers(
    schema: SchemaMetadata,
    key_owners: Mapping[str, set[str]],
    ciphertext_fields: Mapping[str, tuple[str, str]],
) -> dict[str, str]:
    """The field whose value the model reads at each input key the file sets.

    pydantic-settings writes each field's value under its key in declaration order, so the
    last field that writes a key, with ciphertext too, writes what every reader of it gets.
    """
    order = {name: index for index, name in enumerate(schema.fields)}
    writing: dict[str, set[str]] = {key: set(names) for key, names in key_owners.items()}
    for name, (key, _) in ciphertext_fields.items():
        writing.setdefault(key, set()).add(name)
    return {key: max(names, key=order.__getitem__) for key, names in writing.items() if names}


def _as_judged(
    err: Mapping[str, Any],
    entry: tuple[str, str] | None,
    unions: Collection[str],
    passing: Collection[str],
    at: int = 1,
) -> Mapping[str, Any] | None:
    """``err`` as the constraint pass judges it: None when a passing union field drops it.

    A union field's error is judged without its member's tag, which is at ``at`` in its
    location (``_member_at``, ``_without_union_member``).
    An error against a shape a layout made up is marked and judged as it is: its location
    names the field the head of an ``AliasPath`` maps to, which may be another field, and a
    union there that passed dropped it (#1160 review).
    """
    if entry is None:
        return None
    if _against_the_layout(err):
        return {**err, _AGAINST_THE_LAYOUT: True}
    if entry[0] in passing:
        return None
    return _without_union_member(err, at) if entry[0] in unions else err


# Where ``_as_judged`` marks an error against a shape a layout made up. It is judged on its
# own location, as no union of a field the location may name passes it.
_AGAINST_THE_LAYOUT = "envdrift_against_the_layout"


def _is_union_of_several(tp: Any) -> bool:
    """Whether ``tp`` is a union of two or more types besides None."""
    inner, _ = _unwrap_annotation(tp)
    if get_origin(inner) not in (Union, UnionType):
        return False
    return sum(arg is not type(None) for arg in get_args(inner)) > 1


def _without_union_member(err: Mapping[str, Any], at: int = 1) -> dict[str, Any]:
    """``err`` with the union member's tag, at ``at`` in its location, taken out of it.

    pydantic puts the member after the field (``("database", "Pg", "password")``), so the
    location no longer matched the encrypted ``DATABASE__PASSWORD``'s ``("password",)``.
    """
    loc = tuple(err.get("loc") or ())
    if len(loc) <= at:
        return dict(err)
    return {**err, "loc": (*loc[:at], *loc[at + 1 :]), _UNION_MEMBER: loc[at]}


def _member_at(ctx: _ConstraintErrorContext, field_name: str, loc: tuple[Any, ...]) -> int:
    """Where a union member's tag is in ``loc``: after the multi-part ``AliasPath`` the model
    read the field by, else right after the input key.

    pydantic puts it after the path: ``("PAYLOAD", "port", "int")`` for ``port: int | float``
    at ``AliasPath("PAYLOAD", "port")``. Taken from right after the key, ``port`` came out
    instead, and encrypted ``PAYLOAD__INT`` and ``PAYLOAD__FLOAT`` excused the error (#1171
    review). The path is the first of the field's choices the model's input holds, as pydantic
    picks it. The longest choice along ``loc`` took an unread ``AliasPath("PAYLOAD", "port",
    "a")`` over the ``AliasPath("PAYLOAD", "port")`` read, and dropped the key ``x`` as the
    tag of a member named ``a`` (#1171 review). Without the input, the longest is taken.
    """
    model = ctx.schema.model_class if ctx.schema is not None else None
    if model is None:
        return 1
    info = model.model_fields.get(field_name)
    if info is None:
        return 1
    paths = _choice_paths(field_name, info, model.model_config)
    along = [path for path in paths if tuple(loc[: len(path)]) == path]
    given = ctx.nested_state.model_input if ctx.nested_state is not None else {}
    read = next((path for path in paths if _path_finds(given, path)), None)
    if read in along:
        return len(read)
    return max((len(path) for path in along), default=1)


# Where ``_without_union_member`` keeps the tag of the member an error came from.
_UNION_MEMBER = "envdrift_union_member"


def _unions_passing_with_encrypted_inputs(
    errors: Collection[Mapping[str, Any]],
    alias_to_field: Mapping[str, str],
    unions: Collection[str],
    ctx: _ConstraintErrorContext,
) -> set[str]:
    """The union fields one member of which fails only where an encrypted input stands.

    A union passes when one member does: with the decrypted ``DATABASE__PASSWORD``,
    ``database: Pg | My`` loads as ``Pg``, and failing it for ``Pg.password: Field
    required`` failed a file the app loads. A member with any other error fails as before.
    """
    by_member: dict[str, dict[str, list[bool]]] = {}
    for err in errors:
        loc = tuple(err.get("loc") or ())
        field_name = alias_to_field.get(str(loc[0]), str(loc[0])) if loc else ""
        at = _member_at(ctx, field_name, loc)
        if field_name not in unions or len(loc) <= at:
            continue
        member_err = _without_union_member(err, at)
        covered = _member_error_covered(err, member_err, field_name, ctx)
        by_member.setdefault(field_name, {}).setdefault(str(loc[at]), []).append(covered)
    return {
        field_name
        for field_name, members in by_member.items()
        if any(all(covered) for covered in members.values())
    }


def _member_error_covered(
    err: Mapping[str, Any],
    member_err: Mapping[str, Any],
    field_name: str,
    ctx: _ConstraintErrorContext,
) -> bool:
    """Whether a union member's error ``err`` stands only where an encrypted input does.

    ``member_err`` is ``err`` without the member's tag. An error against a shape a layout
    made up never does, judged on ``err``'s own location (``_against_the_layout``).
    """
    if _against_the_layout(err):
        return False
    return _suppress_for_encryption(member_err, field_name, member_err["loc"], ctx)


def _encrypted_children_cover_too_short(
    err: Mapping[str, Any],
    field_name: str,
    norm_tail: tuple[str, ...],
    ns: _NestedConstraintState,
    schema: SchemaMetadata | None,
) -> bool:
    """Whether omitted encrypted child keys can satisfy a mapping's ``too_short`` check.

    The mapping's keys count as the app reads them, and must reach the limit whichever
    member its union may pick (``_possible_key_counts``): the source merges a child read
    from a variable (``host`` under the case-insensitive default) beside a JSON key
    ``HOST`` as two keys, but ``"1"`` and ``"+1"`` are one ``int``. A union member's own
    limit counts that member's keys alone (``_member_key_counts``).
    """
    short = _too_short_mapping(err)
    if short is None:
        return False
    err_input, min_len, actual_len = short
    existing = {str(k) for k in err_input}
    encrypted = _encrypted_keys_under(ns, field_name, norm_tail)
    info, owner = _mapping_field(schema, field_name, norm_tail) if schema else (None, None)
    if info is None:  # a mapping the schema does not reach (in a list): its keys as written
        return actual_len + len(encrypted - existing) >= min_len
    tag = err.get(_UNION_MEMBER)
    if tag is not None:
        counts = _member_key_counts(info, existing | encrypted, owner, (str(tag), min_len))
    else:
        counts = _union_key_counts(schema, ns, (field_name, norm_tail), encrypted)
    if not counts:
        return False  # no member takes the keys, or one validate does not read may
    return min(counts) >= min_len


def _union_key_counts(
    schema: SchemaMetadata | None,
    state: _NestedConstraintState,
    at: tuple[str, tuple[str, ...]],
    keys: set[str],
) -> set[int] | None:
    """The key counts the mapping ``at`` may have with its encrypted ``keys``, as the app reads it.

    Judged on the file's plain entries, as given to the model (``_union_reading``); None
    when validate cannot judge them.
    """
    if schema is None:
        return None
    info, owner = _mapping_field(schema, *at)
    plain = _plain_mapping(schema, state, at)
    if info is None or plain is None:
        return None
    reading = _union_reading(info, plain, keys, owner, schema.case_sensitive)
    return _reading_counts(info, reading, _file_entries(plain, keys), owner)


def _member_key_counts(
    info: Any, keys: set[str], owner: Any, error: tuple[str, int]
) -> list[int] | None:
    """The key counts of the union member a ``too_short`` error came from: ``(tag, min)``.

    A member's error comes from its own limit, which only its own keys meet: another
    member's count once covered it, and with two members of one ``min_length`` the
    ``int`` member's one key once failed the ``str`` member's two. pydantic tags the
    error with the member's label (``dict[str,str]``). Members that share a label all
    count; with no label matched, each member with that limit does (each member when none
    declares it). None when one of them rejects a key, and so fails anyway.
    """
    tag, min_len = error
    members = _mapping_members(info.annotation)
    own = [m for m in members if _member_label(m, owner) == tag]
    own = own or [m for m in members if _limit_of(m.metadata, "min_length") == min_len]
    own = own or members
    counts = []
    for member in own:
        read = _keys_read_as(_key_adapter(member.key_type, owner), keys)
        if read is None:
            return None
        counts.append(len(read))
    return counts


def _member_label(member: _MappingMember, owner: Any) -> str | None:
    """The label pydantic tags a union member's errors with: its ``Tag``, or ``dict[int,str]``.

    The last ``Tag`` among its markers names it. Else the model's config shapes the label
    (``str_max_length`` reads ``dict[int,constrained-str]``), but its ``title`` names only
    the model, not a member.
    """
    tags = [marker.tag for marker in member.metadata if isinstance(marker, pydantic.Tag)]
    if tags:
        return tags[-1]
    config = {k: v for k, v in _key_config(owner).items() if k != "title"}
    mapping = dict[member.key_type, member.value_type]
    try:
        adapter = pydantic.TypeAdapter(mapping, config=cast(pydantic.ConfigDict, config))
    except Exception:  # a member pydantic cannot build alone has no label to match
        return None
    return str(adapter.validator.title)


def _too_short_mapping(err: Mapping[str, Any]) -> tuple[Mapping[Any, Any], int, int] | None:
    """The input, ``min_length`` and actual length of a mapping's ``too_short`` error."""
    err_input, err_ctx = err.get("input"), err.get("ctx")
    if err.get("type") != "too_short" or not isinstance(err_input, Mapping):
        return None
    lengths = err_ctx if isinstance(err_ctx, Mapping) else {}
    min_len = lengths.get("min_length")
    actual_len = lengths.get("actual_length", len(err_input))
    if not isinstance(min_len, int) or not isinstance(actual_len, int):
        return None
    return err_input, min_len, actual_len


def _encrypted_keys_under(
    ns: _NestedConstraintState, field_name: str, parent: tuple[str, ...]
) -> set[str]:
    """The keys a field's encrypted nested variables put in the mapping at ``parent``."""
    depth = len(parent)
    paths = (path for name, path, is_enc in ns.nested_var_order if is_enc and name == field_name)
    return {path[depth] for path in paths if len(path) > depth and path[:depth] == parent}


def _is_suppressed_nested_loc(
    err: Mapping[str, Any],
    field_name: str,
    loc: tuple[Any, ...],
    ns: _NestedConstraintState,
    ctx: _ConstraintErrorContext,
) -> bool:
    """Whether a nested ``loc`` (``len(loc) > 1``) is covered by an encrypted input.

    A mapping assigned whole (``DB__OPTIONS={"y":"v"}``) still gains the encrypted keys
    assigned after it, which ``_partition_nested_vars`` keeps.
    """
    norm_tail = tuple(_normalize_env_name(str(part), ctx.case_sensitive) for part in loc[1:])
    return (
        _covered_by_inputs(field_name, _location_keys(field_name, loc, ns, ctx), ns, ctx)
        or _read_by_another_choice(err, field_name, loc, ns, ctx)
        or _encrypted_children_cover_too_short(err, field_name, norm_tail, ns, ctx.schema)
    )


def _location_keys(
    field_name: str, loc: tuple[Any, ...], ns: _NestedConstraintState, ctx: _ConstraintErrorContext
) -> tuple[Any, ...]:
    """A nested location's keys below its field, as the field's nested variables give them.

    A path field's keys are matched as written: an ``AliasPath`` reads ``0`` as an index, and
    ``Token`` as itself, which the variable's key ``token`` never is (#1133). So are the keys
    a nested model's ``AliasPath`` reads after its first (``_variable_keys``, #1141), and the
    keys of a location along a field's ``AliasPath``, whichever field the error is judged
    under (``_along_an_alias_path``).
    """
    if field_name in ns.path_fields or _along_an_alias_path(ctx.schema, loc):
        return tuple(loc[1:])
    return _variable_keys(_field_type(ctx.schema, field_name), loc[1:], ctx.case_sensitive)


def _along_an_alias_path(schema: SchemaMetadata | None, loc: tuple[Any, ...]) -> bool:
    """Whether ``loc`` runs along a multi-part ``AliasPath`` a field of the model reads.

    pydantic reads the path's steps as written. Judged under ``payload: dict[str, str]``, which
    writes the key, a ``Token`` that ``AliasPath("payload", "Token")`` misses was folded to the
    encrypted ``APP_PAYLOAD__TOKEN``'s key ``token`` and excused, while the app fails (#1171
    review).
    """
    model = schema.model_class if schema is not None else None
    if model is None:
        return False
    return any(
        len(path) > 1 and tuple(loc[: len(path)]) == path
        for name, info in model.model_fields.items()
        for path in _choice_paths(name, info, model.model_config)
    )


def _covered_by_inputs(
    field_name: str, keys: tuple[Any, ...], ns: _NestedConstraintState, ctx: _ConstraintErrorContext
) -> bool:
    """Whether an encrypted input covers ``keys``: the last nested input at or above them.

    With none there, the field's own value covers them when it is left out (encrypted, or
    failed already).
    """
    covering = [
        is_enc
        for f_name, rel_path, is_enc in ns.nested_var_order
        if f_name == field_name and keys[: len(rel_path)] == rel_path
    ]
    return covering[-1] if covering else field_name in ctx.left_out


def _field_type(schema: SchemaMetadata | None, field_name: str) -> Any:
    """The type of the schema's field ``field_name``, or None."""
    fm = schema.fields.get(field_name) if schema is not None else None
    return fm.field_type if fm is not None else None


def _read_by_another_choice(
    err: Mapping[str, Any],
    field_name: str,
    loc: tuple[Any, ...],
    ns: _NestedConstraintState,
    ctx: _ConstraintErrorContext,
) -> bool:
    """Whether a nested model reads an omitted encrypted key where pydantic reports ``err``.

    pydantic reports a field missing at its first alias choice, and an ``AliasPath``'s first
    key as an extra input while the path finds nothing. So ``AliasChoices("p",
    AliasPath("conn", "port"))`` was missing at ``p`` though the app reads ``port`` from an
    encrypted ``DB__CONN``, and ``AliasPath("conn", "port")`` left ``conn`` unread though the
    app reads the encrypted ``DB__CONN__PORT`` (#1141). A key off the path, or a path the
    field does not read because an earlier choice is set, excuses nothing.
    """
    kind = err.get("type")
    if kind not in ("missing", "extra_forbidden"):
        return False
    given = ns.field_inputs.get(field_name)
    encrypted = _encrypted_writes(ns, field_name)
    tp, tail = _field_type(ctx.schema, field_name), tuple(loc[1:])
    if not encrypted or tp is None:
        return False
    keys = _EncryptedKeys((), encrypted, ctx.case_sensitive)
    if kind == "missing":
        return _missing_field_reads_encrypted(tp, tail, keys, given)
    return _extra_key_read_by_path(tp, tail, keys, given)


def _encrypted_writes(ns: _NestedConstraintState, field_name: str) -> list[tuple[str, ...]]:
    """The paths of the field's encrypted nested variables the source writes
    (``_probed_writes``), in the order the variables come."""
    probed = ns.probed_writes.get(field_name, set())
    own = [rel for name, rel, is_enc in ns.nested_var_order if name == field_name and is_enc]
    return [rel for rel in own if rel in probed]


def _suppress_for_encryption(
    err: Mapping[str, Any],
    field_name: str,
    loc: tuple[Any, ...],
    ctx: _ConstraintErrorContext,
) -> bool:
    """Whether ``loc`` on ``field_name`` should be ignored due to encrypted inputs."""
    ns = ctx.nested_state
    if ns is not None:
        if len(loc) > 1:
            return _is_suppressed_nested_loc(err, field_name, loc, ns, ctx)
        if len(loc) == 1 and _seeded_mapping_covered(err, field_name, ns, ctx):
            return True
    return field_name in ctx.left_out


# What a container a layout made up can be short of that the decrypted JSON can hold: an
# entry, more entries, or a discriminator's tag.
_FILLED_IN_BY_THE_PLAINTEXT = frozenset({"missing", "too_short", "union_tag_not_found"})


def _against_the_layout(err: Mapping[str, Any]) -> bool:
    """Whether ``err`` rejects a shape a layout made up, which says nothing of the plaintext.

    Its input is a container a layout made up, and it wants more than entries the decrypted
    JSON can add (``_FILLED_IN_BY_THE_PLAINTEXT``), or ones the layout left out on purpose
    (``_wants_what_was_omitted``), or a model forbids a key a layout made up. Dropped with the
    field's other errors, it passed ``whole: list[str]`` on the mapping laid out for
    ``AliasPath("PAYLOAD", "a", "b")``, while no JSON at ``a`` serves both paths (#1160
    review). The layout fails, and the model is built on another
    (``_input_the_model_loads``). The type of the input is read with ``type()``: it may be a
    stand-in.
    """
    given, kind = err.get("input"), err.get("type")
    if kind == "extra_forbidden":
        return type(given) in (_LaidOutText, _LaidOutDict, _LaidOutList)
    if type(given) not in _KIND_OF:
        return False
    if kind in _FILLED_IN_BY_THE_PLAINTEXT:
        return _wants_what_was_omitted(err, given)
    return not _another_member_takes_it(err, given)


# The errors by which a type refuses a value of another kind of JSON.
_OTHER_KIND = frozenset({"literal_error", "enum", "is_instance_of"})


def _another_member_takes_it(err: Mapping[str, Any], given: Any) -> bool:
    """Whether ``err`` is one union member's refusal of the kind of ``given``, which another
    member of each field that reads ``given`` whole takes.

    The member's tag follows where ``given`` sits in the location, as in
    ``("PAYLOAD", "u", "list[str]")``. The union then passes on another member: a
    ``dict[str, int] | list[str]`` read whole at ``u`` failed on its ``list[str]`` member
    against the mapping laid out for ``PAYLOAD.u.k``, while the app loads ``{"u": {"k":
    "5"}}`` (#1187). A refusal by a container read whole above ``given`` ends at its key, as
    in ``("PAYLOAD", "u")``, and stays one.
    """
    loc = err.get("loc") or ()
    refuses = str(err.get("type")).endswith("_type") or err.get("type") in _OTHER_KIND
    return (
        refuses and bool(loc) and loc[-1] != given.name and _KIND_OF[type(given)] in given.accepted
    )


def _wants_what_was_omitted(err: Mapping[str, Any], given: Any) -> bool:
    """Whether the entries ``err`` wants may be ones a layout left out of ``given`` on purpose.

    ``given`` is a ``_LaidOutDict`` or a ``_LaidOutList``. A mapping's missing key is one
    when it is in ``omitted``. Any entry a list wants may be, when some index was: the
    plaintext's list reaches it once long enough. And so may any entry of a ``closed`` list:
    with more items, the indices that share an item part. A ``tuple[str, list[str]]`` read
    whole beside ``str`` fields at ``t[0]`` and ``t[-1]`` passed on ``[C]``, while no file
    loads (#1160 review).
    """
    if type(given) is _LaidOutList:
        return bool(given.omitted) or given.closed
    loc = err.get("loc") or ()
    return err.get("type") == "missing" and bool(loc) and loc[-1] in given.omitted


def _seeded_mapping_covered(
    err: Mapping[str, Any],
    field_name: str,
    ns: _NestedConstraintState,
    ctx: _ConstraintErrorContext,
) -> bool:
    """Whether a field's own mapping, seeded for its encrypted keys, is short only of them."""
    return (
        field_name in ns.encrypted_nested_fields
        and field_name in ns.seeded_dict_fields
        and _encrypted_children_cover_too_short(err, field_name, (), ns, ctx.schema)
    )


def _missing_or_extra_message(
    kind: Any,
    field_name: str,
    message: str,
    is_nested_loc: bool,
    ctx: _ConstraintErrorContext,
) -> tuple[bool, str | None]:
    """Handle ``missing`` and ``extra_forbidden`` errors, returning ``(handled, msg)``."""
    if kind == "missing":
        if not is_nested_loc and field_name in ctx.stand_ins:
            return True, _DROPPED_STAND_IN
        return True, (None if field_name in ctx.missing_required else message)
    if kind == "extra_forbidden":
        return True, (message if is_nested_loc else None)
    return False, None


_AGAINST_EVERY_LAYOUT = (
    "no shape validate tried for the encrypted value's JSON serves every field that reads it"
)


def _constraint_message(
    err: Mapping[str, Any],
    entry: tuple[str, str],
    ctx: _ConstraintErrorContext,
) -> str | None:
    """What to record for ``err`` of the constraint pass, ``entry`` mapped: None for nothing.

    Top-level missing and extra are reported via missing_required / extra_vars; nested ones
    (``len(loc) > 1``, e.g. under ``env_nested_delimiter`` or ``AliasPath``) are reported here
    unless the nested leaf was encrypted. An error against a shape a layout made up is
    never excused (``_as_judged``).
    """
    if err.get(_AGAINST_THE_LAYOUT):
        return _reported_message(err, entry, ctx)
    if _suppress_for_encryption(err, entry[0], tuple(err.get("loc") or ()), ctx):
        return None
    return _reported_message(err, entry, ctx)


def _reported_message(
    err: Mapping[str, Any],
    entry: tuple[str, str],
    ctx: _ConstraintErrorContext,
) -> str | None:
    """What to record for ``err``, which no encrypted input excuses: None for nothing."""
    field_name, message = entry
    loc = tuple(err.get("loc") or ())
    if err.get(_AGAINST_THE_LAYOUT):
        return f"{message} ({_AGAINST_EVERY_LAYOUT})"
    handled, special_msg = _missing_or_extra_message(
        err.get("type"), field_name, message, len(loc) > 1, ctx
    )
    if handled:
        return special_msg
    if field_name == MODEL_ERROR_KEY and ctx.stand_ins:
        return f"{message} ({_stand_in_note(ctx.stand_ins)})"
    return message


def _shared_key_message(
    err: Mapping[str, Any],
    entry: tuple[str, str],
    ctx: _ConstraintErrorContext,
    shared: tuple[str, list[str]],
) -> str | None:
    """What to record for ``err`` at an input key several fields read: None for nothing.

    ``shared`` is the key's writer and its readers. Each reader gets the value of the field
    declared last that writes the key, and the error may be any reader's: judged against the
    inputs of ``other``, a field whose alias is the name of ``db``, an error in the value
    ``db`` writes failed a file the app loads (#1143). It is excused only when each reader
    would excuse it, judged on the writer's inputs, and is reported under the writer, whose
    variables set the value. An error against a shape a layout made up is excused by no reader
    (``_as_judged``): its fields left out, two readers of ``PAYLOAD`` whole excused a list's
    error on the mapping laid out for a longer path (#1171 review).
    """
    writer, readers = shared
    loc = tuple(err.get("loc") or ())
    if _against_the_layout(err):
        return _reported_message({**err, _AGAINST_THE_LAYOUT: True}, entry, ctx)
    if all(
        _suppress_for_encryption(err, reader, loc, _as_read_by(ctx, writer, reader))
        for reader in readers
    ):
        return None
    return _reported_message(err, entry, ctx)


def _as_read_by(ctx: _ConstraintErrorContext, writer: str, reader: str) -> _ConstraintErrorContext:
    """``ctx`` for ``reader``, which reads the value ``writer`` writes at a key both read.

    ``writer``'s inputs judge an error there, under ``reader``'s type, and ``reader``'s own,
    written over, excuse nothing: a ciphertext ``reader`` writes first once excused an error
    in the plaintext written over it.
    """
    if reader == writer:
        return ctx

    def moved(names: Collection[str]) -> set[str]:
        kept = {name for name in names if name != reader}
        return kept | {reader} if writer in names else kept

    ns = ctx.nested_state
    if ns is not None:
        ns = replace(
            ns,
            nested_var_order=[
                (reader if name == writer else name, rel_path, is_enc)
                for name, rel_path, is_enc in ns.nested_var_order
                if name != reader
            ],
            encrypted_nested_fields=moved(ns.encrypted_nested_fields),
            seeded_dict_fields=moved(ns.seeded_dict_fields),
            path_fields=moved(ns.path_fields),
            field_inputs=_moved_entry(ns.field_inputs, writer, reader),
            field_keys=_moved_entry(ns.field_keys, writer, reader),
            probed_writes=_moved_entry(ns.probed_writes, writer, reader),
        )
    return replace(ctx, left_out=moved(ctx.left_out), nested_state=ns)


def _moved_entry(entries: Mapping[str, Any], writer: str, reader: str) -> dict[str, Any]:
    """``entries`` with ``writer``'s entry as ``reader``'s, in place of ``reader``'s own."""
    moved = {name: value for name, value in entries.items() if name != reader}
    if writer in entries:
        moved[reader] = entries[writer]
    return moved


# Why the file fails when the model pass raised ``RecursionError`` outside the model's build:
# decoding or copying a JSON value nested too deeply did, which ended validate with no result
# for the file, or for the files after it (#1201). The value is not named: it may be a secret.
_MODEL_CHECK_RECURSED = (
    "checking this file against the model raised RecursionError, as a value nested too "
    "deeply for envdrift to decode or copy does, so the model's own validators could not "
    "judge this file"
)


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
            _check_extra_vars(env_file, schema, schema_names, env_by_name, result)
        if check_encryption:
            self._check_sensitive_encryption(env_file, schema, env_by_name, result)
        deferred_fields = self._check_base_types(schema, env_by_name, result)
        with service_dir_on_path(schema.service_dir, schema.service_modules):
            try:
                self._check_constraints(schema, env_by_name, result, deferred_fields, check_extra)
            except RecursionError:
                result.type_errors.setdefault(MODEL_ERROR_KEY, _MODEL_CHECK_RECURSED)

        # Determine overall validity
        # Note: unencrypted_secrets are warnings, not errors
        # Use `envdrift encrypt --check` for strict encryption enforcement
        result.valid = not (result.missing_required or result.type_errors or result.extra_vars)

        return result

    def _field_is_present(
        self,
        field_meta: FieldMetadata,
        env_by_name: dict[str, EnvVar],
        schema: SchemaMetadata,
    ) -> bool:
        """Whether ``field_meta`` is bound directly or via ``env_nested_delimiter``."""
        if _effective_field_entries(
            field_meta, env_by_name, schema.case_sensitive, ignore_empty=schema.env_ignore_empty
        ):
            return True
        if not schema.env_nested_delimiter:
            return False
        return bool(_nested_env_vars_for_field(field_meta, env_by_name, schema))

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
            if self._field_is_present(field_meta, env_by_name, schema):
                continue
            target = result.missing_required if field_meta.required else result.missing_optional
            target.add(field_name)

    def _is_plaintext_sensitive_field(
        self,
        field_meta: FieldMetadata,
        env_by_name: Mapping[str, EnvVar],
        schema: SchemaMetadata,
    ) -> bool:
        """Whether any binding or nested variable for ``field_meta`` is plaintext."""
        if any(
            (env_var := env_by_name.get(lookup_key)) is not None
            and env_var.encryption_status == EncryptionStatus.PLAINTEXT
            for lookup_key in _field_lookup_keys(field_meta, schema.case_sensitive)
        ):
            return True
        nested = _secret_nested_names_for_field(field_meta, schema)
        return any(
            nested.holds(norm_key) and ev.encryption_status == EncryptionStatus.PLAINTEXT
            for norm_key, ev in env_by_name.items()
        )

    def _check_sensitive_encryption(
        self,
        env_file: EnvFile,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
    ) -> None:
        """Record schema-sensitive fields left in plaintext, and suspicious lookalikes."""
        for field_name, field_meta in schema.fields.items():
            if field_meta.sensitive and self._is_plaintext_sensitive_field(
                field_meta, env_by_name, schema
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
        sensitive_nested = _sensitive_nested_names(schema)
        for var_name, env_var in env_file.variables.items():
            if is_dotenvx_public_key_var(var_name):
                continue
            if env_var.encryption_status != EncryptionStatus.PLAINTEXT:
                continue
            norm_var = _normalize_env_name(var_name, schema.case_sensitive)
            if norm_var in sensitive_names or sensitive_nested.holds(norm_var):
                continue
            if self.is_value_suspicious(env_var.value):
                result.warnings.append(
                    f"'{var_name}' looks like a secret but is not marked sensitive in schema"
                )
            if self.is_name_suspicious(var_name):
                result.warnings.append(
                    f"'{var_name}' has a name suggesting sensitive data "
                    "but is not marked sensitive in schema"
                )

    def _check_base_types(
        self,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
    ) -> set[str]:
        """Base type validation against the value pydantic-settings will see.

        Coercion runs through the shared env_semantics module (the same one
        diff uses) so the two commands cannot disagree (#472). An empty value
        is only "unset" when the schema says so (env_ignore_empty) — by
        default pydantic-settings passes '' through, so ``PORT=`` must fail
        an int field here exactly as it fails the real app at startup.
        """
        deferred: set[str] = set()
        has_model = schema.model_class is not None
        has_nested = has_model and bool(schema.env_nested_delimiter)
        base_options = EnvDecodeOptions(
            enable_decoding=schema.enable_decoding,
            parse_none_str=schema.env_parse_none_str,
        )
        skip_options = EnvDecodeOptions(
            enable_decoding=schema.enable_decoding,
            parse_none_str=schema.env_parse_none_str,
            skip_post_decode=True,
        )
        raw_options = EnvDecodeOptions(
            enable_decoding=False,
            parse_none_str=None,
        )
        raw_skip_options = EnvDecodeOptions(
            enable_decoding=False,
            parse_none_str=None,
            skip_post_decode=True,
        )
        for field_name, field_meta in schema.fields.items():
            effective = _effective_field_binding(
                field_meta,
                env_by_name,
                schema.case_sensitive,
                ignore_empty=schema.env_ignore_empty,
            )
            if effective is None:
                if has_nested and _nested_env_vars_for_field(field_meta, env_by_name, schema):
                    deferred.add(field_name)
                continue
            if _reads_inside_json(field_meta, effective):  # the model checks it (#1133)
                _check_json_value(field_meta, effective.env_var, schema, result, deferred)
                continue
            if (
                not effective.raw_only
                and has_nested
                and _nested_env_vars_for_field(field_meta, env_by_name, schema)
            ):
                deferred.add(field_name)
                continue
            env_var = effective.env_var
            skip_post = has_model and schema.has_pre_type_validator(field_name)
            if effective.raw_only:
                options = raw_skip_options if skip_post else raw_options
            else:
                options = skip_options if skip_post else base_options
            type_error = self._check_type(
                env_var.value, field_meta.field_type, field_meta.type_metadata, options
            )
            if type_error:
                result.type_errors[field_name] = type_error
            elif skip_post and not _is_ciphertext(env_var.value):
                deferred.add(field_name)
        return deferred

    def _check_constraints(
        self,
        schema: SchemaMetadata,
        env_by_name: dict[str, EnvVar],
        result: ValidationResult,
        deferred_fields: Collection[str] = (),
        check_extra: bool = True,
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

        key_owners: dict[str, set[str]] = {}
        values, ciphertext_fields = _collect_constraint_values(
            schema, env_by_name, result, key_owners, feed_unconsumed=check_extra
        )
        nested_state = _collect_nested_constraint_values(
            schema, env_by_name, values, ciphertext_fields, result, key_owners
        )
        supplied = _supplied_fields(schema, values, ciphertext_fields)
        _record_nested_own_checks_errors(schema, nested_state, supplied, result)
        _record_undeclared_encrypted_keys(schema, nested_state, result)
        _record_encrypted_mapping_key_errors(schema, nested_state, result)
        model, stand_ins = _model_with_stand_ins(
            schema, model_class, ciphertext_fields, result, nested_state.no_stand_in, supplied
        )
        placed = _add_stand_ins(values, ciphertext_fields, stand_ins)
        _report_own_checks_with_info(schema, placed, result)
        left_out = (ciphertext_fields.keys() - stand_ins) | nested_state.left_out
        trial = _LayoutTrial(
            model, schema, left_out, stand_ins, nested_state, result.missing_required, bool(placed)
        )
        values, outcome = _with_factory_ciphertexts(trial, values, ciphertext_fields, result)
        nested_state.model_input = values
        # A mode="before" validator may change what it gets. Only the checks of an encrypted
        # value as None read the copy, and copying a deeply nested value raises (#1201).
        given = _fresh_input(values) if placed else values
        try:
            built = _built(outcome, model, values, bool(placed))
            _report_lost_stand_ins(built, placed, result)
        except ValidationError as exc:
            writers = _key_writers(schema, key_owners, ciphertext_fields)
            _record_constraint_errors(
                schema, exc, result, left_out, stand_ins, nested_state, writers
            )
        except (
            _ModelNotBuiltFromFileError,
            _EncryptedValueReadError,
            _StandInMonitoringUnavailableError,
        ) as exc:
            result.type_errors.setdefault(MODEL_ERROR_KEY, _unjudged(exc, model_class, placed))
        except Exception as exc:
            _record_unfinished_checks(exc, placed, deferred_fields, result)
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
        options: EnvDecodeOptions = DEFAULT_DECODE_OPTIONS,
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
        if expected_type is None or expected_type is type(None) or _is_ciphertext(value):
            return None

        coerced = coerce_env_value(expected_type, value, metadata, options)
        if coerced.status != "fail":
            return None

        # Keep envdrift's friendly messages for the plain scalar types; fall
        # back to pydantic's own message everywhere else.
        noun = _scalar_noun(expected_type)
        if noun is not None:
            return f"Expected {noun}, got '{value}'"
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
            lines live (#1010). A default a `default_factory` makes is named in a comment of
            its own: the factory is not called to show it (#1099). A default is written as
            text the app reads back as it, or not shown (``_default_text``, #1165).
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
                if env_key is None:
                    lines.extend(no_key_note)
                else:
                    lines.extend(_default_lines(env_key, field_meta, schema))
                lines.append("")

        return "\n".join(lines)

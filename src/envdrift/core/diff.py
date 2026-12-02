"""Cross-environment diff engine."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from envdrift.core.env_semantics import (
    DEFAULT_DECODE_OPTIONS,
    EnvDecodeOptions,
    coerce_env_value,
    decoding_disabled,
)
from envdrift.core.parser import EnvFile
from envdrift.core.schema import FieldMetadata, SchemaMetadata
from envdrift.core.validator import (
    _field_binding_names,
    _field_lookup_keys,
    _normalize_env_name,
    _sensitive_nested_prefixes,
)

# A dotenv fallback hands the model the raw text: no JSON decoding, no env_parse_none_str.
_RAW_FALLBACK_OPTIONS = EnvDecodeOptions(enable_decoding=False, parse_none_str=None)

_BOOL_RE = re.compile(r"^(true|false|yes|no|on|off|1|0)$", re.IGNORECASE)
_BOOL_TRUTHY = {"true", "yes", "on", "1"}


def _decode_options_for(schema: SchemaMetadata | None, normalize: bool) -> EnvDecodeOptions | None:
    """Return ``EnvDecodeOptions`` when ``normalize`` is True, else ``None``."""
    if not normalize:
        return None
    if schema is None:
        return DEFAULT_DECODE_OPTIONS
    return EnvDecodeOptions(
        enable_decoding=schema.enable_decoding,
        parse_none_str=schema.env_parse_none_str,
    )


def _compare_with_schema(
    value1: str,
    value2: str,
    field_meta: FieldMetadata | None,
    options: EnvDecodeOptions,
) -> tuple[bool | None, bool]:
    """Compare ``value1`` and ``value2`` through ``field_meta``'s Pydantic type.

    Returns ``(verdict, typed_coercion_failed)`` where ``verdict`` is ``True``
    when both coerce to equal values of one type, ``False`` when both coerce but
    to values of different types (``1`` and ``true`` on ``int | bool``, which
    Python calls equal) or when only one side fails coercion, and ``None`` when
    comparison should fall back to universal rules.
    """
    if field_meta is None:
        return None, False
    coerced1 = coerce_env_value(field_meta.field_type, value1, field_meta.type_metadata, options)
    coerced2 = coerce_env_value(field_meta.field_type, value2, field_meta.type_metadata, options)
    statuses = (coerced1.status, coerced2.status)
    if statuses == ("ok", "ok"):
        if type(coerced1.value) is not type(coerced2.value):
            return False, False
        if coerced1.value == coerced2.value:
            return True, False
    if statuses == ("fail", "fail"):
        return None, True
    if "fail" in statuses:
        return False, False
    return None, False


def _bool_aliases_equal(stripped1: str, stripped2: str) -> bool:
    """True when both strings are boolean spellings with the same truthiness."""
    if not (_BOOL_RE.match(stripped1) and _BOOL_RE.match(stripped2)):
        return False
    return (stripped1.lower() in _BOOL_TRUTHY) == (stripped2.lower() in _BOOL_TRUTHY)


def _json_collections_equal(stripped1: str, stripped2: str) -> bool:
    """Compare two JSON-or-Python-literal list/object strings structurally."""
    if not (
        DiffEngine._looks_like_json_collection(stripped1)
        and DiffEngine._looks_like_json_collection(stripped2)
    ):
        return False
    parsed1 = DiffEngine._loose_parse(stripped1)
    parsed2 = DiffEngine._loose_parse(stripped2)
    if parsed1 is None or parsed2 is None:
        return False
    return bool(parsed1 == parsed2)


def _field_disables_decoding(field_meta: FieldMetadata | None, enable_decoding: bool) -> bool:
    """Whether schema metadata disables JSON decoding for ``field_meta``."""
    if field_meta is None:
        return False
    return decoding_disabled(field_meta.type_metadata, enable_decoding, field_meta.field_type)


def _universal_strings_equal(
    value1: str,
    value2: str,
    *,
    allow_bool: bool,
    allow_json: bool,
) -> bool:
    """Compare ``value1`` and ``value2`` under whitespace, bool, and JSON rules."""
    stripped1, stripped2 = value1.strip(), value2.strip()
    if stripped1 == stripped2:
        return True
    if allow_bool and _bool_aliases_equal(stripped1, stripped2):
        return True
    return allow_json and _json_collections_equal(stripped1, stripped2)


def _normalized_values_equal(
    value1: str | None,
    value2: str | None,
    field_meta: FieldMetadata | None = None,
    options: EnvDecodeOptions = DEFAULT_DECODE_OPTIONS,
) -> bool:
    """Compare two parsed env values under schema coercion and universal rules."""
    if value1 is None or value2 is None:
        return value1 == value2
    if field_meta is None:  # no type to coerce through: only the universal rules apply
        return _universal_strings_equal(value1, value2, allow_bool=True, allow_json=True)
    verdict, typed_coercion_failed = _compare_with_schema(value1, value2, field_meta, options)
    if verdict is not None:
        return verdict
    allow_json = not _field_disables_decoding(field_meta, options.enable_decoding)
    return _universal_strings_equal(
        value1, value2, allow_bool=not typed_coercion_failed, allow_json=allow_json
    )


def _entries_equal(
    value1: str | None,
    value2: str | None,
    field_meta: FieldMetadata | None,
    options: EnvDecodeOptions | None,
) -> bool:
    """Compare two values strictly when ``options`` is ``None``, else normalized.

    The same text is equal either way: it coerces to the same value, or fails the same way.
    """
    if value1 == value2:
        return True
    if options is None:
        return False
    return _normalized_values_equal(value1, value2, field_meta, options)


class _SchemaFields:
    """The schema fields each variable sets, found as pydantic-settings and ``validate`` find them.

    A variable sets each field it is an alias of, or whose name it is after the ``env_prefix``,
    in the schema's case policy: ``X-API-KEY`` sets a field ``api_key`` that has it as its alias.
    A variable that binds to no field but is a field's own name keeps that field, as before.
    """

    def __init__(self, schema: SchemaMetadata) -> None:
        self._schema = schema
        self._sensitive_names = set(schema.sensitive_fields)
        self._by_env_name: dict[str, FieldMetadata] = {}
        # A name several fields bind to sets each of them: it is sensitive if any one is, and
        # its values differ if any one of them reads them differently.
        self._other_fields: dict[str, tuple[FieldMetadata, ...]] = {}
        self._sensitive_env_names: set[str] = set()
        # Names whose field reads them only through a dotenv fallback, as raw text.
        self._raw_env_names: set[str] = set()
        self._sensitive_nested_prefixes = _sensitive_nested_prefixes(schema)
        for field_meta in schema.fields.values():
            primary = {
                _normalize_env_name(name, schema.case_sensitive)
                for name in _field_binding_names(field_meta)
            }
            for key in _field_lookup_keys(field_meta, schema.case_sensitive):
                if self._by_env_name.setdefault(key, field_meta) is not field_meta:
                    self._other_fields[key] = (*self._other_fields.get(key, ()), field_meta)
                elif key not in primary:
                    self._raw_env_names.add(key)
                if field_meta.sensitive:
                    self._sensitive_env_names.add(key)

    def options_for(
        self, var_name: str, options: EnvDecodeOptions | None
    ) -> EnvDecodeOptions | None:
        """``options`` for ``var_name``, or the raw-text options when a fallback binds it.

        The fallback hands the model the text as written: ``items=[1]`` and ``items=[ 1 ]``
        are two strings to a ``list[int] | str`` field, which JSON decoding made equal. A
        fallback name is no field's primary name, so every field it sets reads it this way.
        """
        if options is None:
            return None
        key = _normalize_env_name(var_name, self._schema.case_sensitive)
        return _RAW_FALLBACK_OPTIONS if key in self._raw_env_names else options

    def lookup(self, var_name: str) -> tuple[FieldMetadata | None, tuple[FieldMetadata, ...], bool]:
        """The field ``var_name`` sets or None, the other fields it sets, and if it is sensitive.

        A sensitive field's own name is sensitive, and so is each name it binds to.
        """
        key = _normalize_env_name(var_name, self._schema.case_sensitive)
        bound = self._by_env_name.get(key)
        field_meta = bound if bound is not None else self._schema.fields.get(var_name)
        others = self._other_fields.get(key, ()) if self._other_fields else ()
        sensitive = (
            var_name in self._sensitive_names
            or key in self._sensitive_env_names
            or (
                bool(self._sensitive_nested_prefixes)
                and key.startswith(self._sensitive_nested_prefixes)
            )
        )
        return field_meta, others, sensitive


class DiffType(Enum):
    """Type of difference between environments."""

    ADDED = "added"  # In env2 but not env1
    REMOVED = "removed"  # In env1 but not env2
    CHANGED = "changed"  # Different values
    UNCHANGED = "unchanged"  # Same values


@dataclass
class VarDiff:
    """Difference for a single variable."""

    name: str
    diff_type: DiffType
    value1: str | None  # Value in env1 (masked if sensitive)
    value2: str | None  # Value in env2 (masked if sensitive)
    is_sensitive: bool
    line_number1: int | None = None  # Line in env1
    line_number2: int | None = None  # Line in env2


@dataclass
class DiffResult:
    """Result of comparing two env files."""

    env1_path: Path
    env2_path: Path
    differences: list[VarDiff] = field(default_factory=list)

    @property
    def added_count(self) -> int:
        """
        Number of variables that are present in env2 but not in env1.

        Returns:
            int: Count of variables classified as `ADDED`.
        """
        return sum(1 for d in self.differences if d.diff_type == DiffType.ADDED)

    @property
    def removed_count(self) -> int:
        """
        Number of variables that are present in the first environment but missing in the second.

        Returns:
            int: Count of diffs with type `DiffType.REMOVED`.
        """
        return sum(1 for d in self.differences if d.diff_type == DiffType.REMOVED)

    @property
    def changed_count(self) -> int:
        """
        Number of variables whose values differ between the two environments.

        Returns:
            int: Count of VarDiff entries whose `diff_type` is `DiffType.CHANGED`.
        """
        return sum(1 for d in self.differences if d.diff_type == DiffType.CHANGED)

    @property
    def unchanged_count(self) -> int:
        """
        Return the number of variables that are unchanged between the two environments.

        Returns:
            int: Count of VarDiff entries whose `diff_type` is `DiffType.UNCHANGED`.
        """
        return sum(1 for d in self.differences if d.diff_type == DiffType.UNCHANGED)

    @property
    def has_drift(self) -> bool:
        """
        Determine whether there is any drift between the two environments.

        Returns:
            True if at least one variable was added, removed, or changed, False otherwise.
        """
        return self.added_count + self.removed_count + self.changed_count > 0

    def get_added(self) -> list[VarDiff]:
        """
        List VarDiff entries that are present only in the second environment.

        Returns:
            list[VarDiff]: VarDiff objects whose `diff_type` is `DiffType.ADDED`.
        """
        return [d for d in self.differences if d.diff_type == DiffType.ADDED]

    def get_removed(self) -> list[VarDiff]:
        """
        Retrieve variables present in the first environment but absent in the second.

        Returns:
            list[VarDiff]: VarDiff objects whose `diff_type` is `DiffType.REMOVED`.
        """
        return [d for d in self.differences if d.diff_type == DiffType.REMOVED]

    def get_changed(self) -> list[VarDiff]:
        """
        Return all variables whose values differ between the two environments.

        Returns:
            list[VarDiff]: List of VarDiff entries whose `diff_type` is `DiffType.CHANGED`.
        """
        return [d for d in self.differences if d.diff_type == DiffType.CHANGED]


class DiffEngine:
    """Compare two .env files."""

    MASK_VALUE = "********"

    def diff(
        self,
        env1: EnvFile,
        env2: EnvFile,
        schema: SchemaMetadata | None = None,
        mask_values: bool = True,
        include_unchanged: bool = False,
        normalize: bool = True,
    ) -> DiffResult:
        """
        Compute differences between two environment files and return a structured DiffResult.

        Parameters:
            env1 (EnvFile): First environment file (left-hand side of comparison).
            env2 (EnvFile): Second environment file (right-hand side of comparison).
            schema (SchemaMetadata | None): Optional schema used to identify sensitive fields and (when ``normalize`` is True) to coerce values via Pydantic before comparison.
            mask_values (bool): If True, sensitive variable values are replaced with a mask in the result.
            include_unchanged (bool): If True, variables with identical values in both files are included.
            normalize (bool): If True (default), apply universal normalization (whitespace, bool casing, JSON quote style) and, when ``schema`` is provided, coerce values through the field's Pydantic type before comparison. Set to False for raw string comparison (the ``--strict`` CLI mode).

        Returns:
            DiffResult: Aggregated comparison result containing a list of VarDiff entries and summary counts.
        """
        result = DiffResult(env1_path=env1.path, env2_path=env2.path)

        env1_vars = set(env1.variables.keys())
        env2_vars = set(env2.variables.keys())

        all_vars = env1_vars | env2_vars
        # Through each field's environment names, so an alias is masked and typed too.
        fields = _SchemaFields(schema) if schema else None
        decode_options = _decode_options_for(schema, normalize)

        for var_name in sorted(all_vars):
            in_env1 = var_name in env1_vars
            in_env2 = var_name in env2_vars
            field_meta, other_fields, is_sensitive = (
                fields.lookup(var_name) if fields else (None, (), False)
            )
            var_options = fields.options_for(var_name, decode_options) if fields else decode_options

            var1 = env1.variables.get(var_name)
            var2 = env2.variables.get(var_name)

            # Get values (potentially masked)
            value1 = var1.value if var1 else None
            value2 = var2.value if var2 else None

            if mask_values and is_sensitive:
                display_value1 = self.MASK_VALUE if value1 else None
                display_value2 = self.MASK_VALUE if value2 else None
            else:
                display_value1 = value1
                display_value2 = value2

            # Determine diff type
            if not in_env1 and in_env2:
                diff_type = DiffType.ADDED
            elif in_env1 and not in_env2:
                diff_type = DiffType.REMOVED
            elif not _entries_equal(value1, value2, field_meta, var_options):
                diff_type = DiffType.CHANGED
            elif other_fields and not all(
                _entries_equal(value1, value2, f, var_options) for f in other_fields
            ):
                # A name several fields share differs if any one of them reads it differently.
                # They all read it the same way: no field's fallback is another's primary name.
                diff_type = DiffType.CHANGED
            else:
                diff_type = DiffType.UNCHANGED
                if not include_unchanged:
                    continue

            var_diff = VarDiff(
                name=var_name,
                diff_type=diff_type,
                value1=display_value1,
                value2=display_value2,
                is_sensitive=is_sensitive,
                line_number1=var1.line_number if var1 else None,
                line_number2=var2.line_number if var2 else None,
            )

            result.differences.append(var_diff)

        return result

    def _values_equal(
        self,
        value1: str | None,
        value2: str | None,
        field_meta: FieldMetadata | None,
        normalize: bool,
    ) -> bool:
        """Compare two parsed env values, optionally with schema/universal normalization."""
        options = DEFAULT_DECODE_OPTIONS if normalize else None
        return _entries_equal(value1, value2, field_meta, options)

    @staticmethod
    def _looks_like_json_collection(value: str) -> bool:
        """True when the value starts with a list/object opener."""
        return value.startswith(("[", "{"))

    @staticmethod
    def _loose_parse(value: str) -> Any:
        """Parse JSON-ish values, accepting both JSON and Python-literal quote styles.

        Returns ``None`` for anything we can't safely parse — including
        adversarial inputs that trip the recursion limit or run out of memory,
        so a malformed `.env` value can never crash the diff.
        """
        try:
            return json.loads(value)
        except (ValueError, RecursionError, MemoryError):
            pass
        try:
            return ast.literal_eval(value)
        except (ValueError, SyntaxError, RecursionError, MemoryError):
            return None

    def to_dict(self, result: DiffResult) -> dict:
        """
        Convert a DiffResult into a JSON-serializable dictionary.

        Args:
            result: DiffResult instance to convert.

        Returns:
            dict: Mapping with keys:
                - "env1": string path of the first env file
                - "env2": string path of the second env file
                - "summary": dict with counts ("added", "removed", "changed") and "has_drift" flag
                - "differences": list of dicts for each variable containing "name", "type", "value_env1", "value_env2", and "sensitive"
        """
        return {
            "env1": str(result.env1_path),
            "env2": str(result.env2_path),
            "summary": {
                "added": result.added_count,
                "removed": result.removed_count,
                "changed": result.changed_count,
                "has_drift": result.has_drift,
            },
            "differences": [
                {
                    "name": d.name,
                    "type": d.diff_type.value,
                    "value_env1": d.value1,
                    "value_env2": d.value2,
                    "sensitive": d.is_sensitive,
                }
                for d in result.differences
            ],
        }

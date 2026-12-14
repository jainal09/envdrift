"""Schema loader for Pydantic Settings classes."""

from __future__ import annotations

import contextlib
import importlib
import os
import sys
from collections.abc import Callable, Collection, Generator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast

from pydantic import AliasChoices, AliasPath
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings

from envdrift.core.env_semantics import _unwrap_annotation, field_complexity

# Environment variable to signal schema extraction mode
ENVDRIFT_SCHEMA_EXTRACTION = "ENVDRIFT_SCHEMA_EXTRACTION"

# Field types whose validation is fully covered by the name-based type check, so
# a schema using only these (with no constraints/validators) needs no real
# model_validate pass.
_PLAIN_SCALARS = (str, int, float, bool)


@dataclass(frozen=True)
class _EnvBindingConfig:
    """Model-level environment binding and decoding settings."""

    raw_env_prefix: Any = ""
    env_prefix_target: Any = "variable"
    case_sensitive: bool = False
    validate_by_alias: bool = True
    validate_by_name: bool = False
    enable_decoding: bool = True
    parse_none_str: str | None = None
    extra_policy: str = "ignore"
    field_names: frozenset[str] = frozenset()
    # Across every field, set by ``_extract_fields``: the names primary bindings read, and
    # the ``<name><delimiter>`` prefixes of the names complex fields read nested inputs at.
    all_primary_bindings: frozenset[str] = frozenset()
    claimed_prefixes: tuple[str, ...] = ()
    # Mirrors SettingsConfigDict(validate_default=...), which ``BaseSettings`` turns on.
    validate_default: bool = False
    # Mirrors SettingsConfigDict(dotenv_filtering=...): see ``SchemaMetadata.dotenv_filtering``.
    dotenv_filtering: str | None = None


def _config_value(model_config: Any, key: str, default: Any = None) -> Any:
    """Read ``key`` from a ``SettingsConfigDict`` mapping or config object."""
    if isinstance(model_config, (dict, Mapping)):
        return model_config.get(key, default)
    return getattr(model_config, key, default)


def _prefix_for_target(binding_cfg: _EnvBindingConfig, targets: tuple[str, ...]) -> str:
    """Return ``env_prefix`` when ``env_prefix_target`` names one of ``targets``.

    An explicit ``env_prefix_target=None`` names none, and pydantic-settings applies no
    prefix at all: ``port`` reads ``PORT``, and ``APP_PORT`` is an extra.
    """
    raw_prefix = binding_cfg.raw_env_prefix
    env_prefix = raw_prefix if isinstance(raw_prefix, str) else ""
    return env_prefix if binding_cfg.env_prefix_target in targets else ""


def _allows_field_name_binding(model_config: Any) -> tuple[bool, bool]:
    """Return ``(validate_by_alias, validate_by_name)`` matching pydantic-settings."""
    validate_by_alias = _config_value(model_config, "validate_by_alias", None) is not False
    raw_vbn = _config_value(model_config, "validate_by_name", None)
    if raw_vbn is not None:
        return validate_by_alias, bool(raw_vbn)
    raw_pbn = _config_value(model_config, "populate_by_name", None)
    validate_by_name = bool(raw_pbn) if raw_pbn is not None else not validate_by_alias
    return validate_by_alias, validate_by_name


def _alias_choices(field_info: FieldInfo) -> Sequence[Any]:
    """Return validation alias candidates declared on ``field_info`` as a sequence."""
    alias_candidate = field_info.validation_alias or field_info.alias
    if isinstance(alias_candidate, AliasChoices):
        return alias_candidate.choices
    return (alias_candidate,) if alias_candidate is not None else ()


def _alias_binding_name(alias: Any) -> str | None:
    """Return the environment name represented by one alias candidate."""
    if isinstance(alias, str):
        return alias
    if not isinstance(alias, AliasPath) or not alias.path:
        return None
    first_component = alias.path[0]
    return first_component if isinstance(first_component, str) else None


def _raw_alias_names(field_info: FieldInfo) -> tuple[str, ...]:
    """Extract environment alias names declared on ``field_info``."""
    return tuple(
        name
        for choice in _alias_choices(field_info)
        if (name := _alias_binding_name(choice)) is not None
    )


def _string_alias_inputs(field_info: FieldInfo, binding_cfg: _EnvBindingConfig) -> list[str]:
    """Return plain string validation aliases accepted as model input keys."""
    if not binding_cfg.validate_by_alias:
        return []
    return [choice for choice in _alias_choices(field_info) if isinstance(choice, str)]


def _fallback_candidates_for_key(
    key: str,
    env_prefix: str,
    norm_prefix: str,
    extra_allowed: bool,
    binding_cfg: _EnvBindingConfig,
) -> list[tuple[str, str]]:
    """Candidate ``(env_name, input_key)`` pairs for one model input ``key``."""
    cs = binding_cfg.case_sensitive
    if not cs and key != key.lower():
        return []
    out: list[tuple[str, str]] = []
    if extra_allowed:
        prefixed = f"{env_prefix}{key}"
        if _read_as(prefixed, cs) not in binding_cfg.field_names:
            out.append((prefixed, key))
    norm_key = _read_as(key, cs)
    if norm_key not in binding_cfg.field_names and not (
        extra_allowed and norm_key.startswith(norm_prefix)
    ):
        out.append((key, key))
    return out


def _dotenv_fallback_bindings(
    field_name: str,
    field_info: FieldInfo,
    primary_bindings: tuple[str, ...],
    binding_cfg: _EnvBindingConfig,
) -> tuple[tuple[str, str], ...]:
    """Extra ``(env_name, input_key)`` pairs ``DotEnvSettingsSource.__call__`` passes through.

    A name a complex field reads as a nested input (``APP_DB__PORT`` for ``db``) is used,
    and passes through as nothing: ``binding_cfg.claimed_prefixes`` are those fields' names followed
    by the nested delimiter. ``dotenv_filtering`` keeps names from passing through: every
    one under ``"only_existing"``, and under ``"match_prefix"`` each that does not start with
    the prefix. Counted still, a ``token`` the source drops gave a field its value by its
    alias, and validate passed a file the app stops on for the missing field (#1166).
    """
    raw_prefix = binding_cfg.raw_env_prefix
    env_prefix = raw_prefix if isinstance(raw_prefix, str) else ""
    if not env_prefix:
        return ()
    cs = binding_cfg.case_sensitive
    norm_prefix = _read_as(env_prefix, cs)
    seen = set(binding_cfg.all_primary_bindings) | {_read_as(name, cs) for name in primary_bindings}
    raw_aliases = _raw_alias_names(field_info) if binding_cfg.validate_by_alias else ()
    input_keys = _string_alias_inputs(field_info, binding_cfg)
    if not raw_aliases or binding_cfg.validate_by_name:
        input_keys.append(field_name)
    extra_allowed = binding_cfg.extra_policy != "forbid"
    pairs: list[tuple[str, str]] = []
    for key in input_keys:
        for cand, input_key in _fallback_candidates_for_key(
            key, env_prefix, norm_prefix, extra_allowed, binding_cfg
        ):
            norm_cand = _read_as(cand, cs)
            if norm_cand in seen or not _passes_through(norm_cand, norm_prefix, binding_cfg):
                continue
            seen.add(norm_cand)
            pairs.append((cand, input_key))
    return tuple(pairs)


def _passes_through(norm_cand: str, norm_prefix: str, binding_cfg: _EnvBindingConfig) -> bool:
    """Whether the dotenv source passes the undeclared name ``norm_cand`` on to the model.

    Not one a complex field claims as a nested input. Under ``dotenv_filtering`` none does
    with ``"only_existing"``, and with ``"match_prefix"`` only one that starts with the prefix.
    """
    filtering = binding_cfg.dotenv_filtering
    if filtering == "only_existing" or norm_cand.startswith(binding_cfg.claimed_prefixes):
        return False
    return filtering != "match_prefix" or norm_cand.startswith(norm_prefix)


def _effective_env_binding(
    field_name: str,
    field_info: FieldInfo,
    binding_cfg: _EnvBindingConfig,
) -> tuple[str | None, tuple[str, ...], tuple[str, ...]]:
    """Return the model input alias, ordered environment bindings, and model input keys."""
    var_prefix = _prefix_for_target(binding_cfg, ("variable", "all"))
    raw_aliases = _raw_alias_names(field_info) if binding_cfg.validate_by_alias else ()
    if not raw_aliases:
        return None, (f"{var_prefix}{field_name}",), (field_name,)
    alias_prefix = _prefix_for_target(binding_cfg, ("alias", "all"))
    pairs: dict[str, str] = {}
    for name in raw_aliases:
        pairs.setdefault(f"{alias_prefix}{name}", name)
    if binding_cfg.validate_by_name:
        pairs.setdefault(f"{var_prefix}{field_name}", field_name)
    return raw_aliases[0], tuple(pairs.keys()), tuple(pairs.values())


def _named_alias_choices(
    field_name: str, field_info: FieldInfo, binding_cfg: _EnvBindingConfig
) -> list[tuple[str, Any]]:
    """Pair each bound environment name with the alias choice that introduced it."""
    alias_prefix = _prefix_for_target(binding_cfg, ("alias", "all"))
    named = [
        (f"{alias_prefix}{name}", choice)
        for choice in _alias_choices(field_info)
        if (name := _alias_binding_name(choice)) is not None
    ]
    if binding_cfg.validate_by_name and field_name:
        var_prefix = _prefix_for_target(binding_cfg, ("variable", "all"))
        named.append((f"{var_prefix}{field_name}", field_name))
    return named


def _nested_binding_names(
    field_name: str,
    field_info: FieldInfo,
    binding_cfg: _EnvBindingConfig,
) -> tuple[str, ...]:
    """The binding names that hold the field only inside their JSON value.

    Each is the first name of an ``AliasPath`` with more components after it:
    ``AliasPath("PAYLOAD", "token")`` reads the field from ``{"token": ...}`` in ``PAYLOAD``,
    and pydantic-settings fails to load a plain ``PAYLOAD=value`` (``SettingsError``). It
    reads a name by the first choice that names it, in any case unless the schema is
    case-sensitive: after a plain ``"PAYLOAD"`` the field holds the whole value, and the
    name is not one of these; after a nested ``PAYLOAD``, ``payload`` is.
    """
    if not binding_cfg.validate_by_alias:
        return ()
    named = _named_alias_choices(field_name, field_info, binding_cfg)
    first_choices: dict[str, Any] = {}
    for name, choice in named:
        first_choices.setdefault(_read_as(name, binding_cfg.case_sensitive), choice)
    return tuple(
        dict.fromkeys(
            name
            for name, _ in named
            if _nested(first_choices[_read_as(name, binding_cfg.case_sensitive)])
        )
    )


def _read_as(name: str, case_sensitive: bool) -> str:
    """The name pydantic-settings reads a binding by: as written, or lowercased."""
    return name if case_sensitive else name.lower()


def _nested(choice: Any) -> bool:
    """Whether ``choice`` reads the field from inside its first name's JSON value."""
    return isinstance(choice, AliasPath) and len(choice.path) > 1


@dataclass
class FieldMetadata:
    """Metadata about a settings field."""

    name: str
    required: bool
    sensitive: bool
    default: Any
    description: str | None
    # The raw ``FieldInfo.annotation``: a type form (``list[str]``,
    # ``int | None``, ``Literal[...]``), not necessarily a ``type``. pydantic
    # 2.14 types it as ``TypeForm[Any]``, which ``type`` rejects.
    field_type: Any
    annotation: str
    # The effective Pydantic validation alias used as the input key for
    # ``model_validate``. ``validation_alias`` takes precedence over ``alias``.
    alias: str | None = None
    # The effective environment binding name. Plain fields include the model's
    # ``env_prefix``; explicit aliases bypass the prefix, matching
    # pydantic-settings. Kept separate from ``alias`` because model validation
    # expects field names/aliases, never prefixed environment names (#669).
    # For a multi-alias field this remains the first candidate for backward
    # compatibility; ``binding_names`` contains the complete ordered set.
    env_name: str | None = None
    # Every environment name the field can bind to, in pydantic-settings'
    # first-match-wins order, with ``env_prefix`` applied according to
    # ``env_prefix_target`` ("variable", "alias", or "all").
    binding_names: tuple[str, ...] = ()
    # The unprefixed model input key corresponding to each entry in
    # ``binding_names``, used when feeding ``model_validate``.
    input_keys: tuple[str, ...] = ()
    # The binding names that hold the field only inside their JSON value: the first
    # name of an ``AliasPath`` with more components, ``PAYLOAD`` for
    # ``AliasPath("PAYLOAD", "token")``. A plain ``PAYLOAD=value`` line fails to load.
    nested_binding_names: tuple[str, ...] = ()
    # The field's ``FieldInfo.metadata`` — pydantic strips ``Annotated[...]``
    # extras (constraint markers, ``pydantic.Json``, ...) into it, and the
    # env-source complexity/coercion decision needs it: a ``Json`` marker makes
    # the field non-complex, so the raw string must pass through untouched.
    type_metadata: tuple[Any, ...] = ()
    # Non-empty ``.env`` bindings ``DotEnvSettingsSource.__call__`` forwards via
    # its unconsumed-extras fallback (e.g. ``env_prefix``-stripped names under
    # ``env_prefix_target="alias"`` when ``extra != "forbid"``).
    dotenv_fallback_bindings: tuple[tuple[str, str], ...] = ()
    # The ``default_factory`` that makes the field's default when the model is built.
    # ``default`` is None then: pydantic holds ``PydanticUndefined`` there, which ``-v``
    # and the ``--fix`` template showed as the default (#1099). Last, so the fields
    # before it keep their positions.
    default_factory: Callable[..., Any] | None = None
    # Whether the model validates the default: ``validate_default``, which ``BaseSettings``
    # turns on and a field can turn off. If not, the app holds the default as it is written.
    default_validated: bool = True

    @property
    def is_optional(self) -> bool:
        """
        Indicates that the field can be omitted because it has a default value.

        Returns:
            `true` if the field can be omitted because it has a default value, `false` otherwise.
        """
        return not self.required


def _is_field_sensitive(field_info: FieldInfo) -> bool:
    """Read ``json_schema_extra['sensitive']`` as a strict boolean."""
    extra = field_info.json_schema_extra
    raw = extra.get("sensitive", False) if isinstance(extra, dict) else False
    return raw if isinstance(raw, bool) else False


def _annotation_display_name(annotation: Any) -> str:
    """Format ``annotation`` for ``FieldMetadata.annotation``."""
    if annotation is None:
        return "Any"
    return annotation.__name__ if hasattr(annotation, "__name__") else str(annotation)


def _field_type_metadata(field_info: FieldInfo) -> tuple[Any, ...]:
    """Combine ``FieldInfo.metadata`` with ``Annotated`` extras inside ``TypeAliasType``."""
    _, alias_meta = _unwrap_annotation(field_info.annotation)
    return (*field_info.metadata, *alias_meta) if alias_meta else tuple(field_info.metadata)


def _field_needs_validation(
    annotation: Any,
    type_metadata: tuple[Any, ...],
    nested_names: tuple[str, ...],
    fallback_bindings: tuple[tuple[str, str], ...] = (),
) -> bool:
    """Whether a field carries metadata, nested aliases, or a non-plain scalar type."""
    if type_metadata or nested_names or fallback_bindings:
        return True
    return annotation not in _PLAIN_SCALARS


def _default_needs_build(field_info: FieldInfo, annotation: Any, validate_default: bool) -> bool:
    """Whether the app runs model code on the field's default that only a model build runs.

    A ``default_factory`` runs when the file leaves its field unset, whatever
    ``validate_default`` says, so a factory always asks for the build. Under
    ``validate_default`` (on in ``BaseSettings``) what the factory makes, or a plain default,
    is validated too, which the build leaves to pydantic, as the app does. Without a build, a
    factory that raised, read an unset variable or made a value its type rejects, and a
    default its type rejects (``url: str = None``), passed a file the app cannot load (#1098
    review). A default of exactly its field's plain type passes that unchanged. The build is
    the only place envdrift calls a factory.
    """
    if field_info.default_factory is not None:
        return True
    if field_info.is_required():
        return False
    return _validates_default(field_info, validate_default) and (
        type(field_info.default) is not annotation
    )


def _validates_default(field_info: FieldInfo, validate_default: bool) -> bool:
    """Whether the model validates the field's default: the field's own setting, else the model's."""
    validates = field_info.validate_default
    return validate_default if validates is None else validates


def _extract_field_metadata(
    field_name: str,
    field_info: FieldInfo,
    binding_cfg: _EnvBindingConfig,
) -> tuple[FieldMetadata, bool]:
    """Build one field's metadata and report whether it needs constraint validation."""
    is_required = field_info.is_required()
    annotation = field_info.annotation
    field_alias, binding_names, input_keys = _effective_env_binding(
        field_name, field_info, binding_cfg
    )
    fallback_bindings = _dotenv_fallback_bindings(
        field_name, field_info, binding_names, binding_cfg
    )
    nested_names = _nested_binding_names(field_name, field_info, binding_cfg)
    type_metadata = _field_type_metadata(field_info)
    has_constraints = _field_needs_validation(
        annotation, type_metadata, nested_names, fallback_bindings
    ) or _default_needs_build(field_info, annotation, binding_cfg.validate_default)
    default_factory = field_info.default_factory
    return (
        FieldMetadata(
            name=field_name,
            required=is_required,
            sensitive=_is_field_sensitive(field_info),
            default=None if is_required or default_factory is not None else field_info.default,
            description=field_info.description,
            field_type=annotation or type(None),
            annotation=_annotation_display_name(annotation),
            default_factory=default_factory,
            default_validated=_validates_default(field_info, binding_cfg.validate_default),
            alias=field_alias,
            env_name=binding_names[0],
            binding_names=binding_names,
            input_keys=input_keys,
            nested_binding_names=nested_names,
            type_metadata=type_metadata,
            dotenv_fallback_bindings=fallback_bindings,
        ),
        has_constraints,
    )


_VALIDATOR_FUNCTIONS = frozenset(
    ("function-before", "function-after", "function-wrap", "function-plain")
)
_PRE_TYPE_VALIDATOR_FUNCTIONS = frozenset(("function-before", "function-wrap", "function-plain"))
_ALL_FIELDS_SENTINEL = ""
_DECORATOR_ATTRS = ("field_validators", "model_validators", "validators", "root_validators")


def _model_fields_core_schema(model_class: object) -> Mapping[str, Any] | None:
    """The ``model-fields`` node of the model's pydantic core schema, or None."""
    node = getattr(model_class, "__pydantic_core_schema__", None)
    while isinstance(node, (dict, Mapping)) and node.get("type") != "model-fields":
        node = node.get("schema")
    return node if isinstance(node, (dict, Mapping)) else None


def _definitions_by_ref(root: object) -> dict[str, Mapping[str, Any]]:
    """Map ``ref`` -> schema node from a core schema's ``definitions`` list."""
    if not isinstance(root, (dict, Mapping)):
        return {}
    defs = root.get("definitions") or ()
    return {
        ref: item
        for item in defs
        if isinstance(item, (dict, Mapping)) and isinstance(ref := item.get("ref"), str)
    }


def _resolve_def_ref(
    node: Mapping[str, Any],
    defs: Mapping[str, Mapping[str, Any]] | None,
    seen_refs: frozenset[str],
) -> tuple[Mapping[str, Any] | None, frozenset[str]]:
    """Dereference a ``definition-ref`` node once, guarding recursive cycles."""
    if not defs or node.get("type") != "definition-ref":
        return None, seen_refs
    ref = node.get("schema_ref")
    if not isinstance(ref, str) or ref in seen_refs:
        return None, seen_refs
    return defs.get(ref), seen_refs | {ref}


def _child_schema_values(node: Mapping[str, Any]) -> list[object]:
    """Child schema values of ``node`` excluding serialization and metadata subtrees."""
    return [v for k, v in node.items() if k not in ("serialization", "metadata")]


def _schema_has(
    node: object,
    found: Callable[[Mapping[str, Any]], bool],
    defs: Mapping[str, Mapping[str, Any]] | None = None,
    seen_refs: frozenset[str] = frozenset(),
) -> bool:
    """Whether a validation schema holds a node ``found`` accepts (serializers left out)."""
    if isinstance(node, (list, tuple)):
        return any(_schema_has(item, found, defs, seen_refs) for item in node)
    if not isinstance(node, (dict, Mapping)):
        return False
    target, next_refs = _resolve_def_ref(node, defs, seen_refs)
    if target is not None:
        return _schema_has(target, found, defs, next_refs)
    return found(node) or _schema_has(_child_schema_values(node), found, defs, seen_refs)


_PYDANTIC_PACKAGES = frozenset(("pydantic", "pydantic_core", "pydantic_settings"))


def _runs_a_user_function(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` validates with a function of the model's, not of pydantic's own.

    pydantic's are those of its packages: a module of the app's own may be named
    ``pydantic_app``.
    """
    if node.get("type") not in _VALIDATOR_FUNCTIONS:
        return False
    holder = node.get("function")
    function = holder.get("function") if isinstance(holder, (dict, Mapping)) else holder
    function = getattr(function, "func", function)  # a functools.partial
    module = str(getattr(function, "__module__", "") or "")
    return module.partition(".")[0] not in _PYDANTIC_PACKAGES


def _runs_a_user_check(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` runs a user validator function or a nested model's ``post_init``."""
    if _runs_a_user_function(node):
        return True
    return node.get("type") == "model" and bool(node.get("post_init"))


def _runs_a_user_function_with_info(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` validates with a function of the model's that takes ``info``.

    Through ``info.data`` such a function can read the fields declared before its own.
    """
    if not _runs_a_user_function(node):
        return False
    holder = node.get("function")
    return isinstance(holder, (dict, Mapping)) and holder.get("type") == "with-info"


def _runs_a_pre_type_user_function(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` runs a user ``before``/``wrap``/``plain`` validator before type parsing."""
    return node.get("type") in _PRE_TYPE_VALIDATOR_FUNCTIONS and _runs_a_user_function(node)


def _has_pre_type_model_validator(model_class: object) -> bool:
    """Whether ``model_class`` declares a ``before`` or ``wrap`` model-level validator."""
    decorators = getattr(model_class, "__pydantic_decorators__", None)
    model_validators = [
        *(getattr(decorators, "model_validators", None) or {}).values(),
        *(getattr(decorators, "root_validators", None) or {}).values(),
    ]
    return any(getattr(v.info, "mode", "before") in ("before", "wrap") for v in model_validators)


def _collect_pre_type_validator_fields(model_class: object) -> frozenset[str]:
    """Collect field names with pre-type user validators (``""`` means every field)."""
    if _has_pre_type_model_validator(model_class):
        return frozenset((_ALL_FIELDS_SENTINEL,))
    fields_node = _model_fields_core_schema(model_class)
    if fields_node is None:
        return frozenset((_ALL_FIELDS_SENTINEL,))
    defs = _definitions_by_ref(getattr(model_class, "__pydantic_core_schema__", None))
    raw_fields = fields_node.get("fields") or {}
    return frozenset(
        name
        for name, entry in raw_fields.items()
        if not isinstance(entry, (dict, Mapping))
        or _schema_has(entry, _runs_a_pre_type_user_function, defs)
    )


@dataclass
class SchemaMetadata:
    """Complete schema metadata."""

    class_name: str
    module_path: str
    fields: dict[str, FieldMetadata] = field(default_factory=dict)
    extra_policy: str = "ignore"  # "forbid", "ignore", "allow"
    # The live Settings class, when available, so validation can run the real
    # Pydantic field-constraint checks (ge/le, Literal, min_length, pattern, ...)
    # rather than only the name-based type heuristics derived from the metadata.
    model_class: type[BaseSettings] | None = None
    # True when fields or model config carry validation beyond a plain scalar type
    # (a constraint, a Literal/special/nested type, or a custom validator). Lets
    # the validator skip the (relatively expensive) real model_validate pass for
    # trivially-typed schemas, where the name-based type check already suffices.
    has_constraints: bool = False
    # Mirrors SettingsConfigDict(env_ignore_empty=...): when True the env source
    # drops empty values (the field is unset), so validation must skip them too;
    # when False (the pydantic-settings default) the model sees the empty string
    # and e.g. ``PORT=`` crashes an int field at startup (#472).
    env_ignore_empty: bool = False
    # Mirrors SettingsConfigDict(case_sensitive=...). Environment binding names
    # are folded only when False, the pydantic-settings default.
    case_sensitive: bool = False
    # Mirrors SettingsConfigDict(env_nested_delimiter / env_nested_max_split /
    # env_parse_none_str / enable_decoding) (#953).
    env_nested_delimiter: str | None = None
    env_nested_max_split: int | None = None
    env_parse_none_str: str | None = None
    enable_decoding: bool = True
    # Mirrors SettingsConfigDict(env_prefix=...) when it is a string. Each field's binding
    # names already carry it; with one set, the dotenv source also skips a .env name that
    # is a field's name, so that name is no extra variable (#1134). Last, so the fields
    # before it keep their positions.
    env_prefix: str = ""
    # The ``--service-dir`` the class was imported from (``SchemaLoader.load``), which a
    # ``default_factory`` may import from when the model is built (``service_dir_on_path``),
    # and the modules of that dir the import ran, as it left them, by name.
    service_dir: str | None = None
    service_modules: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    # Mirrors SettingsConfigDict(dotenv_filtering=...): which undeclared .env names the dotenv
    # source passes on to the model. "only_existing" passes none, and "match_prefix" only
    # those that start with ``env_prefix`` (#1166).
    dotenv_filtering: str | None = None
    _pre_type_validators: frozenset[str] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    @property
    def required_fields(self) -> list[str]:
        """
        List the names of fields marked as required in the schema.

        Returns:
            list[str]: Field names for which FieldMetadata.required is True.
        """
        return [name for name, f in self.fields.items() if f.required]

    @property
    def optional_fields(self) -> list[str]:
        """
        List optional field names from the schema.

        Returns:
            list[str]: Field names whose corresponding FieldMetadata.required is False.
        """
        return [name for name, f in self.fields.items() if not f.required]

    @property
    def sensitive_fields(self) -> list[str]:
        """
        List names of fields that are marked as sensitive.

        Returns:
            list[str]: Field names for which the corresponding FieldMetadata.sensitive is True.
        """
        return [name for name, f in self.fields.items() if f.sensitive]

    @property
    def checks_after_fields(self) -> bool:
        """Whether the model has checks that run only once every field is valid.

        Pydantic runs a ``mode="after"`` model validator, ``model_post_init`` and the
        part of a ``"wrap"`` one after its handler only when no field failed. An error
        dropped for one field could then hide what those checks reject, such as
        ``PORT=0``.
        """
        decorators = getattr(self.model_class, "__pydantic_decorators__", None)
        validators = [
            *(getattr(decorators, "model_validators", None) or {}).values(),
            *(getattr(decorators, "root_validators", None) or {}).values(),  # pydantic v1 style
        ]
        if any(getattr(v.info, "mode", "after") != "before" for v in validators):
            return True
        return getattr(self.model_class, "__pydantic_post_init__", None) is not None

    @property
    def has_model_checks(self) -> bool:
        """Whether the model has a model validator of any mode, or ``model_post_init``.

        Those checks read every field, an encrypted one too, so validate gives an
        encrypted value a stand-in for them rather than its default (#1032).
        """
        decorators = getattr(self.model_class, "__pydantic_decorators__", None)
        if getattr(decorators, "model_validators", None):
            return True
        if getattr(decorators, "root_validators", None):  # pydantic v1 style
            return True
        return getattr(self.model_class, "__pydantic_post_init__", None) is not None

    @property
    def has_own_checks(self) -> bool:
        """Whether the model has checks of its own: model-level ones or a field validator."""
        if self.has_model_checks or self.has_field_checks:
            return True
        root = getattr(self.model_class, "__pydantic_core_schema__", None)
        return _schema_has(root, _runs_a_user_check, _definitions_by_ref(root))

    def own_checks_read(self, field_name: str, supplied: Collection[str] = ()) -> bool:
        """Whether a check of the model's own can read ``field_name``'s value.

        Any can when the model has checks of its own (``has_own_checks``), and a
        ``default_factory`` that takes the validated data can read the fields declared before
        its own, unless the file supplies its field (``fields_read_by_data_factories``).
        """
        return field_name in self.fields_read_by_data_factories(supplied) or self.has_own_checks

    @property
    def read_by_data_factories(self) -> frozenset[str]:
        """The fields a ``default_factory`` that takes the validated data can read, whatever
        the file supplies (``fields_read_by_data_factories``)."""
        return self.fields_read_by_data_factories()

    def fields_read_by_data_factories(self, supplied: Collection[str] = ()) -> frozenset[str]:
        """The fields a ``default_factory`` that takes the validated data can read.

        pydantic gives such a factory the fields validated before its own, so the fields
        declared before the last one. An encrypted value among them needs a stand-in, as for a
        field validator that reads ``info.data``. Left out, an encrypted ``tokens: list[str]``
        failed on its ciphertext, pydantic then refused to call ``label``'s
        ``default_factory=lambda data: "ok"``, and validate failed a file the app loads (#1160
        review). A field declared after the last one needs none (#1190). Nor does a field
        only a factory reads whose own field the file supplies (``supplied``): the app never
        calls that factory, and validate failed a file with ``LABEL=5`` for a stand-in no
        one reads (#1160 review). pydantic before 2.10 calls a factory with no data.
        """
        fields = getattr(self.model_class, "model_fields", None) or {}
        takes = [
            index
            for index, (name, info) in enumerate(fields.items())
            if getattr(info, "default_factory_takes_validated_data", False) and name not in supplied
        ]
        return frozenset(list(fields)[: takes[-1]]) if takes else frozenset()

    @property
    def has_field_checks(self) -> bool:
        """Whether a field has a validator of the model's own (``field_validator``, ``Annotated``).

        Such a validator can read another field's value through ``info.data``: given an
        encrypted field's default, a check of ``PORT`` run only when ``POLICY`` is
        ``strict`` passed a file whose encrypted ``POLICY`` is. True when the model's core
        schema cannot be read.
        """
        fields = _model_fields_core_schema(self.model_class)
        if fields is None:
            return True
        root = getattr(self.model_class, "__pydantic_core_schema__", None)
        defs = _definitions_by_ref(root)
        entries = list((fields.get("fields") or {}).values())
        if _schema_has(entries, _runs_a_user_check, defs):
            return True
        definitions = root.get("definitions") if isinstance(root, (dict, Mapping)) else None
        return bool(definitions) and _schema_has(definitions, _runs_a_user_check, defs)

    def has_pre_type_validator(self, field_name: str) -> bool:
        """Whether ``field_name`` can be transformed by a user validator before type parsing."""
        if not self.has_constraints or self.model_class is None:
            return False
        if self._pre_type_validators is None:
            self._pre_type_validators = _collect_pre_type_validator_fields(self.model_class)
        return (
            _ALL_FIELDS_SENTINEL in self._pre_type_validators
            or field_name in self._pre_type_validators
        )

    def none_from_validators(self, field_name: str) -> bool:
        """Whether ``field_name`` has a validator of its own, which can make its value None.

        One can return None for a value that turns a feature off (``"disabled"``), and
        validate cannot tell that from a ciphertext, nor which validators can: any user
        function in the field's schema counts, an identity one too. pydantic's own
        validators (``SecretStr``'s) return no None for text. True when the field's schema
        cannot be read.
        """
        entry = self._field_core_schema(field_name)
        defs = _definitions_by_ref(getattr(self.model_class, "__pydantic_core_schema__", None))
        return entry is None or _schema_has(entry, _runs_a_user_function, defs)

    @property
    def parses_none_text(self) -> bool:
        """Whether the model sets ``env_parse_none_str``, whose text pydantic-settings makes None.

        It does so for any field, whatever its type, before any validator runs, so a
        ``mode="before"`` model validator sees None even for a field that cannot be None.
        """
        if self.env_parse_none_str is not None:
            return True
        config = getattr(self.model_class, "model_config", None) or {}
        return config.get("env_parse_none_str") is not None

    def reads_other_fields(self, field_name: str) -> bool:
        """Whether a validator of ``field_name``'s own takes ``info``, which can read other fields.

        Its verdict can then turn on the fields declared before its own, so run on an
        encrypted field's ciphertext it is no verdict on the file: a check of ``PORT`` run
        only when the encrypted ``POLICY`` is ``strict`` passed a file the app rejects
        (#1127). True when the field's schema cannot be read.
        """
        entry = self._field_core_schema(field_name)
        defs = _definitions_by_ref(getattr(self.model_class, "__pydantic_core_schema__", None))
        return entry is None or _schema_has(entry, _runs_a_user_function_with_info, defs)

    def _field_core_schema(self, field_name: str) -> Mapping[str, Any] | None:
        """The ``model-field`` node of ``field_name`` in the model's core schema, or None."""
        fields = _model_fields_core_schema(self.model_class)
        entry = (fields.get("fields") or {}).get(field_name) if fields is not None else None
        return entry if isinstance(entry, (dict, Mapping)) else None


class SchemaLoadError(Exception):
    """Error loading schema."""

    pass


# Where ``SchemaLoader.load`` keeps, on the class it imported, the ``--service-dir`` it came
# from and the modules of it the import ran, as they stood (``_service_context``). On the class
# itself, so they live as long as it does and no longer: held by a registry, the modules,
# which hold the class, kept every class loaded alive; held weakly, a registry module that the
# schema reached only through ``from ... import`` died before validate ran, and a factory that
# imported it anew found the schema's registration gone (#1160 review). The class and its
# modules form a cycle the collector frees together.
_SERVICE_CONTEXT = "__envdrift_service_context__"


def _remember_service_dir(
    settings_cls: type, service_dir: Path | str | None, modules: dict[str, Any]
) -> None:
    """Keep, on ``settings_cls``, the ``--service-dir`` it was imported from and the modules of
    it the import ran (``_SERVICE_CONTEXT``)."""
    if service_dir:
        setattr(settings_cls, _SERVICE_CONTEXT, (str(Path(service_dir).resolve()), modules))


def _service_context(settings_cls: type) -> tuple[str | None, dict[str, Any]]:
    """The ``--service-dir`` ``settings_cls`` was imported from, and the modules of it the
    import ran: its own, not a parent class's."""
    return vars(settings_cls).get(_SERVICE_CONTEXT, (None, {}))


@contextlib.contextmanager
def service_dir_on_path(
    service_dir: str | None, modules: Mapping[str, Any] | None = None
) -> Generator[None, None, None]:
    """``service_dir`` first on ``sys.path`` while validate builds the model, as at import.

    A ``default_factory`` that imports a module beside the schema when it runs found it
    while the schema loaded, and failed with ``ModuleNotFoundError`` once validate ran it
    from another directory, for a file the app loads (#1160 review). A module of the same
    name cached from elsewhere is set aside meanwhile (``_shadowed_modules``): the factory
    got it, not the service's own, as an import looks in ``sys.modules`` first (#1160
    review). The modules of ``service_dir`` that importing the schema ran (``modules``) are
    put back meanwhile, as the import left them: imported anew, a registry the schema filled
    in at import came back empty, and a factory that read it raised ``KeyError`` (#1160
    review). Any module of the caller's that one of ``modules`` stands in for is set aside
    too, one of ``service_dir`` included: the caller's own instance of the schema module was
    left replaced (#1160 review). After, the modules of ``service_dir`` are dropped and those
    set aside come back, as at import (``_isolated_import``), whether or not the build raised.
    """
    if not service_dir:
        yield
        return
    installed = modules or {}
    shadowed = _shadowed_modules(service_dir) | _overwritten(installed)
    for name in shadowed:
        del sys.modules[name]
    sys.path.insert(0, service_dir)
    before = set(sys.modules)
    sys.modules.update(installed)
    try:
        yield
    finally:
        with contextlib.suppress(ValueError):
            sys.path.remove(service_dir)
        for name in set(sys.modules) - before:
            if _loaded_from(sys.modules.get(name), service_dir):
                del sys.modules[name]
        sys.modules.update(shadowed)


def _overwritten(installed: Mapping[str, Any]) -> dict[str, Any]:
    """The cached modules that ``installed`` would replace, by name."""
    return {name: sys.modules[name] for name in installed if name in sys.modules}


def _shadowed_modules(service_dir: str) -> dict[str, Any]:
    """The cached modules that one of ``service_dir`` would stand in for in the app, by name.

    Those named as a top-level module or package of ``service_dir``, and their submodules,
    cached from elsewhere. The standard library's are left alone: validate itself uses them.
    """
    local = _top_level_modules(Path(service_dir)) - set(sys.stdlib_module_names)
    return {
        name: module
        for name, module in list(sys.modules.items())
        if name.split(".", 1)[0] in local and not _loaded_from(module, service_dir)
    }


def _top_level_modules(directory: Path) -> set[str]:
    """The names of the modules and packages ``directory`` holds at its top."""
    try:
        entries = list(directory.iterdir())
    except OSError:
        return set()
    modules = {entry.stem for entry in entries if entry.suffix == ".py"}
    return modules | {entry.name for entry in entries if (entry / "__init__.py").is_file()}


def _loaded_from(module: Any, directory: str) -> bool:
    """Whether ``module`` was loaded from a file under ``directory``."""
    module_file = getattr(module, "__file__", None)
    return bool(module_file) and Path(directory) in Path(module_file).resolve().parents


@contextlib.contextmanager
def _isolated_import(module_path: str, service_dir: Path | str | None):
    """Import ``module_path`` with the service dir and module cache isolated.

    Yields the imported module while ``service_dir`` is prepended to ``sys.path``
    and the module cache is snapshotted, so a same-named module from another
    service can't leak in or out (#348c/#391/#413). The body runs *inside* the
    isolated context — any lazy imports a user callable performs (e.g. a
    ``get_schema_metadata()`` that does ``from common import TAG``) resolve
    against this service dir, not the restored caller environment. On exit the
    inserted path entry is removed, every module the import transitively added is
    evicted, and the previously-cached modules are restored.

    Prepending the service dir at the *front* ensures the right service wins when
    several expose the same module name; evicting the whole root-package
    namespace (not just the leaf) is required because a cached parent package
    pins the first service's directory via ``__path__``, and snapshotting the
    full keyset catches same-named top-level siblings imported transitively.
    """
    root_pkg = module_path.split(".", 1)[0]

    inserted_path: str | None = None
    if service_dir:
        inserted_path = str(Path(service_dir).resolve())
        sys.path.insert(0, inserted_path)

    saved_modules = {
        name: mod
        for name, mod in list(sys.modules.items())
        if name == root_pkg or name.startswith(root_pkg + ".")
    }
    for name in saved_modules:
        del sys.modules[name]
    before = set(sys.modules)

    try:
        importlib.invalidate_caches()
        module = importlib.import_module(module_path)
        yield module
    finally:
        if inserted_path is not None:
            with contextlib.suppress(ValueError):
                sys.path.remove(inserted_path)
        # Drop every module this import (and any nested user import) added, then
        # restore the modules we evicted so sys.modules is left as we found it.
        for name in set(sys.modules) - before:
            del sys.modules[name]
        sys.modules.update(saved_modules)


def _service_modules(service_dir: Path | str | None) -> dict[str, Any]:
    """The modules loaded from ``service_dir``, by name, as they stand: none without one."""
    if not service_dir:
        return {}
    directory = str(Path(service_dir).resolve())
    return {name: mod for name, mod in list(sys.modules.items()) if _loaded_from(mod, directory)}


def _non_empty_str(value: Any) -> str | None:
    """Return ``value`` when it is a non-empty string, else ``None``."""
    return value if isinstance(value, str) and value != "" else None


def _optional_int(value: Any) -> int | None:
    """Return ``value`` when it is an ``int`` (excluding ``bool``), else ``None``."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _config_has_constraints(model_config: Any, schema: SchemaMetadata) -> bool:
    """Whether model-level ``SettingsConfigDict`` options require ``model_validate``.

    ``allow_inf_nan=False`` rejects an infinite or NaN float, a default ``float("inf")`` too:
    without the build, validate passed a file the app cannot load (#1160 review).
    """
    if not schema.enable_decoding or _config_value(model_config, "allow_inf_nan") is False:
        return True
    return any(
        val is not None
        for val in (
            _config_value(model_config, "str_min_length"),
            _config_value(model_config, "str_max_length"),
            schema.env_nested_delimiter,
            schema.env_parse_none_str,
        )
    )


def _extract_model_config(
    settings_cls: type[BaseSettings],
) -> tuple[SchemaMetadata, _EnvBindingConfig]:
    """Build initial ``SchemaMetadata`` and ``_EnvBindingConfig`` from ``model_config``."""
    model_config = getattr(settings_cls, "model_config", {})
    raw_none_str = _config_value(model_config, "env_parse_none_str", None)
    parse_none_str = raw_none_str if isinstance(raw_none_str, str) else None
    enable_decoding = _config_value(model_config, "enable_decoding", True) is not False
    case_sensitive = bool(_config_value(model_config, "case_sensitive", False))
    extra_policy = _config_value(model_config, "extra", None) or "ignore"
    validate_by_alias, validate_by_name = _allows_field_name_binding(model_config)
    binding_cfg = _EnvBindingConfig(
        raw_env_prefix=_config_value(model_config, "env_prefix", ""),
        env_prefix_target=_config_value(model_config, "env_prefix_target", "variable"),
        case_sensitive=case_sensitive,
        validate_by_alias=validate_by_alias,
        validate_by_name=validate_by_name,
        enable_decoding=enable_decoding,
        parse_none_str=parse_none_str,
        extra_policy=extra_policy,
        field_names=frozenset(settings_cls.model_fields),
        validate_default=bool(_config_value(model_config, "validate_default", False)),
        dotenv_filtering=_non_empty_str(_config_value(model_config, "dotenv_filtering")),
    )
    schema = SchemaMetadata(
        class_name=settings_cls.__name__,
        module_path=settings_cls.__module__,
        extra_policy=extra_policy,
        model_class=settings_cls,
        env_ignore_empty=bool(_config_value(model_config, "env_ignore_empty", False)),
        case_sensitive=case_sensitive,
        env_prefix=_non_empty_str(_config_value(model_config, "env_prefix")) or "",
        env_nested_delimiter=_non_empty_str(_config_value(model_config, "env_nested_delimiter")),
        env_nested_max_split=_optional_int(_config_value(model_config, "env_nested_max_split")),
        env_parse_none_str=parse_none_str,
        enable_decoding=enable_decoding,
        dotenv_filtering=_non_empty_str(_config_value(model_config, "dotenv_filtering")),
    )
    schema.has_constraints = _config_has_constraints(model_config, schema)
    return schema, binding_cfg


def _extract_fields(
    settings_cls: type[BaseSettings], binding_cfg: _EnvBindingConfig
) -> tuple[dict[str, FieldMetadata], bool]:
    """Extract ``FieldMetadata`` for every declared field on ``settings_cls``."""
    cs = binding_cfg.case_sensitive
    delimiter = _non_empty_str(_config_value(settings_cls.model_config, "env_nested_delimiter"))
    all_primary_bindings: set[str] = set()
    claimed: list[str] = []
    for field_name, field_info in settings_cls.model_fields.items():
        _, binding_names, _ = _effective_env_binding(field_name, field_info, binding_cfg)
        for name in binding_names:
            all_primary_bindings.add(_read_as(name, cs))
        if (
            delimiter
            and field_complexity(field_info.annotation, _field_type_metadata(field_info))[0]
        ):
            # The delimiter keeps its case: pydantic-settings folds the names, not it.
            claimed.extend(f"{_read_as(name, cs)}{delimiter}" for name in binding_names)
    field_cfg = replace(
        binding_cfg,
        all_primary_bindings=frozenset(all_primary_bindings),
        claimed_prefixes=tuple(claimed),
    )
    fields: dict[str, FieldMetadata] = {}
    any_constraints = False
    for field_name, field_info in settings_cls.model_fields.items():
        field_metadata, field_has_constraints = _extract_field_metadata(
            field_name, field_info, field_cfg
        )
        fields[field_name] = field_metadata
        any_constraints = any_constraints or field_has_constraints
    return fields, any_constraints


def _class_has_decorators(cls: type) -> bool:
    """Whether ``cls`` records Pydantic field/model validators or ``post_init``."""
    if getattr(cls, "__pydantic_post_init__", None) is not None:
        return True
    decorators = getattr(cls, "__pydantic_decorators__", None)
    return decorators is not None and any(getattr(decorators, a, None) for a in _DECORATOR_ATTRS)


def _has_class_validators(settings_cls: type[BaseSettings]) -> bool:
    """Whether ``settings_cls`` or its core schema declares custom validators."""
    if any(_class_has_decorators(cls) for cls in settings_cls.__mro__):
        return True
    root = getattr(settings_cls, "__pydantic_core_schema__", None)
    return _schema_has(root, _runs_a_user_check, _definitions_by_ref(root))


class SchemaLoader:
    """Load and introspect Pydantic Settings classes."""

    def load(self, dotted_path: str, service_dir: Path | str | None = None) -> type[BaseSettings]:
        """
        Load a Pydantic BaseSettings subclass specified by a dotted path.

        Parameters:
            dotted_path (str): Dotted import path with class name separated by `:`, e.g. "module.path:SettingsClass".
            service_dir (Path | str | None): Optional directory to temporarily add to sys.path to assist imports.

        Returns:
            type[BaseSettings]: The resolved Pydantic Settings class.

        Raises:
            SchemaLoadError: If the path format is invalid, the module cannot be imported, the class is missing,
                             or the resolved object is not a subclass of `BaseSettings`.
        """
        # Parse the dotted path
        if ":" not in dotted_path:
            raise SchemaLoadError(
                f"Invalid schema path '{dotted_path}'. Expected format: 'module.path:ClassName'"
            )

        module_path, class_name = dotted_path.rsplit(":", 1)

        # Import under shared service-dir / module-cache isolation (#348c/#391).
        # Resolve the class *inside* the context so the import is fully isolated;
        # the returned class keeps its own reference once the context restores
        # sys.modules. Set ENVDRIFT_SCHEMA_EXTRACTION so user code can skip
        # Settings instantiation during import.
        os.environ[ENVDRIFT_SCHEMA_EXTRACTION] = "1"
        try:
            with _isolated_import(module_path, service_dir) as module:
                settings_cls = self._resolve_settings_class(module, module_path, class_name)
                ran = _service_modules(service_dir)
            _remember_service_dir(settings_cls, service_dir, ran)
        except SchemaLoadError:
            raise  # already a clean error (missing class / not a BaseSettings)
        except ImportError as e:
            raise SchemaLoadError(f"Cannot import module '{module_path}': {e}") from e
        except Exception as e:
            # Any other error raised *while importing the schema module*
            # (SyntaxError, NameError, RuntimeError, ...) used to escape as a raw
            # traceback; surface it as a clean schema-load error (#443 #21).
            raise SchemaLoadError(f"Error importing schema module '{module_path}': {e}") from e
        finally:
            os.environ.pop(ENVDRIFT_SCHEMA_EXTRACTION, None)

        return settings_cls

    @staticmethod
    def _lookup_module_attr(module: Any, module_path: str, class_name: str) -> Any:
        """Return ``class_name`` from ``module.__dict__`` when bound there, else ``getattr``."""
        namespace = getattr(module, "__dict__", None)
        if isinstance(namespace, dict) and class_name in namespace:
            return namespace[class_name]
        try:
            return getattr(module, class_name)
        except AttributeError as e:
            raise SchemaLoadError(
                f"Class '{class_name}' not found in module '{module_path}'"
            ) from e

    @staticmethod
    def _resolve_settings_class(
        module: Any, module_path: str, class_name: str
    ) -> type[BaseSettings]:
        """Resolve and validate the named BaseSettings subclass on ``module``."""
        settings_cls = SchemaLoader._lookup_module_attr(module, module_path, class_name)
        if not isinstance(settings_cls, type) or not issubclass(settings_cls, BaseSettings):
            raise SchemaLoadError(f"'{class_name}' is not a Pydantic BaseSettings subclass")

        return settings_cls

    def extract_metadata(self, settings_cls: type[BaseSettings]) -> SchemaMetadata:
        """
        Builds a SchemaMetadata instance describing the given Pydantic BaseSettings class, including each field's metadata and the model's extra policy.

        Inspects the class's model_config.extra (defaulting to "ignore") and model_fields to populate FieldMetadata entries; for required fields the stored default is None, sensitivity is read from a field's json_schema_extra["sensitive"] if present, and type annotations fall back to "Any" when not available.

        Parameters:
            settings_cls (type[BaseSettings]): The Pydantic BaseSettings subclass to inspect.

        Returns:
            SchemaMetadata: Metadata for the settings class, including field map and extra policy.
        """
        schema, binding_cfg = _extract_model_config(settings_cls)
        fields, fields_have_constraints = _extract_fields(settings_cls, binding_cfg)
        schema.fields = fields
        schema.service_dir, schema.service_modules = _service_context(settings_cls)
        if fields_have_constraints or _has_class_validators(settings_cls):
            schema.has_constraints = True
        return schema

    def get_schema_metadata_func(
        self, module_path: str, service_dir: Path | str | None = None
    ) -> dict[str, Any] | None:
        """
        Invoke a module-level get_schema_metadata() function if present and return its result.

        Parameters:
            module_path (str): Dotted module path to import (e.g., "config.settings").
            service_dir (Path | str | None): Optional directory to add to sys.path to aid importing the module.

        Returns:
            dict[str, Any] | None: The dictionary returned by get_schema_metadata() if callable and executed successfully,
            or `None` if the module cannot be imported or the function is absent.
        """
        # Import (and call get_schema_metadata) under the same service-dir /
        # module-cache isolation load() uses (#348c/#391/#413). The call happens
        # *inside* the context so any lazy import the user's get_schema_metadata()
        # performs (e.g. `from common import TAG`) resolves against this service's
        # dir, not the restored caller environment — and two services with
        # same-named config modules each see their own metadata.
        try:
            with _isolated_import(module_path, service_dir) as module:
                func = getattr(module, "get_schema_metadata", None)
                if callable(func):
                    return cast(dict[str, Any] | None, func())
        except ImportError:
            return None

        return None

    def load_and_extract(
        self, dotted_path: str, service_dir: Path | str | None = None
    ) -> SchemaMetadata:
        """
        Convenience method that loads a Pydantic BaseSettings class from a dotted path and returns its SchemaMetadata.

        Parameters:
            dotted_path (str): Dotted import path with class name, e.g. "config.settings:ProductionSettings".
            service_dir (Path | str | None): Optional directory to add to sys.path to assist imports.

        Returns:
            SchemaMetadata: Metadata describing the loaded settings class and its fields.
        """
        settings_cls = self.load(dotted_path, service_dir)
        return self.extract_metadata(settings_cls)

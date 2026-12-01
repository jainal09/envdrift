"""Schema loader for Pydantic Settings classes."""

from __future__ import annotations

import contextlib
import importlib
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from pydantic import AliasChoices, AliasPath
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings

# Environment variable to signal schema extraction mode
ENVDRIFT_SCHEMA_EXTRACTION = "ENVDRIFT_SCHEMA_EXTRACTION"

# Field types whose validation is fully covered by the name-based type check, so
# a schema using only these (with no constraints/validators) needs no real
# model_validate pass.
_PLAIN_SCALARS = (str, int, float, bool)


def _config_value(model_config: Any, key: str, default: Any = None) -> Any:
    """Read ``key`` from a ``SettingsConfigDict`` mapping or config object."""
    if isinstance(model_config, Mapping):
        return model_config.get(key, default)
    return getattr(model_config, key, default)


def _prefix_for_target(
    raw_env_prefix: Any, env_prefix_target: Any, targets: tuple[str, ...]
) -> str:
    """Return ``env_prefix`` when ``env_prefix_target`` names one of ``targets``."""
    env_prefix = raw_env_prefix if isinstance(raw_env_prefix, str) else ""
    target = env_prefix_target if env_prefix_target in ("variable", "alias", "all") else "variable"
    return env_prefix if target in targets else ""


def _allows_field_name_binding(model_config: Any) -> tuple[bool, bool]:
    """Return ``(validate_by_alias, validate_by_name)`` matching pydantic-settings."""
    validate_by_alias = _config_value(model_config, "validate_by_alias", None) is not False
    raw_vbn = _config_value(model_config, "validate_by_name", None)
    if raw_vbn is not None:
        validate_by_name = bool(raw_vbn)
    else:
        raw_pbn = _config_value(model_config, "populate_by_name", None)
        validate_by_name = bool(raw_pbn) if raw_pbn is not None else not validate_by_alias
    return validate_by_alias, validate_by_name


def _effective_env_binding(
    field_name: str,
    field_info: FieldInfo,
    raw_env_prefix: Any,
    env_prefix_target: Any = "variable",
    *,
    validate_by_alias: bool = True,
    validate_by_name: bool = False,
) -> tuple[str | None, tuple[str, ...], tuple[str, ...]]:
    """Return the model input alias, ordered environment bindings, and model input keys."""
    var_prefix = _prefix_for_target(raw_env_prefix, env_prefix_target, ("variable", "all"))
    if not validate_by_alias:
        return None, (f"{var_prefix}{field_name}",), (field_name,)

    alias_candidate = field_info.validation_alias or field_info.alias
    alias_prefix = _prefix_for_target(raw_env_prefix, env_prefix_target, ("alias", "all"))

    raw_aliases: tuple[str, ...] = ()
    if isinstance(alias_candidate, AliasChoices):
        raw_aliases = tuple(
            alias_name
            for choice in alias_candidate.choices
            if (alias_name := _alias_binding_name(choice)) is not None
        )
    elif (alias_name := _alias_binding_name(alias_candidate)) is not None:
        raw_aliases = (alias_name,)

    if raw_aliases:
        pairs: dict[str, str] = {}
        for name in raw_aliases:
            pairs.setdefault(f"{alias_prefix}{name}", name)
        if validate_by_name:
            pairs.setdefault(f"{var_prefix}{field_name}", field_name)
        return raw_aliases[0], tuple(pairs.keys()), tuple(pairs.values())

    return None, (f"{var_prefix}{field_name}",), (field_name,)


def _alias_binding_name(alias: Any) -> str | None:
    """Return the environment name represented by one alias candidate."""
    if isinstance(alias, str):
        return alias
    if isinstance(alias, AliasPath) and alias.path:
        first_component = alias.path[0]
        if isinstance(first_component, str):
            return first_component
    return None


def _nested_binding_names(
    field_info: FieldInfo,
    case_sensitive: bool,
    raw_env_prefix: Any = "",
    env_prefix_target: Any = "variable",
    *,
    validate_by_alias: bool = True,
    validate_by_name: bool = False,
    field_name: str = "",
) -> tuple[str, ...]:
    """The binding names that hold the field only inside their JSON value.

    Each is the first name of an ``AliasPath`` with more components after it:
    ``AliasPath("PAYLOAD", "token")`` reads the field from ``{"token": ...}`` in ``PAYLOAD``,
    and pydantic-settings fails to load a plain ``PAYLOAD=value`` (``SettingsError``). It
    reads a name by the first choice that names it, in any case unless the schema is
    case-sensitive: after a plain ``"PAYLOAD"`` the field holds the whole value, and the
    name is not one of these; after a nested ``PAYLOAD``, ``payload`` is.
    """
    if not validate_by_alias:
        return ()
    alias_prefix = _prefix_for_target(raw_env_prefix, env_prefix_target, ("alias", "all"))
    alias_candidate = field_info.validation_alias or field_info.alias
    if isinstance(alias_candidate, AliasChoices):
        choices = list(alias_candidate.choices)
    else:
        choices = [alias_candidate]
    names = [
        f"{alias_prefix}{name}" if (name := _alias_binding_name(choice)) is not None else None
        for choice in choices
    ]
    named = [
        (name, choice) for name, choice in zip(names, choices, strict=True) if name is not None
    ]
    if validate_by_name and field_name:
        var_prefix = _prefix_for_target(raw_env_prefix, env_prefix_target, ("variable", "all"))
        named.append((f"{var_prefix}{field_name}", field_name))
    first_choices: dict[str, Any] = {}
    for name, choice in named:
        first_choices.setdefault(_read_as(name, case_sensitive), choice)
    return tuple(
        dict.fromkeys(
            name for name, _ in named if _nested(first_choices[_read_as(name, case_sensitive)])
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

    @property
    def is_optional(self) -> bool:
        """
        Indicates that the field can be omitted because it has a default value.

        Returns:
            `true` if the field can be omitted because it has a default value, `false` otherwise.
        """
        return not self.required


def _extract_field_metadata(
    field_name: str,
    field_info: FieldInfo,
    raw_env_prefix: Any,
    case_sensitive: bool,
    env_prefix_target: Any = "variable",
    *,
    validate_by_alias: bool = True,
    validate_by_name: bool = False,
) -> tuple[FieldMetadata, bool]:
    """Build one field's metadata and report whether it needs constraint validation."""
    is_required = field_info.is_required()

    extra_schema = field_info.json_schema_extra
    is_sensitive = False
    if isinstance(extra_schema, dict):
        raw_sensitive = extra_schema.get("sensitive", False)
        is_sensitive = raw_sensitive if isinstance(raw_sensitive, bool) else False

    annotation = field_info.annotation
    if annotation is None:
        type_str = "Any"
    elif hasattr(annotation, "__name__"):
        type_str = annotation.__name__
    else:
        type_str = str(annotation)

    # Keep model-validation input separate from environment binding: env_prefix
    # applies to field names, aliases, or both according to env_prefix_target.
    field_alias, binding_names, input_keys = _effective_env_binding(
        field_name,
        field_info,
        raw_env_prefix,
        env_prefix_target,
        validate_by_alias=validate_by_alias,
        validate_by_name=validate_by_name,
    )
    nested_names = _nested_binding_names(
        field_info,
        case_sensitive,
        raw_env_prefix,
        env_prefix_target,
        validate_by_alias=validate_by_alias,
        validate_by_name=validate_by_name,
        field_name=field_name,
    )
    has_constraints = (
        bool(field_info.metadata) or annotation not in _PLAIN_SCALARS or bool(nested_names)
    )

    return (
        FieldMetadata(
            name=field_name,
            required=is_required,
            sensitive=is_sensitive,
            default=None if is_required else field_info.default,
            description=field_info.description,
            field_type=annotation if annotation else type(None),
            annotation=type_str,
            alias=field_alias,
            env_name=binding_names[0],
            binding_names=binding_names,
            input_keys=input_keys,
            nested_binding_names=nested_names,
            type_metadata=tuple(field_info.metadata),
        ),
        has_constraints,
    )


_VALIDATOR_FUNCTIONS = frozenset(
    ("function-before", "function-after", "function-wrap", "function-plain")
)
_PRE_TYPE_VALIDATOR_FUNCTIONS = frozenset(("function-before", "function-wrap", "function-plain"))


def _model_fields_core_schema(model_class: object) -> Mapping[str, Any] | None:
    """The ``model-fields`` node of the model's pydantic core schema, or None."""
    node = getattr(model_class, "__pydantic_core_schema__", None)
    while isinstance(node, Mapping) and node.get("type") != "model-fields":
        node = node.get("schema")
    return node if isinstance(node, Mapping) else None


def _schema_has(node: object, found: Callable[[Mapping[str, Any]], bool]) -> bool:
    """Whether a validation schema holds a node ``found`` accepts (serializers left out)."""
    if isinstance(node, (list, tuple)):
        return any(_schema_has(item, found) for item in node)
    if not isinstance(node, Mapping):
        return False
    return found(node) or any(
        _schema_has(value, found)
        for key, value in node.items()
        if key not in ("serialization", "metadata")
    )


_PYDANTIC_PACKAGES = frozenset(("pydantic", "pydantic_core", "pydantic_settings"))


def _runs_a_user_function(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` validates with a function of the model's, not of pydantic's own.

    pydantic's are those of its packages: a module of the app's own may be named
    ``pydantic_app``.
    """
    if node.get("type") not in _VALIDATOR_FUNCTIONS:
        return False
    holder = node.get("function")
    function = holder.get("function") if isinstance(holder, Mapping) else holder
    function = getattr(function, "func", function)  # a functools.partial
    module = str(getattr(function, "__module__", "") or "")
    return module.partition(".")[0] not in _PYDANTIC_PACKAGES


def _runs_a_user_function_with_info(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` validates with a function of the model's that takes ``info``.

    Through ``info.data`` such a function can read the fields declared before its own.
    """
    holder = node.get("function")
    return (
        _runs_a_user_function(node)
        and isinstance(holder, Mapping)
        and holder.get("type") == "with-info"
    )


def _runs_a_pre_type_user_function(node: Mapping[str, Any]) -> bool:
    """Whether ``node`` runs a user ``before``/``wrap``/``plain`` validator before type parsing."""
    return node.get("type") in _PRE_TYPE_VALIDATOR_FUNCTIONS and _runs_a_user_function(node)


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
        return self.has_model_checks or self.has_field_checks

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
        entries = (fields.get("fields") or {}).values()
        if any(_schema_has(entry, _runs_a_user_function) for entry in entries):
            return True
        root = getattr(self.model_class, "__pydantic_core_schema__", None)
        definitions = root.get("definitions") if isinstance(root, Mapping) else None
        return bool(definitions) and _schema_has(definitions, _runs_a_user_function)

    def has_pre_type_validator(self, field_name: str) -> bool:
        """Whether ``field_name`` can be transformed by a user validator before type parsing."""
        decorators = getattr(self.model_class, "__pydantic_decorators__", None)
        model_validators = [
            *(getattr(decorators, "model_validators", None) or {}).values(),
            *(getattr(decorators, "root_validators", None) or {}).values(),
        ]
        if any(getattr(v.info, "mode", "before") in ("before", "wrap") for v in model_validators):
            return True
        entry = self._field_core_schema(field_name)
        return entry is None or _schema_has(entry, _runs_a_pre_type_user_function)

    def none_from_validators(self, field_name: str) -> bool:
        """Whether a validator of ``field_name``'s own can make its value None.

        One can return None for a value that turns a feature off (``"disabled"``), and
        validate cannot tell that from a ciphertext. pydantic's own validators
        (``SecretStr``'s) return no None for text. True when the field's schema cannot be
        read.
        """
        entry = self._field_core_schema(field_name)
        return entry is None or _schema_has(entry, _runs_a_user_function)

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
        return entry is None or _schema_has(entry, _runs_a_user_function_with_info)

    def _field_core_schema(self, field_name: str) -> Mapping[str, Any] | None:
        """The ``model-field`` node of ``field_name`` in the model's core schema, or None."""
        fields = _model_fields_core_schema(self.model_class)
        entry = (fields.get("fields") or {}).get(field_name) if fields is not None else None
        return entry if isinstance(entry, Mapping) else None


class SchemaLoadError(Exception):
    """Error loading schema."""

    pass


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
        schema = SchemaMetadata(
            class_name=settings_cls.__name__,
            module_path=settings_cls.__module__,
            model_class=settings_cls,
        )

        # Determine extra policy from model_config
        model_config = getattr(settings_cls, "model_config", {})
        extra = _config_value(model_config, "extra", "ignore")
        raw_env_prefix = _config_value(model_config, "env_prefix", "")
        env_prefix_target = _config_value(model_config, "env_prefix_target", "variable")
        case_sensitive = _config_value(model_config, "case_sensitive", False)

        schema.extra_policy = extra if extra else "ignore"
        schema.case_sensitive = bool(case_sensitive)

        # env_ignore_empty changes what the env source does with empty values
        # (drop vs pass through), which changes what validation must check (#472).
        ignore_empty = _config_value(model_config, "env_ignore_empty", False)
        schema.env_ignore_empty = bool(ignore_empty)

        raw_delim = _config_value(model_config, "env_nested_delimiter", None)
        schema.env_nested_delimiter = (
            raw_delim if isinstance(raw_delim, str) and raw_delim != "" else None
        )
        raw_max_split = _config_value(model_config, "env_nested_max_split", None)
        schema.env_nested_max_split = (
            raw_max_split
            if isinstance(raw_max_split, int) and not isinstance(raw_max_split, bool)
            else None
        )
        raw_none_str = _config_value(model_config, "env_parse_none_str", None)
        schema.env_parse_none_str = raw_none_str if isinstance(raw_none_str, str) else None
        schema.enable_decoding = _config_value(model_config, "enable_decoding", True) is not False
        validate_by_alias, validate_by_name = _allows_field_name_binding(model_config)

        # Track whether any field needs real Pydantic validation (a constraint, a
        # non-plain-scalar type such as Literal/EmailStr/a nested model, or a
        # custom validator). Model-config string limits also need this pass even
        # when every field is a plain scalar (#952).
        has_constraints = (
            any(
                _config_value(model_config, option) is not None
                for option in ("str_min_length", "str_max_length")
            )
            or schema.env_nested_delimiter is not None
            or schema.env_parse_none_str is not None
            or not schema.enable_decoding
        )

        # Extract field metadata
        for field_name, field_info in settings_cls.model_fields.items():
            field_metadata, field_has_constraints = _extract_field_metadata(
                field_name,
                field_info,
                raw_env_prefix,
                schema.case_sensitive,
                env_prefix_target,
                validate_by_alias=validate_by_alias,
                validate_by_name=validate_by_name,
            )
            schema.fields[field_name] = field_metadata
            has_constraints = has_constraints or field_has_constraints

        # A custom @field_validator / @model_validator can reject otherwise
        # plainly-typed values, so it too requires the real validator. So can a
        # pydantic v1 style @root_validator or model_post_init: a schema whose only
        # check was one of those was never run, and passed PORT=0 (#1034).
        decorators = getattr(settings_cls, "__pydantic_decorators__", None)
        if decorators is not None and (
            getattr(decorators, "field_validators", None)
            or getattr(decorators, "model_validators", None)
            or getattr(decorators, "validators", None)
            or getattr(decorators, "root_validators", None)
        ):
            has_constraints = True
        if getattr(settings_cls, "__pydantic_post_init__", None) is not None:
            has_constraints = True

        schema.has_constraints = has_constraints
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

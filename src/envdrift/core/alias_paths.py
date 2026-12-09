"""How pydantic reads a nested model's keys: by name, by alias choice, or through an AliasPath.

``validate`` leaves an encrypted nested value out of the model's input, then decides whether
pydantic's error at a location comes from that omission. These helpers say which field of a
nested model a key sets, the paths a field is read by, in pydantic's order, and whether an
encrypted variable gives what a path reads (#1141). A path's keys after its first match a
variable's keys as written: pydantic reads ``0`` as an index and ``Port`` as itself.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from types import UnionType
from typing import Any, NamedTuple, Union, get_args, get_origin

import pydantic

from envdrift.core.env_semantics import _unwrap_annotation
from envdrift.core.schema import _read_as


def _nested_model_class(tp: Any) -> type[pydantic.BaseModel] | None:
    """The model class ``tp`` is, through ``Optional``, ``Annotated`` and aliases, or None."""
    inner, _ = _unwrap_annotation(tp)
    if get_origin(inner) in (Union, UnionType):
        members = [arg for arg in get_args(inner) if arg is not type(None)]
        if len(members) != 1:
            return None
        inner, _ = _unwrap_annotation(members[0])
    if isinstance(inner, type) and issubclass(inner, pydantic.BaseModel):
        return inner
    return None


# What ``_model_field_for_key`` gives for a key that only heads a longer ``AliasPath``.
_PATH_HEAD = object()


def _model_input_keys(name: str, info: Any, config: Mapping[str, Any]) -> list[tuple[str, bool]]:
    """Each key a model field is read from, and whether it heads a longer ``AliasPath``.

    pydantic reads a field by its ``validation_alias``, else its ``alias``, and by its name
    only when it has neither or the model validates by name: with ``alias="legacy"`` and
    ``validation_alias="p"``, ``legacy`` is an extra input.
    """
    alias = info.validation_alias if info.validation_alias is not None else info.alias
    if alias is None or config.get("validate_by_alias") is False:
        return [(name, False)]
    keys: list[tuple[str, bool]] = [(name, False)] if _validates_by_name(config) else []
    for choice in alias.choices if isinstance(alias, pydantic.AliasChoices) else [alias]:
        if isinstance(choice, str):
            keys.append((choice, False))
        else:  # an AliasPath, whose first key heads it
            keys.append((str(choice.path[0]), len(choice.path) > 1))
    return keys


def _validates_by_name(config: Mapping[str, Any]) -> bool:
    """Whether a model accepts a field's name beside its alias.

    An explicit ``validate_by_name`` decides, ``False`` included: pydantic reads
    ``populate_by_name`` only when ``validate_by_name`` is unset.
    """
    by_name = config.get("validate_by_name")
    return bool(config.get("populate_by_name") if by_name is None else by_name)


def _model_field_for_key(
    model: type[pydantic.BaseModel], key: str, case_sensitive: bool
) -> Any | None:
    """The field of ``model`` the nested key ``key`` sets, by its name or an alias, or None.

    A key that only heads a longer ``AliasPath`` gives ``_PATH_HEAD``: the model reads into
    its value as a plain mapping, so no key below it is the model's to forbid.
    """
    want = key if case_sensitive else key.lower()
    found: Any | None = None
    for name, info in model.model_fields.items():
        for input_key, heads_path in _model_input_keys(name, info, model.model_config):
            if (input_key if case_sensitive else input_key.lower()) != want:
                continue
            if not heads_path:
                return info
            found = _PATH_HEAD
    return found


def _mapping_at(
    value: Any, parent: tuple[str, ...], case_sensitive: bool
) -> Mapping[str, Any] | None:
    """The mapping at ``parent`` in a nested input, matching keys in the schema's case policy."""
    cursor = value
    for part in parent:
        if not isinstance(cursor, Mapping):
            return None
        match = next((k for k in cursor if _read_as(str(k), case_sensitive) == part), None)
        cursor = cursor[match] if match is not None else {}
    return cursor if isinstance(cursor, Mapping) else None


def _choice_paths(name: str, info: Any, config: Mapping[str, Any]) -> list[tuple[Any, ...]]:
    """Each path pydantic reads a model field by, in the order it tries them.

    Its alias choices come first, a string as a path of one key and an ``AliasPath`` as its
    keys, then its name when the model validates by name. pydantic reports the field
    missing at the first of them.
    """
    alias = info.validation_alias if info.validation_alias is not None else info.alias
    if alias is None or config.get("validate_by_alias") is False:
        return [(name,)]
    choices = alias.choices if isinstance(alias, pydantic.AliasChoices) else [alias]
    paths = [(choice,) if isinstance(choice, str) else tuple(choice.path) for choice in choices]
    return [*paths, (name,)] if _validates_by_name(config) else paths


def _model_at(
    tp: Any, parent: tuple[Any, ...], case_sensitive: bool
) -> type[pydantic.BaseModel] | None:
    """The nested model whose fields the keys at ``parent``, under a field of type ``tp``, set."""
    for key in parent:
        model = _nested_model_class(tp)
        info = _model_field_for_key(model, str(key), case_sensitive) if model else None
        if info is None or info is _PATH_HEAD:
            return None
        tp = info.annotation
    return _nested_model_class(tp)


def _variable_keys(tp: Any, tail: tuple[Any, ...], case_sensitive: bool) -> tuple[Any, ...]:
    """A nested location's keys, under a field of type ``tp``, as nested variables give them.

    A model's keys match in any case unless the schema is case-sensitive, but the keys an
    ``AliasPath`` reads after its first are matched as written: it reads ``0`` as an index
    and ``Port`` as itself, which no variable's key (``0``, ``port``) is (#1141).
    """
    keys: list[Any] = []
    for depth, part in enumerate(tail):
        keys.append(_read_as(str(part), case_sensitive))
        model = _nested_model_class(tp)
        info = _model_field_for_key(model, str(part), case_sensitive) if model else None
        if info is _PATH_HEAD:
            return (*keys, *tail[depth + 1 :])
        tp = getattr(info, "annotation", None)
    return tuple(keys)


def _on_path(
    rel_path: tuple[str, ...], parent: tuple[str, ...], path: tuple[Any, ...], case_sensitive: bool
) -> bool:
    """Whether a nested variable at ``rel_path`` gives what a model at ``parent`` reads by ``path``.

    It does at the path's end, or at a key on the way there, whose JSON value holds the rest.
    The path's first key is matched as a model's key, the others as written (``_variable_keys``).
    """
    rest = rel_path[len(parent) :]
    if rel_path[: len(parent)] != parent or not 0 < len(rest) <= len(path):
        return False
    return rest[0] == _read_as(str(path[0]), case_sensitive) and rest[1:] == path[1 : len(rest)]


def _path_finds(value: Any, path: tuple[Any, ...]) -> bool:
    """Whether pydantic finds a value at ``path`` in ``value``: by key, or by index into a list.

    Types are read with ``type()``: a value may be an encrypted stand-in, which ends a path
    that stops at it, and which ``isinstance`` reads and raises on (#1171 review).
    """
    for key in path:
        by_key = issubclass(type(value), Mapping) and key in value
        by_index = (
            isinstance(key, int)
            and issubclass(type(value), list)
            and -len(value) <= key < len(value)
        )
        if not (by_key or by_index):
            return False
        value = value[key]
    return True


class _EncryptedKeys(NamedTuple):
    """A field's encrypted nested variables that a nested model at ``parent`` may read."""

    parent: tuple[str, ...]  # the model's place in the field's value, as variables name it
    paths: Collection[tuple[str, ...]]  # each encrypted variable's keys below the field
    case_sensitive: bool

    def give(self, path: tuple[Any, ...]) -> bool:
        """Whether one of them gives what the model reads by ``path`` (``_on_path``)."""
        return any(_on_path(rel, self.parent, path, self.case_sensitive) for rel in self.paths)


def _missing_field_reads_encrypted(
    tp: Any, tail: tuple[Any, ...], encrypted: _EncryptedKeys, given: Any = None
) -> bool:
    """Whether each model field that may be missing at ``tail`` reads an ``encrypted`` key.

    ``encrypted`` holds the field's encrypted keys from its root. ``given`` is the field's
    nested input, which says what each model there already holds.
    """
    case_sensitive = encrypted.case_sensitive
    for depth in range(len(tail)):
        model = _model_at(tp, tail[:depth], case_sensitive)
        parent = tuple(_read_as(str(key), case_sensitive) for key in tail[:depth])
        keys = encrypted._replace(parent=parent)
        held = _mapping_at(given, parent, case_sensitive) or {}
        if model is not None and _each_missing_reads(model, tuple(tail[depth:]), keys, held):
            return True
    return False


def _each_missing_reads(
    model: type[pydantic.BaseModel],
    at: tuple[Any, ...],
    keys: _EncryptedKeys,
    held: Mapping[str, Any] | None = None,
) -> bool:
    """Whether each field of ``model`` that pydantic reports missing at ``at`` reads ``keys``.

    Fields whose first choice is the same key are missing at the same location, so an
    encrypted key one of them reads excuses the error only when it excuses theirs all. A field
    with a default is never missing, nor is one that reads another of its choices in ``held``,
    the model's input: ``AliasChoices("p", "q")`` with ``DB__Q`` set. Counted, either failed a
    file the app loads (#1171 review).
    """
    choices = [
        _choice_paths(name, info, model.model_config)
        for name, info in model.model_fields.items()
        if info.is_required()
    ]
    unread = [paths for paths in choices if not any(_path_finds(held, p) for p in paths)]
    missing = [paths for paths in unread if paths[0] == at]
    return bool(missing) and all(any(keys.give(path) for path in paths) for paths in missing)


def _extra_key_read_by_path(
    tp: Any, tail: tuple[Any, ...], encrypted: _EncryptedKeys, given: Any
) -> bool:
    """Whether a path through the extra key ``tail[-1]`` reaches one of the ``encrypted`` keys.

    Only a path its field reads counts: none set in ``given``, the field's nested input, nor
    encrypted, comes before it among the field's choices. ``encrypted`` is placed at the
    model the extra key is in, ``tail[:-1]``.
    """
    case_sensitive = encrypted.case_sensitive
    model = _model_at(tp, tail[:-1], case_sensitive)
    keys = encrypted._replace(parent=tuple(_read_as(str(key), case_sensitive) for key in tail[:-1]))
    at = _mapping_at(given, keys.parent, case_sensitive)
    if model is None or at is None:
        return False
    key = _read_as(str(tail[-1]), case_sensitive)
    return any(
        _reads_path_through(_choice_paths(name, info, model.model_config), key, at, keys)
        for name, info in model.model_fields.items()
    )


def _reads_path_through(
    paths: list[tuple[Any, ...]], key: str, at: Mapping[str, Any], keys: _EncryptedKeys
) -> bool:
    """Whether a field read by ``paths`` reads ``keys`` by a path through ``key``.

    It reads the first of its choices that ``at``, the model's input, holds or ``keys`` give:
    a path through ``key`` after that one is unused.
    """
    for index, path in enumerate(paths):
        if len(path) < 2 or _read_as(str(path[0]), keys.case_sensitive) != key:
            continue
        if any(_path_finds(at, earlier) or keys.give(earlier) for earlier in paths[:index]):
            return False
        if keys.give(path):
            return True
    return False

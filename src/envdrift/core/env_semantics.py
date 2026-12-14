"""Pydantic-settings parity semantics for raw .env values.

``validate`` and ``diff`` must answer "how would the real pydantic-settings env
source see this raw string for this field type?" through this single module so
their verdicts cannot diverge (#472).

Ground truth is pydantic-settings itself:

* scalar fields receive the raw env string and are validated with pydantic's
  lax string rules (``TypeAdapter.validate_strings`` — the same core rules the
  model applies at startup, e.g. the full bool alias set ``on/off/t/f/y/n/...``
  and ASCII-only int parsing);
* complex fields (list/dict/set/tuple/nested models/dataclasses) are
  JSON-decoded by the env source first (``SettingsError`` on bad JSON), then
  validated — mirrored here by ``json.loads`` + ``validate_python``;
* a union containing a complex member tolerates JSON-decode failure and falls
  back to the raw string (pydantic-settings' ``allow_parse_failure``).
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, is_dataclass
from types import UnionType
from typing import Annotated, Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel, Json, RootModel, TypeAdapter, ValidationError
from typing_inspection import typing_objects

ForceDecode: Any
NoDecode: Any
try:
    from pydantic_settings import ForceDecode, NoDecode
except ImportError:  # pragma: no cover - pydantic-settings < 2.4
    ForceDecode = None
    NoDecode = None

#: Coercion verdicts. ``ok``: the real app accepts the value (``value`` holds
#: the parsed result). ``fail``: the real app rejects it at startup (``error``
#: holds a message). ``skip``: no type verdict is drawn — either the annotation
#: carries no checkable semantics (``Any`` / ``None`` / un-adaptable) or
#: ``EnvDecodeOptions.skip_post_decode`` deferred post-decode validation
#: (``value`` then holds the env-decoded Python value).
CoercionStatus = Literal["ok", "fail", "skip"]

_SIMPLE_SCALARS = (str, int, float, bool, bytes)
_UNCHECKABLE_TYPES = (None, Any, type(None))
_COMPLEX_CONTAINERS = (BaseModel, Mapping, Sequence, tuple, set, frozenset, deque)


@dataclass(frozen=True)
class CoercionResult:
    """Outcome of coercing a raw env string through a field's type."""

    status: CoercionStatus
    value: Any = None
    error: str | None = None


@dataclass(frozen=True)
class EnvDecodeOptions:
    """Settings-level options controlling raw .env decoding and validation."""

    enable_decoding: bool = True
    parse_none_str: str | None = None
    skip_post_decode: bool = False


DEFAULT_DECODE_OPTIONS = EnvDecodeOptions()


_adapter_cache: dict[Any, TypeAdapter[Any] | None] = {}


def _build_adapter(tp: Any) -> TypeAdapter[Any] | None:
    """Build a TypeAdapter, returning None for un-adaptable annotations."""
    try:
        return TypeAdapter(tp)
    except Exception:  # arbitrary user annotations can raise anything
        return None


def _adapter_for(tp: Any) -> TypeAdapter[Any] | None:
    """Cached TypeAdapter for ``tp`` (uncached when the annotation is unhashable)."""
    try:
        if tp in _adapter_cache:
            return _adapter_cache[tp]
    except TypeError:
        return _build_adapter(tp)
    adapter = _build_adapter(tp)
    _adapter_cache[tp] = adapter
    return adapter


def _annotation_is_complex_inner(tp: Any) -> bool:
    """Mirror of pydantic-settings' ``_annotation_is_complex_inner``."""
    if tp is None:
        return False
    if not isinstance(tp, type):
        return is_dataclass(tp)
    if issubclass(tp, (str, bytes)):
        return False
    return issubclass(tp, _COMPLEX_CONTAINERS) or is_dataclass(tp)


def _is_type_param(tp_node: Any) -> bool:
    """Whether ``tp_node`` is a ``TypeVar``, ``ParamSpec`` or ``TypeVarTuple``."""
    return (
        typing_objects.is_typevar(tp_node)
        or typing_objects.is_paramspec(tp_node)
        or typing_objects.is_typevartuple(tp_node)
    )


def _substitute_type_params(tp_node: Any, mapping: Mapping[Any, Any]) -> Any:
    """Substitute PEP 695 generic type parameters within ``tp_node``.

    Only a type parameter is looked up in ``mapping``, as pydantic does. Looking up every
    node hashed it: ``Annotated[T, {"label": ...}]`` holds an unhashable dict, the lookup
    raised, the node came back with ``T`` in it, and ``tags: Labeled[list[str]]`` was no
    longer complex, so ``TAGS=["a","b"]`` failed a file the app loads.
    """
    if isinstance(tp_node, list):
        return [_substitute_type_params(item, mapping) for item in tp_node]
    if _is_type_param(tp_node):
        return mapping.get(tp_node, tp_node)
    node_origin = get_origin(tp_node)
    node_args = get_args(tp_node)
    if node_origin is None or not node_args:
        return tp_node
    if node_origin is Annotated:
        sub_inner = _substitute_type_params(node_args[0], mapping)
        return Annotated[(sub_inner, *node_args[1:])]
    new_args = tuple(_substitute_type_params(arg, mapping) for arg in node_args)
    if new_args == node_args:
        return tp_node
    try:
        if node_origin is UnionType:
            result = new_args[0]
            for extra in new_args[1:]:
                result = result | extra
            return result
        return node_origin[new_args]
    except TypeError:
        return tp_node


def _resolve_type_alias(tp: Any) -> Any:
    """Resolve a PEP 695 ``type X = ...`` alias to its underlying value.

    Substitutes type arguments on subscripted generic aliases (e.g.
    ``type Identity[T] = T`` given ``Identity[list[int]]`` resolves to
    ``list[int]``) so complexity detection matches pydantic-settings.
    """
    if typing_objects.is_typealiastype(tp):
        return tp.__value__
    origin = get_origin(tp)
    if typing_objects.is_typealiastype(origin):
        params = getattr(origin, "__type_params__", ())
        args = get_args(tp)
        if params and args:
            return _substitute_type_params(origin.__value__, dict(zip(params, args, strict=False)))
        return origin.__value__
    if not isinstance(tp, type) and hasattr(tp, "__value__"):
        return tp.__value__
    return tp


def _peel_annotation_step(tp: Any) -> tuple[Any, tuple[Any, ...]] | None:
    """Peel a single outer ``Annotated`` or ``TypeAliasType`` layer, or return None."""
    if get_origin(tp) is Annotated:
        inner, *meta = get_args(tp)
        return inner, tuple(meta)
    resolved = _resolve_type_alias(tp)
    return (resolved, ()) if resolved is not tp else None


def _unwrap_annotation(tp: Any) -> tuple[Any, tuple[Any, ...]]:
    """Peel outer ``TypeAliasType`` and ``Annotated`` wrappers, collecting metadata."""
    if isinstance(tp, type):
        return tp, ()
    markers: list[Any] = []
    seen: set[int] = set()
    while id(tp) not in seen and (step := _peel_annotation_step(tp)) is not None:
        seen.add(id(tp))
        tp, meta = step
        markers.extend(meta)
    return tp, tuple(markers)


def _unwrap_with_metadata(tp: Any, metadata: Sequence[Any]) -> tuple[Any, Sequence[Any]]:
    """Peel outer aliases/``Annotated`` from ``tp`` and merge markers with ``metadata``."""
    inner, own_meta = _unwrap_annotation(tp)
    return inner, (*own_meta, *metadata) if own_meta else metadata


def _root_model_field(tp: Any) -> Any:
    """Return ``tp``'s ``root`` field if ``tp`` is a concrete ``RootModel``, else None."""
    if not isinstance(tp, type) or not issubclass(tp, RootModel):
        return None
    return tp.model_fields["root"] if tp is not RootModel else None


def _annotation_is_complex(tp: Any, metadata: Sequence[Any] = ()) -> bool:
    """Mirror of pydantic-settings' ``_annotation_is_complex(annotation, metadata)``.

    True when the env source JSON-decodes the raw string before validation.
    PEP 695 aliases resolve to their value first, a ``RootModel`` is judged by
    its *root* annotation, and a ``pydantic.Json`` marker in ``metadata`` makes
    the field non-complex (the raw string passes through untouched and the
    ``Json`` type decodes it during model validation). Bare unions are
    deliberately *not* complex here — pydantic-settings treats them separately
    (see :func:`field_complexity`).
    """
    tp, all_meta = _unwrap_with_metadata(tp, metadata)
    root_field = _root_model_field(tp)
    if root_field is not None and root_field.annotation is not None:
        return _annotation_is_complex(root_field.annotation, (*root_field.metadata, *all_meta))
    if any(isinstance(md, Json) for md in all_meta):  # type: ignore[misc]
        return False
    return _annotation_is_complex_inner(tp) or _annotation_is_complex_inner(get_origin(tp))


def field_complexity(tp: Any, metadata: Sequence[Any] = ()) -> tuple[bool, bool]:
    """``(is_complex, allow_parse_failure)`` for a field annotation.

    Mirrors ``EnvSettingsSource._field_is_complex``: a directly-complex
    annotation is decoded strictly (bad JSON = startup error), while a union
    that merely *contains* a complex member tolerates JSON-decode failure and
    passes the raw string through to model validation.

    ``metadata`` is the field's ``FieldInfo.metadata`` — pydantic strips
    ``Annotated[...]`` extras (constraint markers, ``Json``, ...) into it
    before the real check ever sees the annotation. ``TypeAliasType`` and
    ``Annotated`` wrappers passed directly here are peeled the same way so both
    call shapes agree.
    """
    if not metadata and tp in _SIMPLE_SCALARS:
        return False, False
    tp, all_meta = _unwrap_with_metadata(tp, metadata)
    if _annotation_is_complex(tp, all_meta):
        return True, False
    if get_origin(tp) in (Union, UnionType):
        has_complex_member = any(_annotation_is_complex(arg, all_meta) for arg in get_args(tp))
        return has_complex_member, has_complex_member
    return False, False


def _first_error_msg(exc: ValidationError) -> str:
    """The first pydantic error message, as validate's type-error text."""
    errors = exc.errors()
    return errors[0].get("msg", "invalid value") if errors else "invalid value"


def _marker_is(md: Any, marker: Any) -> bool:
    """Whether ``md`` is ``marker`` or an instance of ``marker``."""
    if marker is None:
        return False
    return md is marker or isinstance(md, marker)


def decoding_disabled(
    metadata: Sequence[Any] = (),
    enable_decoding: bool = True,
    tp: Any = None,
) -> bool:
    """Whether pydantic-settings skips JSON decoding for a complex field."""
    _, all_meta = _unwrap_with_metadata(tp, metadata)
    if any(_marker_is(md, NoDecode) for md in all_meta):
        return True
    if enable_decoding:
        return False
    return not any(_marker_is(md, ForceDecode) for md in all_meta)


def _validate_python_value(adapter: TypeAdapter[Any], parsed: Any) -> CoercionResult:
    """Validate an already-decoded Python value against ``adapter``."""
    try:
        return CoercionResult("ok", value=adapter.validate_python(parsed))
    except ValidationError as exc:
        return CoercionResult("fail", error=_first_error_msg(exc))
    except Exception:
        # A custom type's validation can raise arbitrarily; no verdict.
        return CoercionResult("skip")


def _validate_or_skip(
    adapter: TypeAdapter[Any], parsed: Any, *, skip_post_decode: bool
) -> CoercionResult:
    """Defer post-decode validation with status ``skip``, or validate ``parsed``."""
    if skip_post_decode:
        return CoercionResult("skip", value=parsed)
    return _validate_python_value(adapter, parsed)


def _extra_json_markers(tp: Any, metadata: Sequence[Any]) -> list[Any]:
    """``Json`` markers in ``metadata`` not already carried inside ``tp``."""
    _, own_markers = _unwrap_annotation(tp)
    own_ids = {id(md) for md in own_markers}
    return [md for md in metadata if isinstance(md, Json) and id(md) not in own_ids]  # type: ignore[misc]


def _adapter_type(tp: Any, metadata: Sequence[Any]) -> Any:
    """Re-attach stripped ``pydantic.Json`` markers unless ``tp`` still holds them."""
    if not metadata or not any(isinstance(md, Json) for md in metadata):  # type: ignore[misc]
        return tp
    extra = _extra_json_markers(tp, metadata)
    return Annotated[(tp, *extra)] if extra else tp


def _resolve_adapter(tp: Any, metadata: Sequence[Any]) -> TypeAdapter[Any] | None:
    """Return a cached TypeAdapter for ``tp`` + ``metadata``, or None if uncheckable."""
    if any(tp is sentinel for sentinel in _UNCHECKABLE_TYPES):
        return None
    return _adapter_for(_adapter_type(tp, metadata))


def _resolve_none_str(
    adapter: TypeAdapter[Any], raw: str, options: EnvDecodeOptions
) -> CoercionResult | None:
    """Coerce ``raw`` as ``None`` when it matches ``options.parse_none_str``."""
    if options.parse_none_str is None or raw != options.parse_none_str:
        return None
    return _validate_or_skip(adapter, None, skip_post_decode=options.skip_post_decode)


_NESTED_TOO_DEEPLY = (
    "Expected valid JSON for complex type: the value is nested too deeply to parse (RecursionError)"
)


def _coerce_complex(
    adapter: TypeAdapter[Any],
    raw: str,
    allow_parse_failure: bool,
    *,
    skip_post_decode: bool = False,
) -> CoercionResult:
    """Complex-field path: JSON-decode like the env source, then validate.

    The env source JSON-decodes complex values (``decode_complex_value``);
    non-JSON garbage raises ``SettingsError`` at startup unless the field is a
    union whose complex member tolerates parse failure (raw string fallback).
    A value nested too deeply for ``json.loads`` raises ``RecursionError`` there,
    which no union tolerates: it fails here too, with no value in the message (#1201).
    """
    try:
        parsed: Any = json.loads(raw)
    except RecursionError:
        return CoercionResult("fail", error=_NESTED_TOO_DEEPLY)
    except ValueError:
        if not allow_parse_failure:
            return CoercionResult(
                "fail", error=f"Expected valid JSON for complex type, got '{raw}'"
            )
        parsed = raw
    return _validate_or_skip(adapter, parsed, skip_post_decode=skip_post_decode)


def _coerce_scalar(
    adapter: TypeAdapter[Any], raw: str, *, skip_post_decode: bool
) -> CoercionResult:
    """Scalar-field path: defer when ``skip_post_decode`` is set, else lax string parse."""
    if skip_post_decode:
        return CoercionResult("skip", value=raw)
    try:
        return CoercionResult("ok", value=adapter.validate_strings(raw))
    except ValidationError as exc:
        return CoercionResult("fail", error=_first_error_msg(exc))
    except Exception:
        return CoercionResult("skip")


def _coerce_decoded_field(
    adapter: TypeAdapter[Any],
    tp: Any,
    raw: str,
    ctx: tuple[Sequence[Any], EnvDecodeOptions],
) -> CoercionResult:
    """Run complex or scalar coercion once ``adapter`` and ``parse_none_str`` are handled."""
    metadata, options = ctx
    is_complex, allow_parse_failure = field_complexity(tp, metadata)
    if not is_complex:
        return _coerce_scalar(adapter, raw, skip_post_decode=options.skip_post_decode)
    if decoding_disabled(metadata, options.enable_decoding, tp):
        return _validate_or_skip(adapter, raw, skip_post_decode=options.skip_post_decode)
    return _coerce_complex(
        adapter, raw, allow_parse_failure, skip_post_decode=options.skip_post_decode
    )


def coerce_env_value(
    tp: Any,
    raw: str,
    metadata: Sequence[Any] = (),
    options: EnvDecodeOptions = DEFAULT_DECODE_OPTIONS,
) -> CoercionResult:
    """Coerce a raw .env string exactly the way pydantic-settings would.

    Parameters:
        tp: Field annotation (may include ``Annotated`` or ``TypeAliasType``).
        raw: Raw string value read from the ``.env`` file.
        metadata: The field's ``FieldInfo.metadata``; a ``pydantic.Json`` marker
            routes the raw string through the ``Json`` decoder.
        options: ``EnvDecodeOptions`` controlling ``enable_decoding`` (whether
            complex fields are JSON-decoded unless ``NoDecode``/``ForceDecode``
            overrides it), ``parse_none_str`` (raw literal mapped to ``None``
            before validation), and ``skip_post_decode`` (when ``True``, stops
            after env-source decoding and returns ``CoercionResult("skip",
            value=...)`` so pre-type model/field validators can run first).

    Returns:
        ``CoercionResult`` with status ``"ok"`` when accepted by ``tp``,
        ``"fail"`` when rejected at startup, or ``"skip"`` when uncheckable or
        deferred via ``options.skip_post_decode``.
    """
    adapter = _resolve_adapter(tp, metadata)
    if adapter is None:
        return CoercionResult("skip")
    if (none_result := _resolve_none_str(adapter, raw, options)) is not None:
        return none_result
    return _coerce_decoded_field(adapter, tp, raw, (metadata, options))

"""The kinds of JSON a field reads where its ``AliasPath`` ends (#1160 review, #1187).

Unions, ``RootModel`` and ``NoDecode`` decide what the encrypted ``PAYLOAD`` can hold at a spot,
and so whether the app loads the file.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    Json,
    RootModel,
    create_model,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from typing_extensions import TypedDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import (
    _UNSAID,
    MODEL_ERROR_KEY,
    Validator,
    _container_kinds,
)
from tests.validator_helpers import _dotenvx_ciphertext, _without_env
from tests.validator_layout_helpers import (
    _app_loads,
    _encrypted_payload_result,
    _Pair,
    _raise_error,
    _some_payload_loads,
)


@dataclass
class _Point:
    x: int


class _OneText(NamedTuple):
    a: str


class _TextDict(TypedDict):
    k: str


@pytest.mark.parametrize(
    ("annotation", "kinds"),
    [
        (list[str], {"list"}),
        (tuple[str, ...], {"list"}),
        (frozenset[str], {"list"}),
        (dict[str, int], {"mapping"}),
        (_Pair, {"mapping"}),
        (_Point, {"mapping"}),
        (list[str] | None, {"list", "null"}),
        (Annotated[dict[str, str], "meta"] | None, {"mapping", "null"}),
        (list[str] | dict[str, str], {"list", "mapping"}),
        (str | list[str], {"scalar", "list"}),
        (RootModel[list[str]], {"list"}),
        (RootModel[dict[str, int] | None], {"mapping", "null"}),
        (set[str], {"list"}),
        (tuple[str, int], {"list"}),
        (str, {"scalar"}),
        (Annotated[str | None, "meta"], {"scalar", "null"}),
        (int | (str | None), {"scalar", "null"}),
        (Literal["on", None], {"scalar", "null"}),
        (None, {"null"}),
        (Any, {"scalar", "mapping", "list", "null"}),
        (Json[list[int]], {"scalar"}),
        (_OneText, {"list", "mapping"}),
    ],
    ids=[
        "list",
        "tuple",
        "frozenset",
        "dict",
        "model",
        "dataclass",
        "optional",
        "optional-annotated",
        "a-union-of-containers",
        "a-union-with-a-scalar",
        "a-root-model",
        "an-optional-root-model",
        "a-set",
        "a-fixed-tuple",
        "text",
        "annotated-optional-text",
        "a-nested-union",
        "a-literal-with-none",
        "none",
        "any",
        "json-text",
        "a-named-tuple",
    ],
)
def test_the_json_a_field_reads_where_its_path_ends(annotation: Any, kinds: set[str]) -> None:
    """The kinds of JSON the app reads for a type: one per union member, a root model's root's.

    Null for ``None`` and every type that takes it, and every kind for ``Any``: a ``str |
    None`` and a ``list[str] | None`` share null, which they did not as a scalar and a list
    (#1160 review). pydantic reads a ``NamedTuple`` from a list or a mapping.
    """
    assert {kind for kind in _container_kinds(annotation) if isinstance(kind, str)} == kinds


@pytest.mark.parametrize(
    ("annotation", "items"),
    [
        (list[str], {("each", frozenset({"scalar"}))}),
        (list[str | None], {("each", frozenset({"scalar", "null"}))}),
        (tuple[str, ...], {("each", frozenset({"scalar"}))}),
        (list, {("each", frozenset({"scalar", "mapping", "list", "null"}))}),
        (tuple[None], {("items", 1), ("at", 0, frozenset({"null"}))}),
        (
            tuple[str, int],
            {("items", 2), ("at", 0, frozenset({"scalar"})), ("at", 1, frozenset({"scalar"}))},
        ),
        (dict[str, str | None], {("values", frozenset({"scalar", "null"}))}),
        (Mapping[str, int], {("values", frozenset({"scalar"}))}),
        (_Pair, {("model", _Pair)}),
        (_OneText, {("each", _UNSAID), ("values", _UNSAID)}),
        (_TextDict, {("values", _UNSAID)}),
        (Counter[str], {("values", _UNSAID)}),
    ],
    ids=[
        "items",
        "nullable-items",
        "a-tuple-of-any-length",
        "a-bare-list",
        "a-null-tuple",
        "a-fixed-tuple",
        "a-mapping",
        "an-abstract-mapping",
        "a-model",
        "a-named-tuple",
        "a-typed-dict",
        "a-counter",
    ],
)
def test_what_the_items_of_a_container_type_read(annotation: Any, items: set[Any]) -> None:
    """A list type says what its items read, each or each of a fixed tuple's, a ``dict`` what
    its values read, and a model is looked up by key. A ``NamedTuple``, a ``TypedDict`` or a
    ``Counter`` leaves it unsaid: its arguments do not say it (#1160 review)."""
    assert {kind for kind in _container_kinds(annotation) if not isinstance(kind, str)} == items


class _UnionAboveALongerPathSettings(BaseSettings):
    u: dict[str, int] | list[str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "u")
    )
    k: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "u", "k"))


class _ListsAboveALongerPathSettings(BaseSettings):
    u: list[str] | tuple[str, ...] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "u")
    )
    k: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "u", "k"))


class _UnionCase(NamedTuple):
    """A model with a union read whole above a longer path, and whether the app loads it."""

    settings_cls: type[BaseSettings]
    valid: bool
    tails: tuple[tuple[Any, ...], ...] = (("u",), ("u", "k"))


@pytest.mark.parametrize(
    "case",
    [
        _UnionCase(_UnionAboveALongerPathSettings, valid=True),
        _UnionCase(_ListsAboveALongerPathSettings, valid=False),
    ],
    ids=["a-member-takes-the-mapping", "no-member-takes-it"],
)
def test_a_union_read_whole_above_a_longer_path_passes_when_a_member_fits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _UnionCase
) -> None:
    """``u`` reads ``PAYLOAD.u`` whole as a union; ``k`` reads ``PAYLOAD.u.k``.

    With ``dict[str, int] | list[str]``, the app loads the decrypted ``{"u": {"k": "5"}}``.
    The ``list[str]`` member's error on the mapping laid out for ``k`` failed the layout,
    although the ``dict[str, int]`` member fails only on the ciphertext, which says nothing
    of the plaintext (#1187). When no member takes a mapping, the file still fails.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _some_payload_loads(case.settings_cls, list(case.tails)) is case.valid
    assert _app_loads(case.settings_cls, tmp_path, '{"u": {"k": "5"}}') is case.valid

    result = _encrypted_payload_result(case.settings_cls)

    assert result.valid is case.valid, result.type_errors


class _TwoTypesOneSpotSettings(BaseSettings):
    port: int = Field(validation_alias=AliasPath("PAYLOAD", "x"))
    hosts: list[str] = Field(validation_alias=AliasPath("PAYLOAD", "x"))


def test_two_fields_no_one_value_serves_fail_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``port: int`` and ``hosts: list[str]`` both read ``PAYLOAD.x``: no plaintext serves both.

    validate drops each field's errors on the encrypted value one by one, so it never sees
    that no one value fits both types, and passes a file the app cannot load.
    """
    _without_env(monkeypatch, "PAYLOAD")
    shapes = ('{"x": 5}', '{"x": ["a"]}', "{}")
    assert not any(_app_loads(_TwoTypesOneSpotSettings, tmp_path, shape) for shape in shapes)

    result = _encrypted_payload_result(_TwoTypesOneSpotSettings)

    if result.valid:
        pytest.xfail("the fields that read one encrypted value are judged one by one (see #1188)")
    assert result.valid is False


class _MappingAboveARootListSettings(BaseSettings):
    whole: dict[str, str] = Field(default_factory=_raise_error, validation_alias="PAYLOAD")
    items: RootModel[list[str]] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a")
    )


class _ListsAboveARootListSettings(BaseSettings):
    whole: dict[str, list[str]] = Field(default_factory=_raise_error, validation_alias="PAYLOAD")
    items: RootModel[list[str]] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a")
    )


@pytest.mark.parametrize(
    ("settings_cls", "valid"),
    [(_MappingAboveARootListSettings, False), (_ListsAboveARootListSettings, True)],
    ids=["a-str-mapping-above-it", "a-list-mapping-above-it"],
)
def test_a_root_model_reads_what_its_root_reads(
    monkeypatch: pytest.MonkeyPatch, settings_cls: type[BaseSettings], valid: bool
) -> None:
    """``items: RootModel[list[str]]`` reads a list at ``PAYLOAD.a``, under a mapping read whole.

    A ``RootModel`` counted as an object of another kind, so ``a`` held the ciphertext,
    which passed as the ``str`` a ``dict[str, str]`` read whole wants, while no plaintext
    serves both fields (#1160 review). It reads what its ``root`` reads, a list.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _some_payload_loads(settings_cls, [(), ("a",)]) is valid

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is valid, result.type_errors


class _UndecodedPathSettings(BaseSettings):
    t: Annotated[list[str], NoDecode] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )


class _UndecodedModelSettings(BaseSettings):
    model_config = SettingsConfigDict(enable_decoding=False)
    t: list[str] = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t"))


class _UndecodedThenDecodedSettings(BaseSettings):
    t: Annotated[list[str], NoDecode] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )
    k: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "k"))


class _DecodedThenUndecodedSettings(BaseSettings):
    k: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "k"))
    t: Annotated[list[str], NoDecode] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )


@pytest.mark.parametrize(
    ("settings_cls", "valid"),
    [
        (_UndecodedPathSettings, False),
        (_UndecodedModelSettings, False),
        (_UndecodedThenDecodedSettings, True),
        (_DecodedThenUndecodedSettings, False),
    ],
    ids=["no-decode", "decoding-off", "a-decoded-field-last", "an-undecoded-field-last"],
)
def test_a_key_the_app_does_not_decode_holds_its_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings], valid: bool
) -> None:
    """The app decodes ``PAYLOAD`` as the last field declared to read it says (#1160 review).

    pydantic-settings keeps the value prepared for that field. Under ``NoDecode`` or
    ``enable_decoding=False`` it stays text, every ``AliasPath`` into it misses, and the
    factories run, so the app loads no file. validate laid out a mapping for ``t`` and passed.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(settings_cls, tmp_path, '{"t": ["a"], "k": "x"}') is valid

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is valid, result.type_errors


class _ChoiceAfterAPathSettings(BaseSettings):
    token: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "token"))
    other: str = Field(validation_alias=AliasChoices("OTHER", "PAYLOAD"))


@pytest.mark.parametrize(
    "other", ["OTHER=plain\n", ""], ids=["served-through-other", "served-through-payload"]
)
def test_a_key_is_decoded_as_the_choice_that_reads_it_says(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, other: str
) -> None:
    """``other`` reads ``AliasChoices("OTHER", "PAYLOAD")`` after ``token`` at ``PAYLOAD.token``.

    The app loads either file. With ``OTHER`` in the file, ``other`` reads it, and the app
    decodes ``PAYLOAD`` for ``token``: validate counted ``other`` as the last field reading
    ``PAYLOAD``, kept it text, and ran ``token``'s raising factory (#1160 review). Without
    ``OTHER``, pydantic-settings still keeps ``PAYLOAD`` decoded, which validate does not
    mirror yet (#1191).
    """
    _without_env(monkeypatch, "PAYLOAD", "OTHER")
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text(f'PAYLOAD={{"token": "x"}}\n{other}', encoding="utf-8")
    assert _ChoiceAfterAPathSettings(_env_file=decrypted).token == "x"
    schema = SchemaLoader().extract_metadata(_ChoiceAfterAPathSettings)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n{other}")

    result = Validator().validate(env, schema, False)

    if not other and _fails_only_with(result, "other", "Input should be a valid string"):
        pytest.xfail("a later choice that reads PAYLOAD counts as keeping it text (see #1191)")
    assert (result.type_errors, result.valid) == ({}, True)


def _ends_reading(whole: Any, first: Any, last: Any) -> Any:
    """A model that reads ``PAYLOAD.t`` whole, ``t[0]`` and ``t[-1]``, every factory raising."""
    return create_model(
        "Settings",
        __base__=BaseSettings,
        t=(whole, Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t"))),
        a=(
            first,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0)),
        ),
        b=(
            last,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", -1)),
        ),
    )


class _SharedItemCase(NamedTuple):
    """Types reading ``t`` whole, ``t[0]`` and ``t[-1]``, and the payload the app loads, if any."""

    whole: Any
    first: Any
    last: Any
    payload: str | None


@pytest.mark.parametrize(
    "case",
    [
        _SharedItemCase(tuple[None], str | None, list[str] | None, '{"t": [null]}'),
        _SharedItemCase(tuple[Any], Any, list[str], '{"t": [["x"]]}'),
        _SharedItemCase(tuple[None], Literal[None], list[str] | None, '{"t": [null]}'),
        _SharedItemCase(
            tuple[None], Annotated[str | None, "meta"], list[str] | None, '{"t": [null]}'
        ),
        _SharedItemCase(
            tuple[None], int | (str | None), dict[str, str] | list[str] | None, '{"t": [null]}'
        ),
        _SharedItemCase(_OneText | list[str | None], str | None, list[str] | None, '{"t": [null]}'),
        _SharedItemCase(tuple[str], str | None, list[str] | None, None),
        _SharedItemCase(_OneText, str | None, list[str] | None, None),
        _SharedItemCase(tuple[str], str, list[str], None),
    ],
    ids=[
        "both-take-null",
        "any-takes-the-list",
        "a-literal-none",
        "an-annotated-optional",
        "a-nested-union",
        "a-union-with-a-named-tuple",
        "null-that-the-tuple-refuses",
        "null-that-a-named-tuple-refuses",
        "no-kind-in-common",
    ],
)
def test_one_item_read_from_both_ends_holds_a_value_they_all_take(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _SharedItemCase
) -> None:
    """A one-item ``t`` read whole, with ``t[0]`` and ``t[-1]`` both reading that item.

    ``str | None`` and ``list[str] | None`` share null, and a ``tuple[None]`` read whole
    takes it: the app loads ``{"t": [null]}``. validate took the first for a scalar and the
    second for a list, found nothing in common, never tried the one-item list, and failed the
    file (#1160 review). ``Any`` takes any value, and a union takes null where a member
    does, beside a ``NamedTuple`` too. A ``tuple[str]`` refuses null, as does a ``NamedTuple``
    whose item reads a ``str``, which its arguments do not say, and a plain ``str`` and
    ``list[str]`` share nothing: no file loads, and validate still fails it.
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _ends_reading(case.whole, case.first, case.last)
    shapes = [case.payload] if case.payload else ['{"t": [null]}', '{"t": ["x"]}', '{"t": [["x"]]}']
    assert any(_app_loads(settings_cls, tmp_path, shape) for shape in shapes) is bool(case.payload)

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is bool(case.payload), result.type_errors


class _NullableKey(BaseModel):
    k: str | None = None


class _TextKey(BaseModel):
    k: str = "d"


class _OtherKey(BaseModel):
    other: str = "d"


class _ForbidsKeys(BaseModel):
    model_config = ConfigDict(extra="forbid")

    other: str = "d"


class _ReadsIntoKey(BaseModel):
    x: str = Field(validation_alias=AliasPath("k", 0))


def _key_read_twice(whole: Any) -> Any:
    """A model that reads ``PAYLOAD`` whole and ``PAYLOAD.k`` twice, every factory raising.

    ``a`` reads ``k`` as a ``str | None`` and ``b`` as a ``list[str] | None``: only null
    serves both.
    """
    return create_model(
        "Settings",
        __base__=BaseSettings,
        whole=(whole, Field(default_factory=_raise_error, validation_alias="PAYLOAD")),
        a=(
            str | None,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "k")),
        ),
        b=(
            list[str] | None,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "k")),
        ),
    )


@pytest.mark.parametrize(
    ("whole", "loads"),
    [
        (_NullableKey, True),
        (_OtherKey, True),
        (dict[str, str | None], True),
        (_TextKey, False),
        (_ForbidsKeys, False),
        (_ReadsIntoKey, False),
        (dict[str, str], False),
        (Counter[str], False),
        (_TextDict, False),
    ],
    ids=[
        "a-model-whose-field-takes-null",
        "a-model-that-ignores-the-key",
        "a-nullable-mapping",
        "a-model-whose-field-takes-text",
        "a-model-that-forbids-the-key",
        "a-model-that-reads-into-the-key",
        "a-mapping-of-text",
        "a-counter",
        "a-typed-dict",
    ],
)
def test_one_key_two_fields_read_holds_a_null_the_mapping_takes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, whole: Any, loads: bool
) -> None:
    """``PAYLOAD.k`` read as a ``str | None`` and as a ``list[str] | None``, under a mapping
    read whole: the file loads only where the mapping takes ``{"k": null}``.

    validate laid the ciphertext out at ``k`` and dropped what the mapping made of it: it
    passed a ``dict[str, str]``, a model whose ``k`` reads a ``str``, a ``Counter`` and a
    ``TypedDict``, none of which takes null there, so no file loads (#1160 review). A model
    takes what its field at the key reads, and any value at a key it ignores. Where its field
    reads into the key through an ``AliasPath``, validate cannot tell, and vouches for no null.
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _key_read_twice(whole)
    shapes = ['{"k": null}', '{"k": "x"}', '{"k": ["x"]}', "{}"]
    assert any(_app_loads(settings_cls, tmp_path, shape) for shape in shapes) is loads

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is loads, result.type_errors


class _NamedTupleBesideAnIndexSettings(BaseSettings):
    pair: _OneText = Field(default_factory=_raise_error, validation_alias="PAYLOAD")
    first: list[str] = Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", 0))


def test_a_named_tuple_read_whole_takes_a_mapping_of_its_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A ``NamedTuple`` read whole beside a ``list[str]`` read at ``[0]``: the app loads
    ``{"a": "x"}``, a mapping pydantic reads the tuple from, where ``[0]`` misses.

    validate took the tuple for a list alone, laid out ``[[]]`` and ``[]``, which it refuses,
    and failed the file (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_NamedTupleBesideAnIndexSettings, tmp_path, '{"a": "x"}')

    result = _encrypted_payload_result(_NamedTupleBesideAnIndexSettings)

    assert (result.type_errors, result.valid) == ({}, True)


class _NullableText(NamedTuple):
    a: str | None


class _NullableKeyDict(TypedDict, total=False):
    k: str | None


class _KeepsExtras(BaseModel):
    model_config = ConfigDict(extra="allow")


class _ReadsIntoKeyWithADefault(BaseModel):
    x: str = Field("d", validation_alias=AliasPath("k", 0))


class _UnsaidNullCase(NamedTuple):
    """Settings whose ``a`` and ``b`` share only null, the payload the app loads, and the
    reader above them that does not say it takes null there."""

    settings_cls: Any
    payload: str
    reader: str
    failure: tuple[str, str]


# How validate fails these files today: the null left out, the factories ran and raised.
_FACTORIES_RAN = (MODEL_ERROR_KEY, "building the model from this file raised RuntimeError")


@pytest.mark.parametrize(
    "case",
    [
        _UnsaidNullCase(
            _ends_reading(_NullableText, str | None, list[str] | None),
            '{"t": [null]}',
            "a NamedTuple",
            ("b", "t: NamedTuple should have at most 1 item after validation, not 2"),
        ),
        _UnsaidNullCase(
            _key_read_twice(_NullableKeyDict), '{"k": null}', "a TypedDict", _FACTORIES_RAN
        ),
        _UnsaidNullCase(
            _key_read_twice(_KeepsExtras), '{"k": null}', 'an extra="allow" model', _FACTORIES_RAN
        ),
        _UnsaidNullCase(
            _key_read_twice(_ReadsIntoKeyWithADefault),
            '{"k": null}',
            "a model that reads the key through an AliasPath",
            _FACTORIES_RAN,
        ),
    ],
    ids=[
        "a-named-tuple",
        "a-typed-dict",
        "a-model-that-keeps-extras",
        "a-model-that-reads-into-the-key",
    ],
)
def test_a_null_two_fields_share_passes_under_a_reader_that_takes_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _UnsaidNullCase
) -> None:
    """The fields read only null in common, and the container read whole above takes it.

    The app loads the null. validate vouches for null only where the reader says it takes
    it, which these do not say, and fails the file (#1193). Only that failure is the known
    one: any other result fails the test.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(case.settings_cls, tmp_path, case.payload)

    result = _encrypted_payload_result(case.settings_cls)

    if _fails_only_with(result, *case.failure):
        pytest.xfail(f"validate vouches for no null under {case.reader} (see #1193)")
    assert (result.type_errors, result.valid) == ({}, True)


def _fails_only_with(result: Any, field: str, message: str) -> bool:
    """Whether ``result`` fails the file with one type error, on ``field``, that starts with
    ``message``, and nothing else: the known failure an ``xfail`` tracks."""
    known = set(result.type_errors) == {field} and result.type_errors[field].startswith(message)
    return known and not (result.valid or result.extra_vars or result.missing_required)

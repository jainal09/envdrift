"""How validate lays out an encrypted value that ``AliasPath`` fields read inside (#1098 review).

The ciphertext goes where each field's path reads it, in a shape the decrypted JSON can have,
and the model is built on another shape when it does not load the likeliest (#1160 review).
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, NamedTuple

import pytest
from annotated_types import MinLen
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    ValidationError,
    conlist,
    create_model,
    model_validator,
)
from pydantic_settings import BaseSettings

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import (
    _UNSET,
    MODEL_ERROR_KEY,
    Validator,
    _each_combination,
    _kept_over,
    _layouts,
)
from tests.validator_helpers import _dotenvx_ciphertext, _without_env
from tests.validator_layout_helpers import (
    _CALLS,
    _app_loads,
    _encrypted_payload_result,
    _fails_only_with,
    _likeliest_input,
    _made,
    _no_source,
    _Pair,
    _raise_error,
    _some_payload_loads,
)


class _PathSettings(BaseSettings):
    token: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "token"))


class _IndexSettings(BaseSettings):
    token: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 1))


class _FirstChoicePathSettings(BaseSettings):
    token: str = Field(
        default_factory=_no_source,
        validation_alias=AliasChoices(AliasPath("PAYLOAD", "token"), "TOKEN"),
    )


class _SharedHeadSettings(BaseSettings):
    first: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a"))
    second: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "b"))


class _HighIndexFirstSettings(BaseSettings):
    later: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 2, "y"))
    first: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 0, "x"))


class _FirstThenLastSettings(BaseSettings):
    x: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 0, "x"))
    y: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", -1, 0))


class _LastThenFirstSettings(BaseSettings):
    y: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", -1, 0))
    x: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 0, "x"))


@pytest.mark.parametrize(
    ("settings_cls", "plaintext"),
    [
        (_PathSettings, '{"token": "x"}'),
        (_IndexSettings, '["a", "b"]'),
        (_FirstChoicePathSettings, '{"token": "x"}'),
        (_SharedHeadSettings, '{"a": "1", "b": "2"}'),
        # Index 2 is placed first; the padding it leaves at index 0 blocked the other path.
        (_HighIndexFirstSettings, '[{"x": "1"}, null, {"y": "2"}]'),
        # Index 0 and index -1 are one slot of a one-item list, which neither path fits.
        (_FirstThenLastSettings, '[{"x": "a"}, ["b"]]'),
        (_LastThenFirstSettings, '[{"x": "a"}, ["b"]]'),
    ],
    ids=[
        "path-key",
        "path-index",
        "first-choice-path",
        "two-fields-one-head",
        "high-index-first",
        "index-from-each-end",
        "index-from-each-end-reversed",
    ],
)
def test_an_encrypted_alias_path_value_keeps_the_default_factory_from_running(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    plaintext: str,
) -> None:
    """The ciphertext goes where the field's ``AliasPath`` reads, so the factory runs in neither.

    It went under ``PAYLOAD`` itself, where ``AliasPath("PAYLOAD", "token")`` finds no
    ``token``: the factory ran, and one that raised failed a file the app loads (#1098 review).
    """
    _without_env(monkeypatch, "PAYLOAD", "TOKEN")
    _CALLS.clear()
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text(f"PAYLOAD={plaintext}\n", encoding="utf-8")
    settings_cls(_env_file=decrypted)  # the app loads the file with its value decrypted
    assert _CALLS == []
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(env, schema, False)

    assert (_CALLS, result.type_errors, result.valid) == ([], {}, True)


class _ObjectThenInnerSettings(BaseSettings):
    whole: dict[str, str] = Field(
        default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a")
    )
    inner: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a", "b"))


class _InnerThenObjectSettings(BaseSettings):
    inner: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a", "b"))
    whole: dict[str, str] = Field(
        default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a")
    )


class _ScalarThenInnerSettings(BaseSettings):
    whole: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a"))
    inner: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a", "b"))


class _InnerThenScalarSettings(BaseSettings):
    inner: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a", "b"))
    whole: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a"))


class _ScalarThenMadeInnerSettings(BaseSettings):
    whole: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "a"))
    inner: str = Field(default_factory=_made, validation_alias=AliasPath("PAYLOAD", "a", "b"))


@pytest.mark.parametrize(
    ("settings_cls", "valid"),
    [
        (_ObjectThenInnerSettings, True),
        (_InnerThenObjectSettings, True),
        (_ScalarThenInnerSettings, False),
        (_InnerThenScalarSettings, False),
        (_ScalarThenMadeInnerSettings, True),
    ],
    ids=[
        "object-declared-first",
        "object-declared-last",
        "scalar-declared-first",
        "scalar-declared-last",
        "scalar-and-a-factory-that-makes",
    ],
)
def test_overlapping_alias_paths_are_judged_as_the_app_judges_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings], valid: bool
) -> None:
    """``whole`` reads ``PAYLOAD.a`` and ``inner`` reads ``PAYLOAD.a.b``, both encrypted.

    The app loads the file when some decrypted ``PAYLOAD`` works: an object at ``a`` when
    ``whole`` can hold one, or a scalar at ``a`` when ``inner``'s factory, which then runs,
    does not raise. The verdict hung on the order the fields were declared in: placed first,
    ``whole``'s ciphertext stopped ``inner``'s path, whose factory ran (#1098 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    decrypted = tmp_path / ".env.decrypted"
    app_loads = []
    for plaintext in ('{"a": {"b": "x"}}', '{"a": "x"}'):
        decrypted.write_text(f"PAYLOAD={plaintext}\n", encoding="utf-8")
        try:
            settings_cls(_env_file=decrypted)
            app_loads.append(True)
        except (ValidationError, RuntimeError):
            app_loads.append(False)
    assert any(app_loads) is valid
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(env, schema, False)

    assert result.valid is valid, result.type_errors


class _KeyAndIndicesSettings(BaseSettings):
    k: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "k"))
    first: str = Field(default_factory=lambda: "d0", validation_alias=AliasPath("PAYLOAD", 0))
    second: str = Field(default_factory=lambda: "d1", validation_alias=AliasPath("PAYLOAD", 1))


def test_a_spot_read_by_key_and_by_index_takes_the_shape_the_model_loads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``PAYLOAD.k`` raises when it misses; ``PAYLOAD[0]`` and ``PAYLOAD[1]`` make defaults.

    The app loads the decrypted ``{"k": "ok"}``. Two paths by index against one by key made
    ``PAYLOAD`` a list, ``k`` missed, its factory raised, and validate failed the file (#1160
    review). The model is built on another shape when it cannot load the likeliest.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_KeyAndIndicesSettings, tmp_path, '{"k": "ok"}')

    result = _encrypted_payload_result(_KeyAndIndicesSettings)

    assert (result.type_errors, result.valid) == ({}, True)


class _WholeListAndInnerSettings(BaseSettings):
    whole: list[str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a")
    )
    inner: str = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a", "b")
    )


class _WholeListAndMadeInnerSettings(BaseSettings):
    whole: list[str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a")
    )
    inner: str = Field(default_factory=_made, validation_alias=AliasPath("PAYLOAD", "a", "b"))


def test_a_list_read_whole_fails_where_no_json_serves_the_path_through_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``whole`` reads ``PAYLOAD.a`` as a list and ``inner`` reads ``PAYLOAD.a.b``.

    A mapping at ``a`` fails ``whole``, and any other JSON makes ``inner`` miss, so its
    factory raises: the app loads no decrypted ``PAYLOAD``. ``whole``'s error on the mapping
    laid out for ``inner`` was dropped with its other errors, and validate passed the file
    (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    shapes = ('{"a": {"b": "x"}}', '{"a": ["x"]}', '{"a": "x"}', "{}")
    assert not any(_app_loads(_WholeListAndInnerSettings, tmp_path, shape) for shape in shapes)

    result = _encrypted_payload_result(_WholeListAndInnerSettings)

    assert result.valid is False
    assert list(result.type_errors.values()) == [
        "a: Input should be a valid list (no shape validate tried for the encrypted value's "
        "JSON serves every field that reads it)"
    ]


def test_a_list_read_whole_passes_when_the_path_through_it_may_miss(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """With a factory for ``inner`` that makes its value, a list at ``a`` serves both."""
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_WholeListAndMadeInnerSettings, tmp_path, '{"a": ["x"]}')

    result = _encrypted_payload_result(_WholeListAndMadeInnerSettings)

    assert (result.type_errors, result.valid) == ({}, True)


class _PairWithDefault(BaseModel):
    a: str = "made"


class _ModelNeedsAnOmittedKeySettings(BaseSettings):
    pair: _Pair = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "p"))
    items: list[str] = Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", "p", "a"))


class _ModelSparesAnOmittedKeySettings(BaseSettings):
    pair: _PairWithDefault = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "p")
    )
    items: list[str] = Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", "p", "a"))


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    x: str = "made"


class _ClosedModelAndRaisingKeySettings(BaseSettings):
    closed: _Closed = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "s")
    )
    y: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "s", "y"))


class _ClosedModelAndMadeKeySettings(BaseSettings):
    closed: _Closed = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "s")
    )
    y: str = Field(default_factory=_made, validation_alias=AliasPath("PAYLOAD", "s", "y"))


class _TupleNeedsAnOmittedIndexSettings(BaseSettings):
    whole: tuple[str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )
    first: list[str] = Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", "t", 0))


@pytest.mark.parametrize(
    ("settings_cls", "tails", "valid"),
    [
        (_ModelNeedsAnOmittedKeySettings, [("p",), ("p", "a")], False),
        (_ModelSparesAnOmittedKeySettings, [("p",), ("p", "a")], True),
        (_ClosedModelAndRaisingKeySettings, [("s",), ("s", "y")], False),
        (_ClosedModelAndMadeKeySettings, [("s",), ("s", "y")], True),
        (_TupleNeedsAnOmittedIndexSettings, [("t",), ("t", 0)], False),
    ],
    ids=[
        "a-model-needs-the-key-a-list-reads",
        "a-model-spares-the-key-a-list-reads",
        "a-closed-model-and-a-key-that-must-be-there",
        "a-closed-model-and-a-key-that-may-miss",
        "a-tuple-needs-the-index-a-list-reads",
    ],
)
def test_what_a_container_read_whole_wants_back_from_a_layout_fails_it(
    monkeypatch: pytest.MonkeyPatch,
    settings_cls: type[BaseSettings],
    tails: list[tuple[Any, ...]],
    valid: bool,
) -> None:
    """A container read whole that needs what a layout left out, or refuses what it made up.

    The decrypted JSON can add a key a model is missing, unless a path through that key must
    miss: there the key a list field reads holds a string for ``pair``. A closed model refuses
    a key another field needs. Each error was dropped with the field's other errors, and
    validate passed a file the app cannot load. ``tails`` are the paths the fields read,
    for the oracle (``_some_payload_loads``).
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _some_payload_loads(settings_cls, tails) is valid

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is valid, result.type_errors


def test_too_many_shapes_to_try_fail_the_file() -> None:
    """Past 64 shapes, none of which loads, validate fails the file it cannot judge.

    ``k0`` reads ``PAYLOAD.k0`` as an ``int`` and seven fields read ``PAYLOAD.k{i}.v``: each
    ``k{i}`` can be a leaf or a mapping, more shapes than validate tries.
    """
    fields: dict[str, Any] = {
        f"f{i}": (
            str,
            Field(
                default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", f"k{i}", "v")
            ),
        )
        for i in range(7)
    }
    fields["k0"] = (
        int,
        Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "k0")),
    )

    result = _encrypted_payload_result(create_model("Settings", __base__=BaseSettings, **fields))

    assert result.type_errors == {
        MODEL_ERROR_KEY: "the fields with a default_factory that read the encrypted PAYLOAD can "
        "find their values in more than 64 shapes of its JSON, and the model loads none of "
        "those validate tried, so it could not judge this file"
    }


def test_a_padded_list_takes_every_index_in_either_order() -> None:
    """Padding is not a value: the index placed second fills the slot the first one padded.

    Index 2, placed first, padded index 0 with a JSON null, which then counted as a value
    there, so the field reading index 0 kept the null instead of its ciphertext (#1098
    review).
    """

    class Settings(BaseSettings):
        later: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 2))
        first: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", 0))

    schema = SchemaLoader().extract_metadata(Settings)

    laid_out = _likeliest_input(schema, {"later": ("PAYLOAD", "C2"), "first": ("PAYLOAD", "C0")})

    assert laid_out == {"PAYLOAD": ["C0", None, "C2"]}


class _StandInUnderAPathHeadSettings(BaseSettings):
    raw: str = Field(validation_alias="PAYLOAD")
    token: str = Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", "token"))

    @model_validator(mode="after")
    def checked(self):  # a check of the model's own, so ``raw`` gets a stand-in
        return self


def test_a_stand_in_under_a_path_head_is_kept_as_it_is() -> None:
    """A stand-in under the head of a factory field's ``AliasPath`` stays where it is.

    Placing the ciphertext along the path read the stand-in's type with ``isinstance``, which
    reads its ``__class__``, and that raises: validate crashed with ``_EncryptedValueReadError``
    (#1098 review). The stand-in is no container the path goes into, so it is kept, and the
    field the path reads fails as such an encrypted field does when no stand-in reaches it.
    """
    schema = SchemaLoader().extract_metadata(_StandInUnderAPathHeadSettings)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(env, schema, False)

    assert result.valid is False
    assert "cannot stand in for it" in result.type_errors["token"]


# Shapes a field reads where its path ends: a scalar, a list, a mapping.
_S, _L, _M = (frozenset({kind}) for kind in ("scalar", "list", "mapping"))


@pytest.mark.parametrize(
    ("placements", "laid_out"),
    [
        ([((), "C", _S)], "C"),
        ([((), "C", _L)], []),
        ([((), "C", _M)], {}),
        ([((), "C", _L | _M)], {}),
        ([(("token",), "C", _S)], {"token": "C"}),
        ([((1,), "C", _S)], [None, "C"]),
        ([((0,), "A", _S), ((-1,), "B", _S)], ["A", "B"]),
        ([((-2,), "B", _S), ((1,), "A", _S)], [None, "A", "B", None]),
        ([(("a",), "A", _S), (("a", "b"), "B", _S)], {"a": "A"}),
        ([(("a",), "A", _M), (("a", "b"), "B", _S)], {"a": {"b": "B"}}),
        ([(("a",), "A", _S), ((0,), "B", _S)], {"a": "A"}),
        ([(("a",), "A", _S), ((0,), "B", _S), ((1,), "C", _S)], ["B", "C"]),
    ],
    ids=[
        "direct",
        "a-list-read-whole",
        "a-mapping-read-whole",
        "a-union-of-containers",
        "key",
        "index",
        "index-from-each-end",
        "indices-keep-their-own-slots",
        "a-scalar-on-the-way-of-a-longer-path",
        "an-object-on-the-way-of-a-longer-path",
        "key-and-index-tie",
        "more-indices-than-keys",
    ],
)
def test_the_likeliest_layout_of_one_key(placements: list[Any], laid_out: object) -> None:
    """The layout the model is built on first, the ones no JSON value fully satisfies too."""
    assert next(_layouts(placements)) == laid_out


@pytest.mark.parametrize(
    ("existing", "laid_out", "kept"),
    [
        (_UNSET, {"a": "C"}, {"a": "C"}),
        ("plain", "C", "plain"),
        ({"a": "1"}, {"b": "C"}, {"a": "1", "b": "C"}),
        ({"a": "kept"}, {"a": "C"}, {"a": "kept"}),
        ({"a": {"x": "1"}}, {"a": {"y": "C"}}, {"a": {"x": "1", "y": "C"}}),
        (["kept"], ["C"], ["kept"]),
    ],
    ids=["nothing-there", "a-plain-value", "beside-a-key", "a-key-kept", "nested", "a-list"],
)
def test_a_layout_goes_under_what_the_key_already_holds(
    existing: object, laid_out: object, kept: object
) -> None:
    """Every value already under the key wins, and is not changed: another input may hold it."""
    before = repr(existing)

    assert _kept_over(existing, laid_out) == kept
    assert repr(existing) == before


def test_many_encrypted_factory_fields_do_not_exhaust_the_stack() -> None:
    """1200 encrypted fields with a factory each: one key each, laid out without recursion.

    Choosing one layout per key took a Python frame per key, and validate raised
    ``RecursionError`` before any check ran (#1160 review).
    """
    fields: dict[str, Any] = {
        f"F{i}": (str, Field(default_factory=_raise_error)) for i in range(1200)
    }
    schema = SchemaLoader().extract_metadata(
        create_model("Settings", __base__=BaseSettings, **fields)
    )
    ciphertext = _dotenvx_ciphertext(8)
    env = EnvParser().parse_string("".join(f"F{i}={ciphertext}\n" for i in range(1200)))

    result = Validator().validate(env, schema, False)

    assert (result.type_errors, result.valid) == ({}, True)


class _FarIndexSettings(BaseSettings):
    t: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", 10_000_000))


def test_an_index_past_the_bound_fails_the_file_unjudged() -> None:
    """``AliasPath("PAYLOAD", 10_000_000)`` asked for a list of ten million items.

    validate built it, item by item, in more than a second and 178 MB (#1160 review). Past
    1000 items from either end, it lays out no list and says it could not judge the file.
    """
    result = _encrypted_payload_result(_FarIndexSettings)

    assert result.type_errors == {
        MODEL_ERROR_KEY: "a field with a default_factory reads the encrypted PAYLOAD at an index "
        "past 1000, more items than validate lays out, so it could not judge this file"
    }


class _BothEndsOfATupleSettings(BaseSettings):
    t: tuple[str] = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t"))
    a: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0))
    b: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", -1))


def test_indices_from_both_ends_can_share_one_item(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``t: tuple[str]`` read whole, ``t[0]`` and ``t[-1]`` read inside it: one item serves all.

    The app loads ``{"t": ["x"]}``. validate tried only a list with a slot for each index,
    which the tuple refuses, and failed the file (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_BothEndsOfATupleSettings, tmp_path, '{"t": ["x"]}')
    assert _some_payload_loads(_BothEndsOfATupleSettings, [("t",), ("t", 0), ("t", -1)])

    result = _encrypted_payload_result(_BothEndsOfATupleSettings)

    assert (result.type_errors, result.valid) == ({}, True)


class _ThreeItemTupleSettings(BaseSettings):
    t: tuple[str, str, str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )
    a: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0))


class _ThreeItemListSettings(BaseSettings):
    t: list[str] = Field(
        default_factory=_raise_error, min_length=3, validation_alias=AliasPath("PAYLOAD", "t")
    )
    a: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0))


class _ThreeItemTupleFromTheEndSettings(BaseSettings):
    t: tuple[str, str, str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )
    a: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", -1))


@pytest.mark.parametrize(
    "settings_cls",
    [_ThreeItemTupleSettings, _ThreeItemListSettings, _ThreeItemTupleFromTheEndSettings],
    ids=["a-three-item-tuple", "a-list-of-at-least-three", "a-tuple-read-from-the-end"],
)
def test_a_list_read_whole_may_want_more_items_than_the_paths_reach(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings]
) -> None:
    """``t`` read whole wants three items, while ``t[0]`` (or ``t[-1]``) reaches one.

    The app loads ``{"t": ["x", "y", "z"]}``. The list laid out for the path is shorter than
    ``t`` wants, and its ``missing`` or ``too_short`` error asks only for items the decrypted
    JSON can add, so no longer list needs trying (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(settings_cls, tmp_path, '{"t": ["x", "y", "z"]}')

    result = _encrypted_payload_result(settings_cls)

    assert (result.type_errors, result.valid) == ({}, True)


class _MixedTupleSettings(BaseSettings):
    t: tuple[dict[str, str], str, list[str]] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")
    )
    x: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0, "x"))
    y: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", -1, 0))


def test_a_fixed_length_tuple_read_whole_gets_a_list_of_its_length(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``t`` is a tuple of three items of different types, read whole beside ``t[0].x`` and ``t[-1][0]``.

    The app loads ``{"t": [{"x": "a"}, "middle", ["b"]]}``. validate tried lists of two and
    one items: in two, the last list stood where the tuple wants its ``str``, and in one,
    the paths could not share the item, so a factory raised (#1160 review). A list of the
    tuple's own length, with the middle item free, serves them all.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_MixedTupleSettings, tmp_path, '{"t": [{"x": "a"}, "middle", ["b"]]}')

    result = _encrypted_payload_result(_MixedTupleSettings)

    assert (result.type_errors, result.valid) == ({}, True)


class _ListOfTextBothEndsSettings(BaseSettings):
    whole: list[str] = Field(default_factory=_raise_error, validation_alias="PAYLOAD")
    first: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", 0))
    last: list[str] = Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", -1))


def test_indices_from_both_ends_share_no_item_they_read_as_different_kinds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``whole: list[str]``, ``first: str`` at ``[0]`` and ``last: list[str]`` at ``[-1]``.

    ``last`` reads an item of the list ``whole`` wants text in, so no plaintext loads. In a
    list of one item, ``[0]`` and ``[-1]`` are that item, which ``first`` wants as text and
    ``last`` as a list: validate judged each on the ciphertext and passed the file (#1160
    review). Such a length is not tried.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert not _some_payload_loads(_ListOfTextBothEndsSettings, [(), (0,), (-1,)])

    result = _encrypted_payload_result(_ListOfTextBothEndsSettings)

    assert result.valid is False


def _both_ends_settings(whole: Any, last: Any = -1, makes_last: bool = False) -> Any:
    """A model that reads ``PAYLOAD.t`` whole as ``whole``, and ``t[0]`` and ``t[last]`` as text.

    Every factory raises but ``t[last]``'s when ``makes_last``, which makes a value.
    """
    return create_model(
        "Settings",
        __base__=BaseSettings,
        t=(whole, Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t"))),
        a=(str, Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0))),
        b=(
            str,
            Field(
                default_factory=_made if makes_last else _raise_error,
                validation_alias=AliasPath("PAYLOAD", "t", last),
            ),
        ),
    )


@pytest.mark.parametrize(
    "whole",
    [
        Annotated[list[str], Field(min_length=3)],
        conlist(str, min_length=3),
        Annotated[list[str], MinLen(3)],
        Annotated[tuple[str, ...], Field(min_length=3)],
    ],
    ids=["field-min-length", "conlist", "min-len", "a-variadic-tuple"],
)
def test_a_length_floor_asks_only_for_items_the_plaintext_can_add(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, whole: Any
) -> None:
    """``t`` wants at least three items, while ``t[0]`` and ``t[-1]`` reach two.

    The app loads ``{"t": ["a", "b", "c"]}``. The list of two laid out for the paths fails
    only ``too_short``, which asks for items the decrypted JSON can add, so validate tries no
    longer list and passes the file (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _both_ends_settings(whole)
    assert _app_loads(settings_cls, tmp_path, '{"t": ["a", "b", "c"]}')

    result = _encrypted_payload_result(settings_cls)

    assert (result.type_errors, result.valid) == ({}, True)


@pytest.mark.parametrize(
    ("whole", "last"),
    [
        (Annotated[list[str], Field(max_length=1)], 1),
        (conlist(str, max_length=1), 1),
        (tuple[str], 1),
        (Annotated[list[str], Field(max_length=1)], -2),
    ],
    ids=["field-max-length", "conlist", "a-one-item-tuple", "an-index-from-the-end"],
)
def test_a_list_shorter_than_the_paths_reach_lets_a_path_miss(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, whole: Any, last: int
) -> None:
    """``t`` holds one item, read whole beside ``t[0]`` and a ``t[last]`` that may miss.

    The app loads ``{"t": ["a"]}``: ``t[last]`` reaches no item, and its factory makes its
    value. validate tried only lists in which every index has an item, which ``t`` refuses,
    and failed the file (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _both_ends_settings(whole, last, makes_last=True)
    assert _app_loads(settings_cls, tmp_path, '{"t": ["a"]}')

    result = _encrypted_payload_result(settings_cls)

    assert (result.type_errors, result.valid) == ({}, True)


class _TextListWithAListAtTheSecondItemSettings(BaseSettings):
    whole: list[str] = Field(default_factory=_raise_error, validation_alias="PAYLOAD")
    first: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", 0))
    second: list[str] = Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", 1))


def test_a_path_whose_kind_a_list_read_whole_refuses_may_miss(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``second: list[str]`` at ``[1]`` of a ``list[str]`` read whole may only miss.

    The app loads ``["a"]``: ``first`` reads ``[0]``, and ``second``'s factory makes its
    value. A second item would be a list in a list of text, which ``whole`` refuses, so no
    length bound is needed for the shorter list to be the one that loads (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_TextListWithAListAtTheSecondItemSettings, tmp_path, '["a"]')

    result = _encrypted_payload_result(_TextListWithAListAtTheSecondItemSettings)

    assert (result.type_errors, result.valid) == ({}, True)


def _reading_whole_and_two_items(whole: Any, steps: tuple[Any, Any], items: Any = str) -> Any:
    """A model that reads ``PAYLOAD.t`` whole, and two of its items as ``items``.

    ``steps`` names the items, by index or by key. Every factory raises.
    """
    first, second = (
        (
            items,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", step)),
        )
        for step in steps
    )
    return create_model(
        "Settings",
        __base__=BaseSettings,
        t=(whole, Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t"))),
        first=first,
        second=second,
    )


_CROSSED = tuple[str, list[str]] | tuple[list[str], str]


class _TextThenList(BaseModel):
    a: str
    b: list[str]


class _ListThenText(BaseModel):
    a: list[str]
    b: str


class _TextAndText(BaseModel):
    a: str
    b: str


@pytest.mark.parametrize(
    ("settings_cls", "payload"),
    [
        (_reading_whole_and_two_items(_CROSSED, (0, 1)), None),
        (_reading_whole_and_two_items(_TextThenList | _ListThenText, ("a", "b")), None),
        (_reading_whole_and_two_items(_CROSSED | tuple[str, str], (0, 1)), '{"t": ["x", "y"]}'),
        (
            _reading_whole_and_two_items(_TextThenList | _ListThenText | _TextAndText, ("a", "b")),
            '{"t": {"a": "x", "b": "y"}}',
        ),
    ],
    ids=["crossed-tuples", "crossed-models", "a-member-takes-both", "a-model-takes-both"],
)
def test_a_layout_suits_one_member_of_a_union_read_whole(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: Any, payload: str | None
) -> None:
    """``t`` read whole as a union, and two of its items read as ``str``.

    No member of ``tuple[str, list[str]] | tuple[list[str], str]`` takes a ``str`` at both
    items, and no member of a union of two models crossed the same way at both keys, so no
    file loads. Item by item, some member took each, and validate passed both files (#1160
    review). With a member that takes both, the app loads the file, and validate passes it.
    """
    _without_env(monkeypatch, "PAYLOAD")
    shapes = [payload] if payload else ['{"t": ["x", "y"]}', '{"t": {"a": "x", "b": "y"}}']
    assert any(_app_loads(settings_cls, tmp_path, shape) for shape in shapes) is bool(payload)

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is bool(payload), result.type_errors


def test_an_item_that_can_hold_nothing_ends_the_combinations_at_once() -> None:
    """Twenty items of two choices each, then one of none: no combination, found at once.

    The items before the empty one were combined in every way first, 2**20 times here, each
    time to no end: a list of 27 such items read whole took hours (#1160 review).
    """
    starts = 0

    def two_choices() -> Iterator[str]:
        nonlocal starts
        starts += 1
        yield from ("list", "mapping")

    options = [two_choices] * 20 + [lambda: iter(())]

    assert list(_each_combination(options)) == []
    assert starts <= 20


def _items_and_one_text(count: int) -> Any:
    """``t`` read whole as a ``list[list[str] | dict[str, str]]``, its first ``count`` items as
    the same, and the next as a ``str``, every factory raising."""
    item = list[str] | dict[str, str]
    fields: dict[str, Any] = {
        f"item{i}": (
            item,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", i)),
        )
        for i in range(count)
    }
    fields["text"] = (
        str,
        Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", count)),
    )
    fields["t"] = (
        list[item],
        Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")),
    )
    return create_model("Settings", __base__=BaseSettings, **fields)


def test_a_list_whose_last_item_no_value_suits_fails_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """26 items that take a list or a mapping, then a ``str`` the list read whole refuses.

    No file loads: the last item must be a ``str`` and a list or a mapping. validate fails
    it, without combining the 26 items in all 2**26 ways first (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _items_and_one_text(26)
    shapes = ['{"t": [' + "[]," * 26 + '"x"]}', '{"t": [' + "[]," * 26 + "[]]}"]
    assert not any(_app_loads(settings_cls, tmp_path, shape) for shape in shapes)

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is False


class _Tree(RootModel[list["_Tree"]]):
    pass


def _tree_and_text(tree: Any) -> Any:
    """A model that reads ``PAYLOAD.t`` whole as ``tree`` and ``t[0]`` as a ``str``."""
    return create_model(
        "Settings",
        __base__=BaseSettings,
        t=(tree, Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t"))),
        first=(
            str,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0)),
        ),
    )


def _type_aliases() -> list[Any]:
    """``type Tree = list[Tree]`` and ``type Node = dict[str, Node] | str``, where Python has
    the ``type`` statement (3.12)."""
    if sys.version_info < (3, 12):
        return []
    namespace: dict[str, Any] = {}
    exec("type Tree = list[Tree]\ntype Node = dict[str, Node] | str", namespace)  # noqa: S102
    return [namespace["Tree"], namespace["Node"]]


@pytest.mark.parametrize("tree", [_Tree, *_type_aliases()], ids=lambda tree: str(tree))
def test_a_type_that_holds_itself_is_judged_without_recursing_forever(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tree: Any
) -> None:
    """A recursive ``RootModel`` or ``type`` alias read whole, and its first item as a ``str``.

    The item must be a ``Tree`` or a ``Node`` and a ``str``, so no file loads. validate
    told the kinds of the items of the items forever, and raised ``RecursionError`` (#1160
    review). It now fails the file.
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _tree_and_text(tree)
    assert not any(
        _app_loads(settings_cls, tmp_path, shape) for shape in ('{"t": [[]]}', '{"t": ["x"]}')
    )

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is False


class _TupleUnionBesideAnIndexSettings(BaseSettings):
    first: list[str] = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", 0))
    pair: _CROSSED = Field(default_factory=_raise_error, validation_alias="PAYLOAD")


def test_a_union_of_tuples_read_whole_passes_where_one_member_takes_the_item(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``tuple[list[str], str]`` takes ``[["5"], "5"]``, which the app loads.

    validate counts the other member's refusal of the list laid out at item 0 against the
    layout, and fails the file (#1194).
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _app_loads(_TupleUnionBesideAnIndexSettings, tmp_path, '[["5"], "5"]')

    result = _encrypted_payload_result(_TupleUnionBesideAnIndexSettings)

    if _fails_only_with(result, "pair", "tuple[str, list[str]].0: Input should be a valid string"):
        pytest.xfail(
            "one member's refusal of an item another member takes fails it (a known limit)"
        )
    assert (result.type_errors, result.valid) == ({}, True)


@pytest.mark.parametrize(
    ("whole", "payload"),
    [
        (tuple[str, list[str]], None),
        (tuple[str, str], '{"t": ["x", "y"]}'),
        (Annotated[list[str], MinLen(2)], '{"t": ["x", "y"]}'),
    ],
    ids=["a-tuple-whose-last-item-is-a-list", "a-tuple-of-text", "a-list-of-two-or-more"],
)
def test_a_list_whose_ends_share_an_item_takes_no_more_items(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, whole: Any, payload: str | None
) -> None:
    """``t`` read whole, and ``t[0]`` and ``t[-1]`` read as ``str``.

    In a list of one item they share it, and a reader that wants two items can only have
    them apart: ``tuple[str, list[str]]`` then needs a list at ``t[-1]``, so no file loads.
    validate forgave the missing item, as the decrypted JSON can add it, and passed ``[C]``
    (#1160 review). Where the items can be apart, the app loads the file, and validate
    passes it.
    """
    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _reading_whole_and_two_items(whole, (0, -1))
    shapes = [payload] if payload else ['{"t": ["x"]}', '{"t": ["x", "y"]}', '{"t": ["x", ["y"]]}']
    assert any(_app_loads(settings_cls, tmp_path, shape) for shape in shapes) is bool(payload)

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is bool(payload), result.type_errors


def test_the_choices_found_before_combining_are_the_ones_combined() -> None:
    """A path of 20 keys, as nested items of one choice each: each item is started once.

    The check for an item that can hold nothing found its first choice, dropped it, and
    started the item again, at every level, so the deepest one started 2**20 times (#1160
    review).
    """
    starts = 0

    def deepest() -> Iterator[str]:
        nonlocal starts
        starts += 1
        yield "leaf"

    def level(inner: Any) -> Any:
        return lambda: (combination[0] for combination in _each_combination([inner]))

    option = deepest
    for _ in range(20):
        option = level(option)

    assert list(_each_combination([option])) == [("leaf",)]
    assert starts == 1


def _deep_path(depth: int) -> Any:
    """A model with one field read at ``PAYLOAD.k0.k1...``, ``depth`` keys deep."""
    path = AliasPath("PAYLOAD", *(f"k{i}" for i in range(depth)))
    field = (str, Field(default_factory=_raise_error, validation_alias=path))
    return create_model("Settings", __base__=BaseSettings, deep=field)


def _union_readers(count: int) -> Any:
    """``count`` fields that read ``PAYLOAD.t`` whole as ``list[int] | list[str]``, and one
    that reads ``t[0]`` as a ``str``."""
    union = list[int] | list[str]
    fields: dict[str, Any] = {
        f"u{i}": (union, Field(default_factory=list, validation_alias=AliasPath("PAYLOAD", "t")))
        for i in range(count)
    }
    fields["first"] = (
        str,
        Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t", 0)),
    )
    return create_model("Settings", __base__=BaseSettings, **fields)


@pytest.mark.parametrize(
    ("settings_cls", "counted", "bound"),
    [(_deep_path(16), "_layouts", 40), (_union_readers(16), "_item_kinds_at", 200)],
    ids=["a-path-of-16-keys", "16-unions-read-whole"],
)
def test_the_layout_search_grows_with_the_paths_not_their_product(
    monkeypatch: pytest.MonkeyPatch, settings_cls: Any, counted: str, bound: int
) -> None:
    """Work counted by calls, not time: a path 16 keys deep, and 16 unions read whole.

    The first took 2**18 calls of ``_layouts``: each level found its first layout twice.
    The second combined the members of the 16 unions 2**16 ways, to one plan, before the
    second layout (#1160 review). Both files pass, as the app loads them.
    """
    import envdrift.core.validator as validator_module

    calls = 0
    original = getattr(validator_module, counted)

    def counting(*args: Any) -> Any:
        nonlocal calls
        calls += 1
        return original(*args)

    monkeypatch.setattr(validator_module, counted, counting)

    result = _encrypted_payload_result(settings_cls)

    assert (result.type_errors, result.valid) == ({}, True)
    assert calls <= bound


class _EndIndexCase(NamedTuple):
    """A type read whole at ``t``, the index from the end a ``str`` is read at, and the
    payload the app loads, if any."""

    whole: Any
    step: int
    payload: str | None


@pytest.mark.parametrize(
    "case",
    [
        _EndIndexCase(tuple[str, str, list[str]], -1, None),
        _EndIndexCase(tuple[str, list[str], str], -2, None),
        _EndIndexCase(tuple[str, str, str], -1, '{"t": ["x", "y", "z"]}'),
        _EndIndexCase(Annotated[list[str], MinLen(2)], -1, '{"t": ["x", "y"]}'),
    ],
    ids=["last-item-a-list", "middle-item-a-list", "all-text", "a-list-of-two-or-more"],
)
def test_an_index_from_the_end_is_judged_at_the_length_of_a_fixed_tuple(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _EndIndexCase
) -> None:
    """``t`` read whole beside a ``str`` at an index from the end.

    A shorter list let the decrypted JSON add the tuple's missing items, but those move the
    item the index reads: ``tuple[str, str, list[str]]`` holds a list at ``t[-1]``, so no
    file loads, and validate passed ``[C]`` (#1160 review). Where the items allow it, or no
    length is fixed, the app loads the file, and validate passes it.
    """
    _without_env(monkeypatch, "PAYLOAD")
    path = AliasPath("PAYLOAD", "t", case.step)
    settings_cls = create_model(
        "Settings",
        __base__=BaseSettings,
        t=(
            case.whole,
            Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "t")),
        ),
        last=(str, Field(default_factory=_raise_error, validation_alias=path)),
    )
    payload = case.payload
    shapes = [payload] if payload else ['{"t": ["x", "y", "z"]}', '{"t": ["x", ["y"], "z"]}']
    assert any(_app_loads(settings_cls, tmp_path, shape) for shape in shapes) is bool(payload)

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is bool(payload), result.type_errors


def _crossed_sevens() -> Any:
    """Seven fields that read ``PAYLOAD.t`` whole, field ``i`` as two seven-item tuples that
    hold a ``str`` or a ``list[str]`` at item ``i``, the ``str`` one first, and seven
    ``list[str]`` fields at ``t[0]`` to ``t[6]``, every factory raising."""
    fields: dict[str, Any] = {}
    for i in range(7):
        text = tuple[(*[Any] * i, str, *[Any] * (6 - i))]  # type: ignore[misc]
        lists = tuple[(*[Any] * i, list[str], *[Any] * (6 - i))]  # type: ignore[misc]
        alias = AliasPath("PAYLOAD", "t")
        fields[f"whole{i}"] = (
            text | lists,
            Field(default_factory=_raise_error, validation_alias=alias),
        )
    for i in range(7):
        alias = AliasPath("PAYLOAD", "t", i)
        fields[f"item{i}"] = (
            list[str],
            Field(default_factory=_raise_error, validation_alias=alias),
        )
    return create_model("Settings", __base__=BaseSettings, **fields)


def test_a_plan_no_item_can_hold_is_dropped_before_the_rest_are_cut(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The members of seven unions combine 128 ways, and one leaves the lists ``t[i]`` needs.

    The app loads ``{"t": [[], [], [], [], [], [], []]}``. validate cut the 128 ways to 64
    before the ``list[str]`` fields judged them, kept only ways with a ``str`` at ``t[0]``,
    and failed the file on a factory (#1160 review). A way with an item that can hold
    nothing is now dropped at once: counted, the narrowing stays small.
    """
    import envdrift.core.validator as validator_module

    _without_env(monkeypatch, "PAYLOAD")
    settings_cls = _crossed_sevens()
    assert _app_loads(settings_cls, tmp_path, '{"t": [[], [], [], [], [], [], []]}')
    calls = 0
    original = validator_module._narrowed

    def counting(*args: Any) -> Any:
        nonlocal calls
        calls += 1
        return original(*args)

    monkeypatch.setattr(validator_module, "_narrowed", counting)

    result = _encrypted_payload_result(settings_cls)

    assert (result.type_errors, result.valid) == ({}, True)
    assert calls <= 2 * 7 * 2


def test_a_search_that_leaves_layouts_out_says_so() -> None:
    """Past ``_MAX_LAYOUTS`` ways in which every item can hold a value, the rest are left
    out, and the search under way is told: a file no layout tried loads then fails as one
    validate could not judge, not on a factory (#1160 review)."""
    from envdrift.core.validator import _MAX_LAYOUTS, _SEARCH_CUT, _live

    group = [((), "C", frozenset({"scalar"}))]
    states = [((frozenset({"scalar"}), index % 2 == 0),) for index in range(_MAX_LAYOUTS + 1)]
    cut: list[bool] = []
    token = _SEARCH_CUT.set(cut)
    try:
        kept = _live(states, [group], omittable=False)
        within = _live(states[:_MAX_LAYOUTS], [group], omittable=False)
    finally:
        _SEARCH_CUT.reset(token)

    assert (len(kept), len(within), cut) == (_MAX_LAYOUTS, _MAX_LAYOUTS, [True])

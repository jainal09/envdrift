"""validate runs a ``default_factory`` where the app runs it, and nowhere else (#1098 review).

The app calls a field's factory at startup when the file leaves the field unset. A plain
``str`` field with no other check left the model unbuilt, so a factory that raised passed a
file the app cannot load. An encrypted value does not leave its field unset: the app reads
the plaintext and never calls the factory, so validate must not run it either.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, NoReturn

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    ValidationError,
    create_model,
    model_validator,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import (
    _UNSET,
    MODEL_ERROR_KEY,
    Validator,
    _container_kinds,
    _factory_inputs,
    _factory_placements,
    _kept_over,
    _layouts,
)
from tests.validator_helpers import _dotenvx_ciphertext, _without_env

_CALLS: list[str] = []


def _no_source() -> NoReturn:
    _CALLS.append("called")
    raise RuntimeError("no default source")


def test_a_crashing_default_factory_runs_only_in_the_model_build() -> None:
    """A factory that raises fails a file that leaves its field unset.

    The model went unbuilt for a plain ``str`` field with no other check, so the file
    passed although the app raises at startup. The factory runs only where the app runs
    it: in the build, for a file that leaves its field unset.
    """
    calls: list[str] = []

    def make_token() -> str:
        calls.append("called")
        raise RuntimeError("no token source")

    class Settings(BaseSettings):
        TOKEN: str = Field(default_factory=make_token)

    schema = SchemaLoader().extract_metadata(Settings)
    given = Validator().validate(EnvParser().parse_string("TOKEN=set\n"), schema, False)
    assert (calls, given.valid) == ([], True)

    unset = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert calls == ["called"]
    assert unset.type_errors == {
        MODEL_ERROR_KEY: "building the model from this file raised RuntimeError and did "
        "not finish (re-run the model directly for details)"
    }


@pytest.mark.parametrize("annotation", [str, list[str]], ids=["plain", "complex"])
def test_an_encrypted_fields_default_factory_never_runs(annotation: type) -> None:
    """The app reads an encrypted field's plaintext and never calls its factory.

    Left out of the model build, the field took its default there, so a factory that
    raised failed a file the app loads.
    """
    calls: list[str] = []

    def no_source():
        calls.append("called")
        raise RuntimeError("no default source")

    settings = create_model(
        "Settings", __base__=BaseSettings, TOKEN=(annotation, Field(default_factory=no_source))
    )
    schema = SchemaLoader().extract_metadata(settings)
    env = EnvParser().parse_string(f"TOKEN={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(env, schema, False)

    assert (calls, result.type_errors, result.valid) == ([], {}, True)


class _Db(BaseModel):
    password: str
    host: str = "localhost"


class _NestedModelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _Db = Field(default_factory=_no_source)


class _NestedMappingSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, str] = Field(default_factory=_no_source)


class _PrefixedNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__")
    db: _Db = Field(default_factory=_no_source)


@pytest.mark.parametrize(
    ("settings_cls", "name"),
    [
        (_NestedModelSettings, "DB__PASSWORD"),
        (_NestedMappingSettings, "DB__A"),
        (_PrefixedNestedSettings, "APP_DB__PASSWORD"),
    ],
    ids=["nested-model", "nested-mapping", "prefixed"],
)
def test_an_encrypted_nested_leaf_keeps_the_default_factory_from_running(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings], name: str
) -> None:
    """An encrypted nested leaf gives its field a value, so the factory runs in neither.

    The app's field gets the decrypted leaf. validate's gets the container it seeds for the
    encrypted leaf (``_store_nested_field_value``), so its factory does not run in the build.
    """
    _without_env(monkeypatch, "DB", "APP_DB")
    _CALLS.clear()
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text(f"{name}=plain\n", encoding="utf-8")
    settings_cls(_env_file=decrypted)  # the app loads the file with its value decrypted
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(f"{name}={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(env, schema, False)

    assert (_CALLS, result.type_errors, result.valid) == ([], {}, True)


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


def _made() -> str:
    return "made"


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


def _raise_error() -> NoReturn:
    """A factory that raises, as the app's does when no source has the value."""
    raise RuntimeError("no default source")


def _app_loads(settings_cls: type[BaseSettings], tmp_path: Path, payload: str) -> bool:
    """Whether the app loads its settings from a file whose ``PAYLOAD`` decrypts to ``payload``."""
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text(f"PAYLOAD={payload}\n", encoding="utf-8")
    try:
        settings_cls(_env_file=decrypted)
    except Exception:  # any startup failure: the app does not load the file
        return False
    return True


def _encrypted_payload_result(settings_cls: type[BaseSettings]) -> Any:
    """What validate makes of a file whose ``PAYLOAD`` is encrypted."""
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n")
    return Validator().validate(env, schema, False)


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


class _Pair(BaseModel):
    a: str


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


@dataclass
class _Point:
    x: int


@pytest.mark.parametrize(
    ("annotation", "kinds"),
    [
        (list[str], {"list"}),
        (tuple[str, ...], {"list"}),
        (frozenset[str], {"list"}),
        (dict[str, int], {"mapping"}),
        (_Pair, {"mapping"}),
        (_Point, {"mapping"}),
        (list[str] | None, {"list"}),
        (Annotated[dict[str, str], "meta"] | None, {"mapping"}),
        (list[str] | dict[str, str], {"list", "mapping"}),
        (str | list[str], {"scalar", "list"}),
        (RootModel[list[str]], {"list"}),
        (RootModel[dict[str, int] | None], {"mapping"}),
        (set[str], {"list"}),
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
    ],
)
def test_the_json_a_field_reads_where_its_path_ends(annotation: Any, kinds: set[str]) -> None:
    """The kinds of JSON the app reads for a type: one per union member, a root model's root's."""
    assert _container_kinds(annotation) == kinds


def _no_tokens() -> list[str]:
    raise RuntimeError("no token source")


class _DataFactorySettings(BaseSettings):
    tokens: list[str] = Field(default_factory=_no_tokens)
    label: str = Field(default_factory=lambda data: "ok")


class _DataReadingFactorySettings(BaseSettings):
    tokens: list[str] = Field(default_factory=_no_tokens)
    label: str = Field(default_factory=lambda data: ",".join(data["tokens"]))


def test_a_factory_that_takes_the_data_runs_beside_an_encrypted_field(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``label``'s factory takes the validated data; ``tokens`` is encrypted.

    The app loads the decrypted ``["t"]``. ``tokens`` failed on its ciphertext, pydantic then
    refused to call ``label``'s factory, and validate failed the file for ``label`` (#1160
    review). ``tokens`` gets a stand-in, as for a field validator. A file that leaves
    ``TOKENS`` unset still fails: ``tokens``'s own factory raises.
    """
    _without_env(monkeypatch, "TOKENS")
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text('TOKENS=["t"]\n', encoding="utf-8")
    assert _DataFactorySettings(_env_file=decrypted).label == "ok"
    schema = SchemaLoader().extract_metadata(_DataFactorySettings)
    encrypted = EnvParser().parse_string(f"TOKENS={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(encrypted, schema, False)
    unset = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert (result.type_errors, result.valid) == ({}, True)
    assert unset.type_errors == {
        MODEL_ERROR_KEY: "building the model from this file raised RuntimeError and did "
        "not finish (re-run the model directly for details)"
    }


def test_a_factory_that_reads_an_encrypted_field_fails_the_file() -> None:
    """A factory that reads the encrypted ``tokens`` from the data cannot be judged."""
    schema = SchemaLoader().extract_metadata(_DataReadingFactorySettings)
    env = EnvParser().parse_string(f"TOKENS={_dotenvx_ciphertext(8)}\n")

    result = Validator().validate(env, schema, False)

    assert result.type_errors == {
        MODEL_ERROR_KEY: "a check read the encrypted tokens, which envdrift cannot decrypt, so "
        "the model's own validators could not judge this file"
    }


def _likeliest_input(schema: Any, encrypted: dict[str, tuple[str, str]]) -> dict[str, Any]:
    """The model input that holds the likeliest layout of the factory fields' ciphertexts."""
    return next(_factory_inputs({}, _factory_placements(schema, encrypted, set())))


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


def _eighty() -> Any:
    """A factory's value that an ``int`` field rejects when it is validated."""
    return "eighty"


class _FieldUncheckedSettings(BaseSettings):
    PORT: int = Field(default_factory=_eighty, validate_default=False)


class _ModelUncheckedSettings(BaseSettings):
    model_config = SettingsConfigDict(validate_default=False)
    PORT: int = Field(default_factory=_eighty)


class _UncheckedRaisingSettings(BaseSettings):
    model_config = SettingsConfigDict(validate_default=False)
    PORT: int = Field(default_factory=_no_source)


@pytest.mark.parametrize(
    ("settings_cls", "valid"),
    [
        (_FieldUncheckedSettings, True),
        (_ModelUncheckedSettings, True),
        (_UncheckedRaisingSettings, False),
    ],
    ids=["off-on-the-field", "off-on-the-model", "off-but-the-factory-raises"],
)
def test_validate_default_decides_whether_a_factorys_value_is_checked(
    monkeypatch: pytest.MonkeyPatch, settings_cls: type[BaseSettings], valid: bool
) -> None:
    """Under ``validate_default=False`` the app takes a factory's value unchecked.

    validate builds the model as the app does, so a value its type rejects passes both, while
    a factory that raises fails both: the setting skips the check, not the call (#1098 review).
    """
    _without_env(monkeypatch, "PORT")
    try:
        settings_cls()
        app_starts = True
    except (ValidationError, RuntimeError):
        app_starts = False
    assert app_starts is valid
    schema = SchemaLoader().extract_metadata(settings_cls)

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert result.valid is valid, result.type_errors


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


# Paths an ``AliasPath`` can take below its key: keys, indices from either end, nesting and
# shared prefixes. The space is small and walked whole, so every run tests the same sets.
_PATHS: list[tuple[Any, ...]] = [
    ("a",),
    ("b",),
    (0,),
    (1,),
    (-1,),
    ("a", "x"),
    ("a", 0),
    (0, "x"),
    (-1, 0),
    (1, -1),
]


def _one_slot_each(paths: tuple[tuple[Any, ...], ...]) -> bool:
    """Whether some JSON value gives each path a slot of its own.

    None does when one path ends where another goes on, or when one spot is read both by key
    and by index. Indices from either end can always have slots of their own.
    """
    for path, other in itertools.combinations(paths, 2):
        shorter = min(len(path), len(other))
        apart = next((i for i in range(shorter) if path[i] != other[i]), shorter)
        if apart == shorter or isinstance(path[apart], int) != isinstance(other[apart], int):
            return False
    return True


def _laid_out_in_order(paths: tuple[tuple[Any, ...], ...], order: tuple[int, ...]) -> Any:
    """What ``PAYLOAD`` holds after placement when field ``f{i}`` reads ``paths[i]``.

    The fields are declared in ``order``, each with a ``default_factory``, and each gets the
    ciphertext ``C-f{i}``.
    """
    fields: dict[str, Any] = {
        f"f{i}": (
            str,
            Field(default_factory=_no_source, validation_alias=AliasPath("PAYLOAD", *paths[i])),
        )
        for i in order
    }
    schema = SchemaLoader().extract_metadata(
        create_model("Settings", __base__=BaseSettings, **fields)
    )
    encrypted = {name: ("PAYLOAD", f"C-{name}") for name in schema.fields}
    return _likeliest_input(schema, encrypted)["PAYLOAD"]


def _read_by_pydantic(paths: tuple[tuple[Any, ...], ...], laid_out: Any) -> dict[str, Any]:
    """What pydantic's own ``AliasPath`` lookup reads for field ``f{i}`` at ``paths[i]``."""
    reading: dict[str, Any] = {
        f"f{i}": (Any, Field(None, validation_alias=AliasPath("PAYLOAD", *path)))
        for i, path in enumerate(paths)
    }
    return create_model("Reader", **reading).model_validate({"PAYLOAD": laid_out}).model_dump()


def _check_every_declaration_order(paths: tuple[tuple[Any, ...], ...]) -> None:
    """The layout is the same for every order, and pydantic reads each field's own ciphertext.

    The second holds wherever some JSON value gives each path a slot of its own.
    """
    orders = itertools.permutations(range(len(paths)))
    layouts = [_laid_out_in_order(paths, order) for order in orders]
    assert all(layout == layouts[0] for layout in layouts), (paths, layouts)
    if _one_slot_each(paths):
        expected = {f"f{i}": f"C-f{i}" for i in range(len(paths))}
        assert _read_by_pydantic(paths, layouts[0]) == expected, (paths, layouts[0])


def test_every_set_of_paths_is_laid_out_alike_in_every_declaration_order() -> None:
    """Each set of up to three paths in ``_PATHS``, declared in every order, on one key.

    The layout must not change with the order the fields are declared in, and where some JSON
    value gives each path a slot of its own, pydantic's own ``AliasPath`` lookup must read
    each field's own ciphertext from it. Placing one path at a time made each field's slot
    hang on what the fields declared before it had placed (#1098 review).
    """
    for count in (1, 2, 3):
        for paths in itertools.combinations(_PATHS, count):
            _check_every_declaration_order(paths)


# What fields read in ``PAYLOAD``, by the rest of the path and the type: a spot read by key
# and by index, and containers read whole that other paths go on through (``()`` reads
# ``PAYLOAD`` whole). Fields that read one spot read one value, which validate judges for each
# field, as it judges any encrypted variable two fields read, so no two here read one spot
# (#1188).
_READS: list[tuple[tuple[Any, ...], Any]] = [
    ((), list[str]),
    ((), dict[str, str]),
    (("a",), str),
    (("a",), list[str]),
    (("a",), dict[str, str]),
    (("a",), dict[str, int] | list[str]),
    (("a", "b"), str),
    (("a", 0), str),
    (("k",), str),
    ((0,), str),
    ((1,), str),
    ((-1,), str),
]

# A factory that makes a value of each type: the other kind raises (``_raise_error``).
_MAKES: dict[Any, Any] = {
    str: _made,
    list[str]: list,
    dict[str, str]: dict,
    dict[str, int] | list[str]: dict,
}

_ABSENT = object()


def _read_sets() -> Iterator[tuple[tuple[tuple[tuple[Any, ...], Any], ...], tuple[bool, ...]]]:
    """Each set of up to three reads of different spots, and which of their factories raise."""
    every = itertools.chain.from_iterable(itertools.combinations(_READS, n) for n in (1, 2, 3))
    apart = [reads for reads in every if len({path for path, _ in reads}) == len(reads)]
    for reads in apart:
        raisings = itertools.product((True, False), repeat=len(reads))
        yield from ((reads, raising) for raising in raisings)


class _JudgedAlone(BaseModel):
    """A model judged by pydantic alone, with the config ``BaseSettings`` gives its fields.

    ``BaseSettings`` builds its values from its sources even in ``model_validate``, the
    process environment among them.
    """

    model_config = ConfigDict(extra="forbid", validate_default=True)


def _model_reading(
    reads: tuple[tuple[tuple[Any, ...], Any], ...],
    raising: tuple[bool, ...],
    base: type[BaseModel],
) -> Any:
    """A model whose field ``f{i}`` reads ``reads[i]`` with a factory that raises or makes."""
    fields: dict[str, Any] = {}
    for i, ((path, annotation), raises) in enumerate(zip(reads, raising, strict=True)):
        factory = _raise_error if raises else _MAKES[annotation]
        alias = AliasPath("PAYLOAD", *path) if path else "PAYLOAD"
        fields[f"f{i}"] = (annotation, Field(default_factory=factory, validation_alias=alias))
    return create_model("Settings", __base__=base, **fields)


def _payloads(tails: list[tuple[Any, ...]], top: bool = False) -> Iterator[Any]:
    """Each small JSON value at a spot the paths ``tails`` reach: absent (but at the top), a
    scalar, a mapping or a list, which holds such a value where a path goes on.
    """
    if not top:
        yield _ABSENT
    yield "5"  # a scalar every type here takes: a str, and an int from text
    yield from _mapping_payloads(tails)
    yield from _list_payloads(tails)


def _first_steps(tails: list[tuple[Any, ...]], kind: type) -> list[Any]:
    """The first steps of ``kind`` (keys or indices) the paths ``tails`` go on by, sorted."""
    return sorted({tail[0] for tail in tails if tail and isinstance(tail[0], kind)})


def _going_on_by(tails: list[tuple[Any, ...]], key: str) -> list[tuple[Any, ...]]:
    """What is left of the paths ``tails`` that go on by ``key``."""
    return [tail[1:] for tail in tails if tail[:1] == (key,)]


def _mapping_payloads(tails: list[tuple[Any, ...]]) -> Iterator[dict[str, Any]]:
    """Each mapping with a small value, or none, under every key a path goes on by."""
    keys = _first_steps(tails, str)
    held = [list(_payloads(_going_on_by(tails, key))) for key in keys]
    for values in itertools.product(*held):
        yield {key: value for key, value in zip(keys, values, strict=True) if value is not _ABSENT}


def _list_payloads(tails: list[tuple[Any, ...]]) -> Iterator[list[Any]]:
    """Each list long enough for no item, one, or each index a path goes on by to reach."""
    indices = _first_steps(tails, int)
    first = max((index + 1 for index in indices if index >= 0), default=0)
    longest = first + max((-index for index in indices if index < 0), default=0)
    for length in range(max(longest, 1) + 1):
        yield from _lists_of(length, tails)


def _lists_of(length: int, tails: list[tuple[Any, ...]]) -> Iterator[list[Any]]:
    """Each list of ``length`` items: a small value where a path reaches, else a scalar."""
    held = []
    for slot in range(length):
        held.append(_item_payloads([tail[1:] for tail in tails if _reaches(tail, slot, length)]))
    for values in itertools.product(*held):
        yield list(values)


def _item_payloads(tails: list[tuple[Any, ...]]) -> list[Any]:
    """Each small value a list item the paths ``tails`` reach holds; a scalar where none does."""
    if not tails:
        return ["5"]
    return [value for value in _payloads(tails) if value is not _ABSENT]


def _reaches(tail: tuple[Any, ...], slot: int, length: int) -> bool:
    """Whether a path goes on through item ``slot`` of a list of ``length`` items."""
    if not tail or not isinstance(tail[0], int):
        return False
    return (tail[0] + length if tail[0] < 0 else tail[0]) == slot


def _some_payload_loads(model: type[BaseModel], tails: list[tuple[Any, ...]]) -> bool:
    """Whether pydantic loads ``model`` from some small JSON ``PAYLOAD`` decrypts to.

    It gets the JSON as the app's dotenv source hands it over, decoded.
    """
    for payload in _payloads(tails, top=True):
        if _model_loads(model, payload):
            return True
    return False


def _model_loads(model: type[BaseModel], payload: Any) -> bool:
    """Whether pydantic loads ``model`` with ``PAYLOAD`` decoded to ``payload``."""
    try:
        model.model_validate({"PAYLOAD": payload})
    except Exception:  # any failure: the model does not load this payload
        return False
    return True


def test_validate_passes_exactly_when_some_small_payload_loads() -> None:
    """Each set of up to three reads in ``_READS``, each factory raising or making a value.

    validate must pass the encrypted ``PAYLOAD`` exactly when pydantic loads the model from
    some small JSON it can decrypt to. One layout alone failed a file the app loads in
    another shape, and an error against a shape the layout made up was dropped, which passed
    a file no JSON serves (#1160 review).
    """
    verdicts = set()
    for reads, raising in _read_sets():
        alone = _model_reading(reads, raising, _JudgedAlone)
        loads = _some_payload_loads(alone, [path for path, _ in reads])
        result = _encrypted_payload_result(_model_reading(reads, raising, BaseSettings))
        assert result.valid is loads, (reads, raising, result.type_errors)
        verdicts.add(loads)
    assert verdicts == {True, False}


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


@pytest.mark.parametrize(
    ("settings_cls", "tails", "valid"),
    [
        (_UnionAboveALongerPathSettings, [("u",), ("u", "k")], True),
        (_ListsAboveALongerPathSettings, [("u",), ("u", "k")], False),
    ],
    ids=["a-member-takes-the-mapping", "no-member-takes-it"],
)
def test_a_union_read_whole_above_a_longer_path_passes_when_a_member_fits(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    tails: list[tuple[Any, ...]],
    valid: bool,
) -> None:
    """``u`` reads ``PAYLOAD.u`` whole as a union; ``k`` reads ``PAYLOAD.u.k``.

    With ``dict[str, int] | list[str]``, the app loads the decrypted ``{"u": {"k": "5"}}``.
    The ``list[str]`` member's error on the mapping laid out for ``k`` failed the layout,
    although the ``dict[str, int]`` member fails only on the ciphertext, which says nothing
    of the plaintext (#1187). When no member takes a mapping, the file still fails.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert _some_payload_loads(settings_cls, tails) is valid
    assert _app_loads(settings_cls, tmp_path, '{"u": {"k": "5"}}') is valid

    result = _encrypted_payload_result(settings_cls)

    assert result.valid is valid, result.type_errors


class _TwoTypesOneSpotSettings(BaseSettings):
    port: int = Field(validation_alias=AliasPath("PAYLOAD", "x"))
    hosts: list[str] = Field(validation_alias=AliasPath("PAYLOAD", "x"))


@pytest.mark.xfail(
    strict=False,
    reason="the fields that read one encrypted value are judged one by one (see #1188)",
)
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


_BUILDS: list[str] = []


def _counted() -> str:
    """A factory that counts each build of the model that runs it."""
    _BUILDS.append("built")
    return "made"


def _made_once() -> str:
    """A factory that runs only once, as a factory that takes a one-time token does."""
    _BUILDS.append("built")
    if len(_BUILDS) > 1:
        raise RuntimeError("made twice")
    return "made"


class _CountedBesideAPathSettings(BaseSettings):
    token: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "token"))
    other: str = Field(default_factory=_counted)


class _MadeOnceBesideAPathSettings(BaseSettings):
    token: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "token"))
    other: str = Field(default_factory=_made_once)


@pytest.mark.parametrize(
    "settings_cls",
    [_CountedBesideAPathSettings, _MadeOnceBesideAPathSettings],
    ids=["counted", "made-once"],
)
def test_the_model_is_built_once_when_the_likeliest_layout_loads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings]
) -> None:
    """``PAYLOAD.token`` can be laid out two ways, and the likeliest loads: one build.

    The trial that found it loads built the model, and so did the build after it, so
    ``other``'s factory ran twice where the app runs it once, and one that runs only once
    failed a file the app loads (#1160 review).
    """
    _without_env(monkeypatch, "PAYLOAD", "OTHER")
    _BUILDS.clear()
    assert _app_loads(settings_cls, tmp_path, '{"token": "x"}')
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(f"PAYLOAD={_dotenvx_ciphertext(8)}\n")
    _BUILDS.clear()

    result = Validator().validate(env, schema, False)

    assert (_BUILDS, result.type_errors, result.valid) == (["built"], {}, True)

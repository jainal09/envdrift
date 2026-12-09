"""The kinds of JSON a field reads where its ``AliasPath`` ends (#1160 review, #1187).

Unions, ``RootModel`` and ``NoDecode`` decide what the encrypted ``PAYLOAD`` can hold at a spot,
and so whether the app loads the file.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, NamedTuple

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    Field,
    RootModel,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import (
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
        (tuple[str, int], {"list", ("items", 2)}),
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
    ],
)
def test_the_json_a_field_reads_where_its_path_ends(annotation: Any, kinds: set[str]) -> None:
    """The kinds of JSON the app reads for a type: one per union member, a root model's root's."""
    assert _container_kinds(annotation) == kinds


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

    if not result.valid and not other:
        pytest.xfail("a later choice that reads PAYLOAD counts as keeping it text (see #1191)")
    assert (result.type_errors, result.valid) == ({}, True)

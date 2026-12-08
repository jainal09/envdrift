"""validate runs a ``default_factory`` where the app runs it, and nowhere else (#1098 review).

The app calls a field's factory at startup when the file leaves the field unset. A plain
``str`` field with no other check left the model unbuilt, so a factory that raised passed a
file the app cannot load. An encrypted value does not leave its field unset: the app reads
the plaintext and never calls the factory, so validate must not run it either.
"""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Any, NoReturn

import pytest
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    Field,
    ValidationError,
    create_model,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import (
    _UNSET,
    MODEL_ERROR_KEY,
    Validator,
    _add_factory_ciphertexts,
    _kept_over,
    _layout,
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
    values: dict[str, Any] = {}

    _add_factory_ciphertexts(
        schema, values, {"later": ("PAYLOAD", "C2"), "first": ("PAYLOAD", "C0")}, set()
    )

    assert values == {"PAYLOAD": ["C0", None, "C2"]}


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


@pytest.mark.parametrize(
    ("placements", "laid_out"),
    [
        ([((), "C", False)], "C"),
        ([(("token",), "C", False)], {"token": "C"}),
        ([((1,), "C", False)], [None, "C"]),
        ([((0,), "A", False), ((-1,), "B", False)], ["A", "B"]),
        ([((-2,), "B", False), ((1,), "A", False)], [None, "A", "B", None]),
        ([(("a",), "A", False), (("a", "b"), "B", False)], {"a": "A"}),
        ([(("a",), "A", True), (("a", "b"), "B", False)], {"a": {"b": "B"}}),
        ([(("a",), "A", False), ((0,), "B", False)], {"a": "A"}),
        ([(("a",), "A", False), ((0,), "B", False), ((1,), "C", False)], ["B", "C"]),
    ],
    ids=[
        "direct",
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
def test_the_layout_of_one_key(placements: list[Any], laid_out: object) -> None:
    """How ``_layout`` settles each case, the ones no JSON value fully satisfies included."""
    assert _layout(placements) == laid_out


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
    values: dict[str, Any] = {}
    encrypted = {name: ("PAYLOAD", f"C-{name}") for name in schema.fields}
    _add_factory_ciphertexts(schema, values, encrypted, set())
    return values["PAYLOAD"]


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

"""validate runs a ``default_factory`` where the app runs it, and nowhere else (#1098 review).

The app calls a field's factory at startup when the file leaves the field unset. A plain
``str`` field with no other check left the model unbuilt, so a factory that raised passed a
file the app cannot load. An encrypted value does not leave its field unset: the app reads
the plaintext and never calls the factory, so validate must not run it either.
"""

from __future__ import annotations

import gc
import importlib.util
import os
import subprocess
import sys
import weakref
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from pydantic import (
    AliasPath,
    BaseModel,
    Field,
    ValidationError,
    create_model,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader, _service_modules, _top_level_modules
from envdrift.core.validator import (
    MODEL_ERROR_KEY,
    Validator,
    _reaches,
)
from tests.validator_helpers import _dotenvx_ciphertext, _without_env
from tests.validator_layout_helpers import (
    _CALLS,
    _app_loads,
    _encrypted_payload_result,
    _no_source,
    _raise_error,
)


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
    _without_env(monkeypatch, "TOKENS", "LABEL")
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


class _InfiniteDefaultSettings(BaseSettings):
    model_config = SettingsConfigDict(allow_inf_nan=False)
    value: float = float("inf")


def test_a_default_the_model_forbids_as_infinite_fails_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Under ``allow_inf_nan=False``, the app rejects the default ``float("inf")`` at startup.

    No other option of the model asked for its build, so validate skipped it and passed a
    file the app cannot load (#1160 review).
    """
    _without_env(monkeypatch, "VALUE")
    decrypted = tmp_path / ".env"
    decrypted.write_text("", encoding="utf-8")
    with pytest.raises(ValidationError):
        _InfiniteDefaultSettings(_env_file=decrypted)
    schema = SchemaLoader().extract_metadata(_InfiniteDefaultSettings)

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert result.type_errors == {"value": "Input should be a finite number"}


class _DataFactoryBeforeAPathSettings(BaseSettings):
    label: int = Field(default_factory=lambda data: len(data))
    token: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "token"))


def test_a_factory_that_takes_the_data_needs_no_stand_in_for_a_later_field(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``label``'s factory gets only the fields before its own, so never the encrypted ``token``.

    validate asked a stand-in of every encrypted field, could not give one inside a JSON
    value, and failed a file the app loads (#1190).
    """
    _without_env(monkeypatch, "PAYLOAD", "LABEL")
    assert _app_loads(_DataFactoryBeforeAPathSettings, tmp_path, '{"token": "x"}')

    result = _encrypted_payload_result(_DataFactoryBeforeAPathSettings)

    assert (result.type_errors, result.valid) == ({}, True)


class _DataFactoryAfterAPathSettings(BaseSettings):
    token: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "token"))
    label: int = Field(default_factory=lambda data: len(data))


def test_a_factory_that_takes_the_data_still_needs_a_stand_in_for_an_earlier_field() -> None:
    """Declared after ``token``, ``label``'s factory can read it, and validate cannot stand in.

    The stand-ins are scoped by declaration order, not dropped (#1190): validate still says
    the model's checks could not run on a value they can read.
    """
    result = _encrypted_payload_result(_DataFactoryAfterAPathSettings)

    assert result.valid is False
    assert "cannot stand in for it" in result.type_errors["token"]


def test_a_factory_whose_field_the_file_supplies_needs_no_stand_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``label``'s factory could read ``token``, but the file gives ``LABEL``, so it never runs.

    The app loads the file with ``LABEL=5``. validate still asked ``token`` for a stand-in
    it cannot have inside a JSON value, and failed the file (#1160 review). Without
    ``LABEL``, the factory runs, and validate still says it could not stand in.
    """
    _without_env(monkeypatch, "PAYLOAD", "LABEL")
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text('PAYLOAD={"token": "x"}\nLABEL=5\n', encoding="utf-8")
    assert _DataFactoryAfterAPathSettings(_env_file=decrypted).label == 5  # type: ignore[call-arg]
    schema = SchemaLoader().extract_metadata(_DataFactoryAfterAPathSettings)
    ciphertext = _dotenvx_ciphertext(8)

    supplied = Validator().validate(
        EnvParser().parse_string(f"PAYLOAD={ciphertext}\nLABEL=5\n"), schema, False
    )
    unset = Validator().validate(EnvParser().parse_string(f"PAYLOAD={ciphertext}\n"), schema, False)

    assert (supplied.type_errors, supplied.valid) == ({}, True)
    assert "cannot stand in for it" in unset.type_errors["token"]


def _app_env(service: Path) -> dict[str, str]:
    """The app's environment: the service dir first on its import path, ``ED1160_TOKEN`` unset.

    ``python -c`` adds the working directory to the path only without ``PYTHONSAFEPATH``. An
    inherited ``PYTHONPATH`` follows the service dir: pydantic itself may come from it.
    """
    env = {k: v for k, v in os.environ.items() if k.upper() != "ED1160_TOKEN"}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(service), env.get("PYTHONPATH")]))
    return env


_SIBLING_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings


def make_token():
    from ed1160_sibling import TOKEN

    return TOKEN


class Settings(BaseSettings):
    ED1160_TOKEN: str = Field(default_factory=make_token)
"""


def test_a_factory_that_imports_beside_the_schema_runs_from_the_service_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A ``default_factory`` imports a module beside the schema when it runs.

    The app, started from its own directory, finds it. validate ran the factory from
    another directory, after the service dir had left ``sys.path``, and failed the file
    with ``ModuleNotFoundError`` (#1160 review). The service dir stays on the path only
    while the model is built.
    """
    service = tmp_path / "service"
    service.mkdir()
    (service / "ed1160_sibling.py").write_text('TOKEN = "made"\n', encoding="utf-8")
    (service / "ed1160_settings.py").write_text(_SIBLING_SETTINGS, encoding="utf-8")
    _without_env(monkeypatch, "ED1160_TOKEN")
    monkeypatch.chdir(tmp_path)
    start = "from ed1160_settings import Settings; print(Settings().ED1160_TOKEN)"
    app_env = _app_env(service)
    app = subprocess.run(
        [sys.executable, "-c", start], cwd=service, env=app_env, capture_output=True, text=True
    )
    assert (app.returncode, app.stdout.strip()) == (0, "made"), app.stderr
    loader = SchemaLoader()
    schema = loader.extract_metadata(loader.load("ed1160_settings:Settings", service))

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert (result.type_errors, result.valid) == ({}, True)
    assert str(service.resolve()) not in sys.path
    assert "ed1160_sibling" not in sys.modules


_TOKEN_SETTINGS = """\
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings


def make_token():
    from ed1160_sibling import TOKEN

    return TOKEN


class Settings(BaseSettings):
    ED1160_TOKEN: Literal["made"] = Field(default_factory=make_token)
"""


def _module_from(path: Path, name: str) -> Any:
    """The module ``name`` loaded from ``path``, as an import from another directory gives it."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _CachedSiblingCase(NamedTuple):
    """The token the service's own module makes, the one a module cached from elsewhere makes,
    and whether the app loads the file."""

    own: str
    cached: str
    loads: bool


@pytest.mark.parametrize(
    "case",
    [_CachedSiblingCase("made", "other", True), _CachedSiblingCase("bad", "made", False)],
    ids=["the-services-module-makes-a-valid-token", "the-services-module-makes-a-bad-one"],
)
def test_a_module_cached_from_elsewhere_does_not_stand_in_for_the_services_own(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _CachedSiblingCase
) -> None:
    """The process holds an ``ed1160_sibling`` from another directory when validate runs.

    The app, started from the service directory, imports the service's own. validate's
    factory got the cached one, as an import looks in ``sys.modules`` first: it failed a file
    the app loads, and passed one it cannot (#1160 review). The cached module comes back
    after, whether the build passed or failed.
    """
    service, other = tmp_path / "service", tmp_path / "other"
    service.mkdir()
    other.mkdir()
    (service / "ed1160_sibling.py").write_text(f'TOKEN = "{case.own}"\n', encoding="utf-8")
    (service / "ed1160_settings.py").write_text(_TOKEN_SETTINGS, encoding="utf-8")
    (other / "ed1160_sibling.py").write_text(f'TOKEN = "{case.cached}"\n', encoding="utf-8")
    elsewhere = _module_from(other / "ed1160_sibling.py", "ed1160_sibling")
    monkeypatch.setitem(sys.modules, "ed1160_sibling", elsewhere)
    _without_env(monkeypatch, "ED1160_TOKEN")
    monkeypatch.chdir(tmp_path)
    app_env = _app_env(service)
    start = "from ed1160_settings import Settings; Settings()"
    app = subprocess.run(
        [sys.executable, "-c", start], cwd=service, env=app_env, capture_output=True, text=True
    )
    assert (app.returncode == 0) is case.loads, app.stderr
    assert ("validation error for Settings" in app.stderr) is not case.loads, app.stderr
    loader = SchemaLoader()
    schema = loader.extract_metadata(loader.load("ed1160_settings:Settings", service))

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert result.valid is case.loads, result.type_errors
    assert sys.modules["ed1160_sibling"] is elsewhere
    assert str(service.resolve()) not in sys.path


def test_a_service_dir_that_cannot_be_listed_sets_no_module_aside(tmp_path: Path) -> None:
    """A service dir gone by the time validate runs names no module to set aside: the build
    goes on with the modules the process holds."""
    assert _top_level_modules(tmp_path / "gone") == set()


_REGISTRY_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings

import ed1160_registry

ed1160_registry.DEFAULTS["token"] = "made"


def make_token():
    import ed1160_registry

    return ed1160_registry.DEFAULTS["token"]


class Settings(BaseSettings):
    ED1160_TOKEN: str = Field(default_factory=make_token)
"""


def test_a_factory_reads_the_modules_as_importing_the_schema_left_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The schema fills in a registry module beside it at import, and a factory reads it.

    The app reads the registry its import filled in. validate imported the module anew for
    the build, found it empty, and failed the file with ``KeyError`` (#1160 review). The
    caller's modules are left as they were.
    """
    service = tmp_path / "service"
    service.mkdir()
    (service / "ed1160_registry.py").write_text("DEFAULTS = {}\n", encoding="utf-8")
    (service / "ed1160_settings.py").write_text(_REGISTRY_SETTINGS, encoding="utf-8")
    _without_env(monkeypatch, "ED1160_TOKEN")
    monkeypatch.chdir(tmp_path)
    start = "from ed1160_settings import Settings; print(Settings().ED1160_TOKEN)"
    app = subprocess.run(
        [sys.executable, "-c", start], env=_app_env(service), capture_output=True, text=True
    )
    assert (app.returncode, app.stdout.strip()) == (0, "made"), app.stderr
    loader = SchemaLoader()
    schema = loader.extract_metadata(loader.load("ed1160_settings:Settings", service))
    cached = set(sys.modules)

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert (result.type_errors, result.valid) == ({}, True)
    assert set(sys.modules) == cached


class _NestedDataFactorySettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")

    db: dict[str, str] = Field(default_factory=dict)
    label: str = Field(default_factory=lambda data: str(len(data["db"])))


def test_a_supplied_factory_reads_no_encrypted_nested_variable() -> None:
    """``label``'s factory could read ``db``, but the file gives ``LABEL``, so it never runs.

    The app loads ``DB__A`` with ``LABEL=provided`` without calling it. validate still
    asked ``db``'s encrypted nested variable for a stand-in it cannot have, and failed the
    file (#1160 review). Without ``LABEL``, the factory runs, and validate still says so.
    """
    schema = SchemaLoader().extract_metadata(_NestedDataFactorySettings)
    ciphertext = _dotenvx_ciphertext(8)

    supplied = Validator().validate(
        EnvParser().parse_string(f"DB__A={ciphertext}\nLABEL=provided\n"), schema, False
    )
    unset = Validator().validate(EnvParser().parse_string(f"DB__A={ciphertext}\n"), schema, False)

    assert (supplied.type_errors, supplied.valid) == ({}, True)
    assert "cannot stand in" in unset.type_errors["db"]


class _PathDataFactorySettings(BaseSettings):
    token: str = Field(default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "token"))
    label: str = Field(
        default_factory=lambda data: data["token"], validation_alias=AliasPath("META", "label")
    )


def test_a_factory_whose_path_the_plaintext_reaches_needs_no_stand_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``label`` reads ``META.label``, and ``META={"label": "ready"}`` gives it a value.

    The app never calls its factory. validate counted only a value read whole as given,
    asked the encrypted ``token`` for a stand-in, and failed the file (#1160 review). With
    ``META={}``, the factory runs, and validate still says it cannot stand in.
    """
    _without_env(monkeypatch, "PAYLOAD", "META")
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text('PAYLOAD={"token": "x"}\nMETA={"label": "ready"}\n', encoding="utf-8")
    assert _PathDataFactorySettings(_env_file=decrypted).label == "ready"  # type: ignore[call-arg]
    schema = SchemaLoader().extract_metadata(_PathDataFactorySettings)
    ciphertext = _dotenvx_ciphertext(8)

    reached = Validator().validate(
        EnvParser().parse_string(f'PAYLOAD={ciphertext}\nMETA={{"label": "ready"}}\n'),
        schema,
        False,
    )
    missed = Validator().validate(
        EnvParser().parse_string(f"PAYLOAD={ciphertext}\nMETA={{}}\n"), schema, False
    )

    assert (reached.type_errors, reached.valid) == ({}, True)
    assert "cannot stand in" in missed.type_errors["token"]


@pytest.mark.parametrize(
    ("value", "tail"),
    [
        ({"a": [1, {"b": None}]}, ("a", -1, "b")),
        ({"a": [1]}, ("a", 1)),
        ({"a": [1]}, ("a", -2)),
        ({"a": "x"}, ("a", "b")),
        ({"a": {"0": 1}}, ("a", 0)),
        ([["x"]], (0, 0)),
    ],
)
def test_a_plaintext_path_reaches_a_value_where_pydantic_finds_one(value: Any, tail: tuple) -> None:
    """``_reaches`` says a field's ``AliasPath`` finds a value where pydantic's own lookup
    does, null included, and misses where it misses (#1160 review)."""
    missing = object()
    reader = create_model(
        "Reader", x=(Any, Field(default=missing, validation_alias=AliasPath("V", *tail)))
    )

    found = reader.model_validate({"V": value}).model_dump()["x"] is not missing

    assert _reaches(value, tail) is found


def test_a_schema_loaded_without_a_service_dir_keeps_no_modules() -> None:
    """``SchemaLoader.load`` with no ``--service-dir`` has no modules of one to keep."""
    assert _service_modules(None) == {}


_OWN_TOKEN_SETTINGS = """\
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings

TOKEN = "{token}"


class Settings(BaseSettings):
    ED1160_TOKEN: Literal["made"] = Field(default_factory=lambda: TOKEN)
"""


@pytest.mark.parametrize(("token", "loads"), [("made", True), ("bad", False)])
def test_the_callers_own_schema_module_survives_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, token: str, loads: bool
) -> None:
    """The caller holds its own instance of the service's schema module when validate runs.

    validate put the instance its load had imported in its place for the build, and never
    put the caller's back: the caller was left with another module object (#1160 review).
    It is the caller's own again after validation, whether the build passed or failed.
    """
    service = tmp_path / "service"
    service.mkdir()
    schema_file = service / "ed1160_settings.py"
    schema_file.write_text(_OWN_TOKEN_SETTINGS.format(token=token), encoding="utf-8")
    original = _module_from(schema_file, "ed1160_settings")
    monkeypatch.setitem(sys.modules, "ed1160_settings", original)
    _without_env(monkeypatch, "ED1160_TOKEN")
    loader = SchemaLoader()
    schema = loader.extract_metadata(loader.load("ed1160_settings:Settings", service))

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert result.valid is loads, result.type_errors
    assert sys.modules["ed1160_settings"] is original


_PLAIN_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    ED1160_TOKEN: str = Field(default_factory=lambda: "made")
"""


def test_validate_keeps_no_schema_class_alive_once_its_caller_drops_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A class loaded from a ``--service-dir`` and validated, then dropped by its caller.

    The record of its service dir held the modules its import ran, the schema module among
    them, which holds the class: the weak key never died, and each class loaded stayed in
    memory (#1160 review). Kept on the class, they are freed with it, and the class's fields
    and construction are as without them.
    """
    service = tmp_path / "service"
    service.mkdir()
    (service / "ed1160_settings.py").write_text(_PLAIN_SETTINGS, encoding="utf-8")
    _without_env(monkeypatch, "ED1160_TOKEN")

    def validated() -> tuple[weakref.ref[Any], weakref.ref[Any]]:
        loader = SchemaLoader()
        settings_cls = loader.load("ed1160_settings:Settings", service)
        schema = loader.extract_metadata(settings_cls)
        result = Validator().validate(EnvParser().parse_string(""), schema, False)
        assert (result.type_errors, result.valid) == ({}, True)
        assert (list(settings_cls.model_fields), settings_cls.__private_attributes__) == (
            ["ED1160_TOKEN"],
            {},
        )
        assert settings_cls().ED1160_TOKEN == "made"  # type: ignore[attr-defined]
        return weakref.ref(settings_cls), weakref.ref(schema.service_modules["ed1160_settings"])

    held_class, held_module = validated()
    gc.collect()

    assert (held_class(), held_module()) == (None, None)


class _NestedDictLabelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")

    db: dict[str, str] = Field(default_factory=dict)
    label: dict[str, str] = Field(default_factory=lambda data: {"n": str(len(data["db"]))})


def test_a_factory_whose_field_nested_variables_supply_reads_no_stand_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``LABEL__X=ready`` gives ``label`` its value, so its data factory never runs.

    The app loads the file with an encrypted ``DB__A``. validate knew the fields the file
    supplies only before the nested pass, so ``label`` was not yet one, and it failed the
    file on ``db``'s nested stand-in (#1160 review). Without ``LABEL``, it still does.
    """
    _without_env(monkeypatch, "DB", "LABEL")
    decrypted = tmp_path / ".env.decrypted"
    decrypted.write_text("DB__A=x\nLABEL__X=ready\n", encoding="utf-8")
    assert _NestedDictLabelSettings(_env_file=decrypted).label == {"x": "ready"}  # type: ignore[call-arg]
    schema = SchemaLoader().extract_metadata(_NestedDictLabelSettings)
    ciphertext = _dotenvx_ciphertext(8)

    nested = Validator().validate(
        EnvParser().parse_string(f"DB__A={ciphertext}\nLABEL__X=ready\n"), schema, False
    )
    unset = Validator().validate(EnvParser().parse_string(f"DB__A={ciphertext}\n"), schema, False)

    assert (nested.type_errors, nested.valid) == ({}, True)
    assert "cannot stand in" in unset.type_errors["db"]


_REGISTRY_BY_NAME_SETTINGS = """\
from pydantic import Field
from pydantic_settings import BaseSettings

from ed1160_registry import DEFAULTS

DEFAULTS["token"] = "made"


def make_token():
    import ed1160_registry

    return ed1160_registry.DEFAULTS["token"]


class Settings(BaseSettings):
    ED1160_TOKEN: str = Field(default_factory=make_token)
"""


def test_a_registry_the_schema_reaches_by_name_only_outlives_a_collection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The schema imports ``DEFAULTS`` from a registry module and fills it in at import.

    The class holds ``DEFAULTS``, not the module. Held weakly, the module died at a
    collection between load and validate: the factory imported it anew, found the
    registration gone, and failed the file with ``KeyError``, which the app loads (#1160
    review).
    """
    service = tmp_path / "service"
    service.mkdir()
    (service / "ed1160_registry.py").write_text("DEFAULTS = {}\n", encoding="utf-8")
    (service / "ed1160_settings.py").write_text(_REGISTRY_BY_NAME_SETTINGS, encoding="utf-8")
    _without_env(monkeypatch, "ED1160_TOKEN")
    monkeypatch.chdir(tmp_path)
    start = "from ed1160_settings import Settings; print(Settings().ED1160_TOKEN)"
    app = subprocess.run(
        [sys.executable, "-c", start], env=_app_env(service), capture_output=True, text=True
    )
    assert (app.returncode, app.stdout.strip()) == (0, "made"), app.stderr
    loader = SchemaLoader()
    settings_cls = loader.load("ed1160_settings:Settings", service)
    gc.collect()
    schema = loader.extract_metadata(settings_cls)

    result = Validator().validate(EnvParser().parse_string(""), schema, False)

    assert (result.type_errors, result.valid) == ({}, True)

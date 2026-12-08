"""validate runs a ``default_factory`` where the app runs it, and nowhere else (#1098 review).

The app calls a field's factory at startup when the file leaves the field unset. A plain
``str`` field with no other check left the model unbuilt, so a factory that raised passed a
file the app cannot load. An encrypted value does not leave its field unset: the app reads
the plaintext and never calls the factory, so validate must not run it either.
"""

from __future__ import annotations

from pathlib import Path
from typing import NoReturn

import pytest
from pydantic import BaseModel, Field, create_model
from pydantic_settings import BaseSettings, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import MODEL_ERROR_KEY, Validator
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

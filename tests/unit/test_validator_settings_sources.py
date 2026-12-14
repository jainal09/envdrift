"""validate judges the file alone, as the env source of the app hands it over (#1139).

The constraint pass used to build the model through ``BaseSettings.__init__`` with the
file's values as init kwargs. There ``InitSettingsSource`` remapped the keys, and
``_settings_restore_init_kwarg_names`` picked one with ``next(iter(set))``, so when two
fields shared an alias the verdict depended on Python's hash seed. ``__init__`` also read
the process environment and the model's own ``env_file``, so the verdict depended on the
machine that ran ``validate``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, ClassVar

import pytest
from pydantic import AliasChoices, BaseModel, Field, model_validator
from pydantic_settings import BaseSettings, EnvSettingsSource, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import MODEL_ERROR_KEY, ValidationResult, Validator
from tests.validator_helpers import _without_env

_SEEDS = range(12)

# Both shapes share the name ``DB_URL``: an ``AliasChoices`` field lists it second, and
# another field reads it as its alias. The app gives ``DB_URL`` to the second field.
_SHARED_ALIAS_SCRIPT = textwrap.dedent(
    """
    import json, sys, tempfile
    from pathlib import Path
    from pydantic import AliasChoices, Field, model_validator
    from pydantic_settings import BaseSettings
    from envdrift.core.parser import EnvParser
    from envdrift.core.schema import SchemaLoader
    from envdrift.core.validator import Validator

    class FalsePass(BaseSettings):
        database_url: str = Field(validation_alias=AliasChoices("DATABASE_URL", "DB_URL"))
        legacy_port: int = Field(default=5432, alias="DB_URL", ge=1024)

        @model_validator(mode="after")
        def noop(self):
            return self

    class FalseFail(BaseSettings):
        database_url: str = Field(validation_alias=AliasChoices("DATABASE_URL", "DB_URL"))
        legacy_url: str = Field(alias="DB_URL")
        port: int = Field(default=8080, ge=1)

    def verdicts(cls, text):
        path = Path(tempfile.mkdtemp()) / ".env"
        path.write_text(text, encoding="utf-8")
        schema = SchemaLoader().extract_metadata(cls)
        valid = Validator().validate(EnvParser().parse(path), schema, check_encryption=False).valid
        try:
            cls(_env_file=str(path))
            app = True
        except Exception:
            app = False
        return [valid, app]

    json.dump(
        {
            "false_pass": verdicts(FalsePass, "DATABASE_URL=pg://new\\nDB_URL=80\\n"),
            "false_fail": verdicts(FalseFail, "DATABASE_URL=pg://new\\nDB_URL=pg://old\\n"),
        },
        sys.stdout,
    )
    """
)


def _child_env(seed: int) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in {"DATABASE_URL", "DB_URL", "PORT", "FORCE_COLOR"}
    }
    env["PYTHONHASHSEED"] = str(seed)
    return env


def _validate(settings_cls: type[BaseSettings], text: str) -> ValidationResult:
    schema = SchemaLoader().extract_metadata(settings_cls)
    return Validator().validate(EnvParser().parse_string(text), schema, check_encryption=False)


def test_shared_alias_verdict_does_not_depend_on_the_hash_seed() -> None:
    """Under every seed, validate agrees with the app on both shared-alias shapes (#1139)."""
    children = {
        seed: subprocess.Popen(
            [sys.executable, "-c", _SHARED_ALIAS_SCRIPT],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_child_env(seed),
        )
        for seed in _SEEDS
    }
    seen: dict[int, dict[str, list[bool]]] = {}
    for seed, child in children.items():
        out, err = child.communicate(timeout=120)
        assert child.returncode == 0, err
        seen[seed] = json.loads(out)

    for seed, verdicts in seen.items():
        # [envdrift valid, app loads]: the app rejects DB_URL=80 and loads the other file.
        assert verdicts["false_pass"] == [False, False], (seed, verdicts)
        assert verdicts["false_fail"] == [True, True], (seed, verdicts)


class _Port(BaseModel):
    port: int


class _SharedKeySettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", populate_by_name=True)
    db: _Port = Field(validation_alias=AliasChoices("DB", "SHARED"))
    shared_val: int = Field(alias="SHARED", ge=10)


@pytest.mark.parametrize(
    ("shared", "expected_valid"),
    [("12", True), ("5", False)],
)
def test_alias_choice_shared_with_another_field_keeps_its_own_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, shared: str, expected_valid: bool
) -> None:
    """``SHARED`` reaches ``shared_val`` only; ``DB`` and ``DB__PORT`` build ``db``."""
    text = f'DB={{"port":1}}\nDB__PORT=2\nSHARED={shared}\n'
    env_file = tmp_path / ".env"
    env_file.write_text(text, encoding="utf-8")
    _without_env(monkeypatch, "DB", "DB__PORT", "SHARED")

    try:
        _SharedKeySettings(_env_file=str(env_file))
        app_loads = True
    except Exception:
        app_loads = False
    result = _validate(_SharedKeySettings, text)

    assert app_loads is expected_valid
    assert result.valid is expected_valid, result.type_errors
    if not expected_valid:
        assert "shared_val" in result.type_errors
        assert "db" not in result.type_errors


class _PortSettings(BaseSettings):
    PORT: int = Field(default=8080, ge=1)
    HOST: str = "localhost"


class _ProdNeedsTokenSettings(BaseSettings):
    MODE: str = "dev"
    TOKEN: str = ""

    @model_validator(mode="after")
    def _token_in_prod(self) -> _ProdNeedsTokenSettings:
        if self.MODE == "prod" and not self.TOKEN:
            raise ValueError("TOKEN is required in prod")
        return self


def test_process_environment_does_not_fail_a_valid_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """An exported ``PORT=0`` is not part of the file, which does not set ``PORT``."""
    monkeypatch.setenv("PORT", "0")

    result = _validate(_PortSettings, "HOST=example.com\n")

    assert result.valid is True, result.type_errors


def test_process_environment_does_not_pass_an_invalid_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An exported ``TOKEN`` does not satisfy a check the file alone fails."""
    _without_env(monkeypatch, "MODE", "TOKEN")
    without = _validate(_ProdNeedsTokenSettings, "MODE=prod\n")
    monkeypatch.setenv("TOKEN", "from-the-shell")

    with_token = _validate(_ProdNeedsTokenSettings, "MODE=prod\n")

    assert without.valid is False
    assert with_token.valid is False
    assert with_token.type_errors == without.type_errors


def test_model_env_file_is_not_read_into_the_validated_file(tmp_path: Path) -> None:
    """The model's own ``env_file`` is another file: validate judges only the one it is given."""
    other = tmp_path / "other.env"
    other.write_text("PORT=0\n", encoding="utf-8")

    class EnvFileSettings(BaseSettings):
        model_config = SettingsConfigDict(env_file=str(other))
        PORT: int = Field(default=8080, ge=1)
        HOST: str = "localhost"

    result = _validate(EnvFileSettings, "HOST=example.com\n")

    assert result.valid is True, result.type_errors


class _Db(BaseModel):
    host: str
    port: int = Field(ge=1)


class _PartialUpdateSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", nested_model_default_partial_update=True
    )
    db: _Db = _Db(host="db.internal", port=5432)


@pytest.mark.parametrize(("port", "expected_valid"), [("6543", True), ("0", False)])
def test_nested_default_partial_update_still_merges_the_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, port: str, expected_valid: bool
) -> None:
    """``DB__PORT`` alone updates the default ``db``, as the app does, and is still checked."""
    text = f"DB__PORT={port}\n"
    env_file = tmp_path / ".env"
    env_file.write_text(text, encoding="utf-8")
    _without_env(monkeypatch, "DB", "DB__PORT", "DB__HOST")

    try:
        _PartialUpdateSettings(_env_file=str(env_file))
        app_loads = True
    except Exception:
        app_loads = False
    result = _validate(_PartialUpdateSettings, text)

    assert app_loads is expected_valid
    assert result.valid is expected_valid, result.type_errors


class _FixedInitSettings(BaseSettings):
    port: int = Field(default=1, ge=1)

    def __init__(self, port: int | None = None, _env_file: str | None = None) -> None:
        if port is None:
            super().__init__(_env_file=_env_file)
        else:
            super().__init__(_env_file=_env_file, port=port)


class _KwargsInitSettings(BaseSettings):
    port: int = Field(default=1, ge=1)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)


def test_model_with_its_own_kwargs_constructor_is_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A constructor that passes ``**kwargs`` on is built from the file alone and checked."""
    _without_env(monkeypatch, "PORT")
    env_file = tmp_path / ".env"
    env_file.write_text("PORT=0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="greater than or equal to 1"):
        _KwargsInitSettings(_env_file=str(env_file))

    result = _validate(_KwargsInitSettings, "PORT=0\n")

    assert result.valid is False
    assert "port" in result.type_errors


class _FixedInitProdSettings(BaseSettings):
    mode: str = "dev"
    token: str = ""

    def __init__(self, mode: str = "dev", token: str | None = None) -> None:
        if token is None:
            super().__init__(mode=mode)
        else:
            super().__init__(mode=mode, token=token)

    @model_validator(mode="after")
    def _token_in_prod(self) -> _FixedInitProdSettings:
        if self.mode == "prod" and not self.token:
            raise ValueError("token is required in prod")
        return self


class _DroppingInitSettings(BaseSettings):
    port: int = Field(default=1, ge=1)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__()  # ignores the kwargs, so it builds from the process env and env_file


class _RequiredArgInitSettings(BaseSettings):
    port: int = Field(ge=1)

    def __init__(self, port: int, **kwargs: Any) -> None:
        super().__init__(port=port, **kwargs)


def _recorded_name(source: Any) -> str:
    """The name pydantic-settings records a source under: its ``__name__``, else its class's."""
    return getattr(source, "__name__", type(source).__name__)


class _AddedSourceSettings(_FixedInitProdSettings):
    """Reads the file's source, and the process environment it appends to the sources."""

    added_source: ClassVar[type[EnvSettingsSource]] = EnvSettingsSource

    def __init__(self, **kwargs: Any) -> None:
        build = kwargs.get("_build_sources")
        if build is not None:
            sources, init_kwargs = build
            added = self.added_source(type(self))
            kwargs["_build_sources"] = (self._arrange(tuple(sources), added), init_kwargs)
        BaseSettings.__init__(self, **kwargs)

    @staticmethod
    def _arrange(sources: tuple[Any, ...], added: Any) -> tuple[Any, ...]:
        return (*sources, added)


class _NamedAsTheLastSettings(_AddedSourceSettings):
    """Appends the process environment under the name the last source is recorded by."""

    @staticmethod
    def _arrange(sources: tuple[Any, ...], added: Any) -> tuple[Any, ...]:
        vars(added)["__name__"] = _recorded_name(sources[-1])
        return (*sources, added)


class _NamedAsTheFirstBeforeItSettings(_AddedSourceSettings):
    """Puts the process environment first, under the name the first source is recorded by."""

    @staticmethod
    def _arrange(sources: tuple[Any, ...], added: Any) -> tuple[Any, ...]:
        vars(added)["__name__"] = _recorded_name(sources[0])
        return (added, *sources)


class _NamedAsTheLastBeforeItSettings(_AddedSourceSettings):
    """Puts the process environment before the last source, under that source's name."""

    @staticmethod
    def _arrange(sources: tuple[Any, ...], added: Any) -> tuple[Any, ...]:
        vars(added)["__name__"] = _recorded_name(sources[-1])
        return (*sources[:-1], added, sources[-1])


class _RerunSourcesSettings(_FixedInitProdSettings):
    """Builds itself with the process environment added, then runs the given sources alone."""

    def __init__(self, **kwargs: Any) -> None:
        sources, init_kwargs = kwargs["_build_sources"]
        added = (*sources, EnvSettingsSource(type(self)))
        BaseSettings.__init__(self, _build_sources=(added, init_kwargs))
        type(self)._settings_build_values(tuple(sources), init_kwargs)  # a file-only preview


class _EnvAsDefaultSource(EnvSettingsSource):
    """The process environment, under the class name of the default source envdrift passes."""


class _EnvAsFileSource(EnvSettingsSource):
    """The process environment, under the class name of envdrift's file source."""


# pydantic-settings records each source it runs under its class name.
_EnvAsDefaultSource.__name__ = "DefaultSettingsSource"
_EnvAsFileSource.__name__ = "_FileValuesSource"


class _AddedAsDefaultSourceSettings(_AddedSourceSettings):
    added_source = _EnvAsDefaultSource


class _AddedAsFileSourceSettings(_AddedSourceSettings):
    added_source = _EnvAsFileSource


@pytest.mark.parametrize(
    ("settings_cls", "text"),
    [
        (_FixedInitSettings, "PORT=0\n"),
        (_FixedInitSettings, "PORT=5\n"),
        # Through the init kwargs the exported TOKEN reached the model and passed this file.
        (_FixedInitProdSettings, "MODE=prod\n"),
        # It drops the sources it is given: the model never saw PORT=0, and validate passed.
        (_DroppingInitSettings, "PORT=0\n"),
        # It takes **kwargs but needs port as an argument, so it raised TypeError before any
        # check ran: validate passed PORT=0 with only a warning.
        (_RequiredArgInitSettings, "PORT=0\n"),
        # It reads the file's source, and the process environment, whose TOKEN passed it.
        (_AddedSourceSettings, "MODE=prod\n"),
        # The source it adds has the name of one of envdrift's, and took that one's place in
        # the record of the sources a build ran: the exported TOKEN passed the file.
        (_AddedAsDefaultSourceSettings, "MODE=prod\n"),
        (_AddedAsFileSourceSettings, "MODE=prod\n"),
        # So it did under a name copied from one of the sources it is given: after the last,
        # before the first, or between them.
        (_NamedAsTheLastSettings, "MODE=prod\n"),
        (_NamedAsTheFirstBeforeItSettings, "MODE=prod\n"),
        (_NamedAsTheLastBeforeItSettings, "MODE=prod\n"),
        # The second run of envdrift's sources, on their own, left the record envdrift read.
        (_RerunSourcesSettings, "MODE=prod\n"),
    ],
)
def test_constructor_that_cannot_take_the_file_alone_fails_closed(
    monkeypatch: pytest.MonkeyPatch, settings_cls: type[BaseSettings], text: str
) -> None:
    """A fixed ``__init__`` can take the file's values only as init kwargs.

    There pydantic-settings also reads the process environment and the model's own
    ``env_file``, so the verdict would not be the file's: validate says the model's checks
    could not judge it, as it does for an ``__init__`` that drops the sources it is given.
    A fixed signature raised ``TypeError`` on ``_build_sources`` before any check ran, and
    validate once reported a pass for ``PORT=0``.
    """
    _without_env(monkeypatch, "PORT", "MODE", "TOKEN")
    monkeypatch.setenv("TOKEN", "from-the-shell")

    result = _validate(settings_cls, text)

    assert result.valid is False
    assert "could not judge this file" in result.type_errors[MODEL_ERROR_KEY]


class _PreviewSettings(BaseSettings):
    mode: str = "dev"
    token: str = ""

    def __init__(self, **values: Any) -> None:
        build = values.pop("_build_sources", None)
        if build is None:
            super().__init__(**values)
            return
        sources, init_kwargs = build
        preview = type(self)._settings_build_values(tuple(sources), init_kwargs)
        super().__init__(**preview)  # fresh sources: the process environment too

    @model_validator(mode="after")
    def _token_in_prod(self) -> _PreviewSettings:
        if self.mode == "prod" and not self.token:
            raise ValueError("token is required in prod")
        return self


def test_constructor_that_builds_from_fresh_sources_fails_without_a_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A constructor that runs the sources it is given, then builds from fresh ones, fails.

    Without ``TOKEN`` in the shell, the model's own check rejects the file either way.
    """
    _without_env(monkeypatch, "MODE", "TOKEN")

    result = _validate(_PreviewSettings, "MODE=prod\n")

    assert result.valid is False
    assert set(result.type_errors) == {MODEL_ERROR_KEY}


@pytest.mark.xfail(
    strict=False,
    raises=AssertionError,
    reason="a constructor that builds from fresh sources passes the audit (a known limit)",
)
def test_constructor_that_builds_from_fresh_sources_ignores_an_exported_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An exported ``TOKEN`` does not pass a file without one through a fresh build.

    The fresh build reads the process environment (#1146). Only that false pass fails an
    assertion; any other verdict, or an exception, fails the test outright.
    """
    _without_env(monkeypatch, "MODE", "TOKEN")
    monkeypatch.setenv("TOKEN", "from-the-shell")

    result = _validate(_PreviewSettings, "MODE=prod\n")

    if set(result.type_errors) - {MODEL_ERROR_KEY}:
        pytest.fail(f"an unexpected verdict, not #1146: {result.type_errors}")
    assert result.valid is False


class _NestedDbSettings(BaseSettings):
    port: int = 1
    token: str = ""

    @model_validator(mode="after")
    def _zero_needs_token(self) -> _NestedDbSettings:
        if self.port == 0 and not self.token:
            raise ValueError("port 0 needs a token")
        return self


class _HoldsNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _NestedDbSettings


_NEEDS_TOKEN = {"db": "Value error, port 0 needs a token"}


@pytest.mark.parametrize("text", ["DB__PORT=0\n", 'DB={"port":0}\n'])
def test_nested_settings_class_fails_without_a_token(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    """Without ``TOKEN`` in the shell, the nested settings class's own check rejects the file."""
    _without_env(monkeypatch, "PORT", "TOKEN", "DB")

    result = _validate(_HoldsNestedSettings, text)

    assert result.valid is False
    assert result.type_errors == _NEEDS_TOKEN


@pytest.mark.xfail(
    strict=False,
    raises=AssertionError,
    reason="a nested settings class builds itself from the process environment (a known limit)",
)
@pytest.mark.parametrize("text", ["DB__PORT=0\n", 'DB={"port":0}\n'])
def test_nested_settings_class_ignores_an_exported_token(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    """An exported ``TOKEN`` does not decide the verdict on a nested settings class.

    Only the known false pass (#1145) fails an assertion; any other verdict, or an
    exception, fails the test outright.
    """
    _without_env(monkeypatch, "PORT", "TOKEN", "DB")
    monkeypatch.setenv("TOKEN", "from-the-shell")

    result = _validate(_HoldsNestedSettings, text)

    if result.type_errors and result.type_errors != _NEEDS_TOKEN:
        pytest.fail(f"an unexpected verdict, not #1145: {result.type_errors}")
    assert result.type_errors == _NEEDS_TOKEN

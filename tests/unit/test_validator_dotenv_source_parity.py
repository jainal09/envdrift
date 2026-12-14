"""validate reads the file the way the app's dotenv source does (#1129 review).

Three false passes: a fallback fed a field a nested input another field consumes, a
repeated key was ordered by its last line instead of its first, and two fields that
write one input key were written in the wrong order.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple, TypeVar, Union

import pytest
from annotated_types import Len, MaxLen, MinLen
from pydantic import (
    AliasChoices,
    AliasPath,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    Json,
    Tag,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic._internal._fields import PydanticMetadata
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError
from typing_extensions import TypeAliasType

from envdrift.core.diff import DiffEngine
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import MODEL_ERROR_KEY, ValidationResult, Validator
from tests.validator_helpers import _dotenvx_ciphertext, _without_env
from tests.validator_layout_helpers import _app_loads as _app_loads_payload
from tests.validator_layout_helpers import _raise_error


def _app_loads(settings_cls: type[BaseSettings], tmp_path: Path, text: str) -> bool:
    """Whether the app starts on ``text``; only its own startup errors count as a refusal."""
    env_file = tmp_path / ".env.app"
    env_file.write_text(text, encoding="utf-8")
    try:
        settings_cls(_env_file=str(env_file))
    # Python 3.11's json.loads raises RecursionError where 3.14's parses: the app fails to start.
    except (ValidationError, SettingsError, RecursionError):
        return False
    return True


def _validate(settings_cls: type[BaseSettings], text: str) -> ValidationResult:
    """Validate ``text`` parsed as ``envdrift validate`` parses a file: keys like ``DB__+1`` too."""
    schema = SchemaLoader().extract_metadata(settings_cls)
    env = EnvParser().parse_string(text, lenient=True)
    return Validator().validate(env, schema, check_encryption=False)


class _NestedFallbackSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: dict[str, int]
    port: int = Field(alias="db__port")


class _NoDelimiterFallbackSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", extra="ignore")
    db: dict[str, int] = {}
    port: int = Field(alias="db__port")


class _UpperDelimiterSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="_X_", extra="ignore")
    db: dict[str, int] = {}
    port: int = Field(alias="db_x_port")


@pytest.mark.parametrize(
    ("settings_cls", "text", "expected_valid"),
    [
        # The names are folded but not the delimiter, so ``app_db_x_port`` is not nested
        # under ``_X_``: the prefix-stripped fallback feeds ``port``.
        (_UpperDelimiterSettings, "APP_DB_X_PORT=42\n", True),
        # ``db`` consumes APP_DB__PORT, so nothing feeds ``port``.
        (_NestedFallbackSettings, "APP_DB__PORT=42\n", False),
        (_NestedFallbackSettings, "APP_DB__PORT=42\ndb__port=42\n", True),
        # Without a delimiter ``db`` claims no prefixed name: the prefix-stripped
        # fallback ``db__port`` feeds ``port``.
        (_NoDelimiterFallbackSettings, "APP_DB__PORT=42\n", True),
    ],
)
def test_nested_input_of_a_complex_field_feeds_no_fallback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    text: str,
    expected_valid: bool,
) -> None:
    _without_env(
        monkeypatch, "APP_DB", "APP_DB__PORT", "DB__PORT", "DB", "APP_DB_X_PORT", "DB_X_PORT"
    )

    assert _app_loads(settings_cls, tmp_path, text) is expected_valid
    result = _validate(settings_cls, text)
    assert result.valid is expected_valid, (result.missing_required, result.type_errors)


class _PrefixedForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", extra="forbid")
    port: int = 1


class _UpperPrefixedForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", extra="forbid")
    PORT: int = 1


class _CaseSensitivePrefixedForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", case_sensitive=True, extra="forbid")
    port: int = 1


class _PrefixedAliasForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", extra="forbid")
    api_key: str = Field(alias="TOKEN")


class _AliasForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="forbid")
    api_key: str = Field(alias="TOKEN")


@pytest.mark.parametrize(
    ("settings_cls", "text", "extra"),
    [
        (_PrefixedForbidSettings, "PORT=5\n", set()),
        (_PrefixedForbidSettings, "Port=5\nAPP_PORT=7\n", set()),
        (_CaseSensitivePrefixedForbidSettings, "port=5\n", set()),
        # A field's name, not a name it binds: ``api_key`` reads ``TOKEN``.
        (_PrefixedAliasForbidSettings, "TOKEN=t\napi_key=k\n", set()),
        # Folded, the name is ``port``, which is no field's name as declared.
        (_UpperPrefixedForbidSettings, "PORT=5\n", {"PORT"}),
        (_CaseSensitivePrefixedForbidSettings, "PORT=5\n", {"PORT"}),
        # Without an env_prefix, no name is skipped.
        (_AliasForbidSettings, "TOKEN=t\napi_key=k\n", {"api_key"}),
    ],
)
def test_a_field_name_under_an_env_prefix_is_no_extra(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    text: str,
    extra: set[str],
) -> None:
    """With an ``env_prefix``, the dotenv source skips a name that is a field's name (#1134).

    It passes a .env name through as an extra only when the name, folded unless the model
    is case-sensitive, is no field's name as declared. ``PORT=5`` for ``port`` under
    ``env_prefix="APP_"`` is skipped, and the app loads the file under ``extra="forbid"``:
    validate failed it, reporting ``PORT`` as an extra.
    """
    _without_env(monkeypatch, "PORT", "APP_PORT", "TOKEN", "API_KEY", "APP_API_KEY")
    expected_valid = not extra

    assert _app_loads(settings_cls, tmp_path, text) is expected_valid
    result = _validate(settings_cls, text)
    assert (result.valid, result.extra_vars) == (expected_valid, extra), result.type_errors


class _OnlyExistingForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="forbid", dotenv_filtering="only_existing")
    port: int = 1


class _MatchPrefixForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APP_", extra="forbid", dotenv_filtering="match_prefix"
    )
    port: int = 1


class _CaseSensitiveMatchPrefixForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APP_", case_sensitive=True, extra="forbid", dotenv_filtering="match_prefix"
    )
    port: int = 1


@pytest.mark.parametrize(
    ("settings_cls", "text", "extra", "dropped"),
    [
        # only_existing: the source passes on the fields' own values and no other name.
        (_OnlyExistingForbidSettings, "UNKNOWN=1\nPORT=5\n", set(), ["UNKNOWN"]),
        (_OnlyExistingForbidSettings, "ZED=1\nALPHA=1\n", set(), ["ALPHA", "ZED"]),
        # match_prefix: it passes on a name that starts with the env_prefix, and drops the rest.
        (_MatchPrefixForbidSettings, "UNKNOWN=1\nAPP_PORT=5\n", set(), ["UNKNOWN"]),
        (_MatchPrefixForbidSettings, "APP_OTHER=1\nAPP_PORT=5\n", {"APP_OTHER"}, []),
        (_MatchPrefixForbidSettings, "app_other=1\nUNKNOWN=1\n", {"app_other"}, ["UNKNOWN"]),
        # The prefix is matched in the model's case policy.
        (_CaseSensitiveMatchPrefixForbidSettings, "app_other=1\n", set(), ["app_other"]),
        (_CaseSensitiveMatchPrefixForbidSettings, "APP_OTHER=1\n", {"APP_OTHER"}, []),
        # Without the option, the source passes every name on.
        (_PrefixedForbidSettings, "UNKNOWN=1\nAPP_PORT=5\n", {"UNKNOWN"}, []),
    ],
)
def test_a_name_dotenv_filtering_drops_is_no_extra(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    text: str,
    extra: set[str],
    dropped: list[str],
) -> None:
    """``dotenv_filtering`` says which undeclared names the dotenv source passes on (#1166).

    validate did not read it, counted every undeclared name as an extra, and under
    ``extra="forbid"`` failed a file the app loads. A name the source drops is a warning, as
    one the model ignores is under ``extra="ignore"``; one it passes on still fails the file.
    """
    _without_env(monkeypatch, "PORT", "APP_PORT", "APP_OTHER", "UNKNOWN", "ALPHA", "ZED")
    expected_valid = not extra

    assert _app_loads(settings_cls, tmp_path, text) is expected_valid
    result = _validate(settings_cls, text)
    assert (result.valid, result.extra_vars) == (expected_valid, extra), result.type_errors
    assert result.warnings == [f"Extra variable '{name}' not in schema" for name in dropped]


class _AliasUnderAllSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target="all", extra="ignore")
    api_key: str = Field(alias="token")


class _AliasUnderAllOnlyExistingSettings(_AliasUnderAllSettings):
    model_config = SettingsConfigDict(dotenv_filtering="only_existing")


class _AliasUnderAllMatchPrefixSettings(_AliasUnderAllSettings):
    model_config = SettingsConfigDict(dotenv_filtering="match_prefix")


@pytest.mark.parametrize(
    ("settings_cls", "text", "expected_valid"),
    [
        # Without the option the source passes ``token`` on as an extra, and the alias reads it.
        (_AliasUnderAllSettings, "token=x\n", True),
        # Either filter drops the unprefixed name, so the required field is missing.
        (_AliasUnderAllOnlyExistingSettings, "token=x\n", False),
        (_AliasUnderAllMatchPrefixSettings, "token=x\n", False),
        # The field's own prefixed name is read under both.
        (_AliasUnderAllOnlyExistingSettings, "APP_token=x\n", True),
        (_AliasUnderAllMatchPrefixSettings, "APP_token=x\n", True),
    ],
)
def test_a_name_dotenv_filtering_drops_gives_no_field_its_value(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    text: str,
    expected_valid: bool,
) -> None:
    """A name the source drops is not passed on as an extra an alias then reads (#1166).

    Without ``dotenv_filtering`` the source passes an undeclared ``token`` on, and the
    field's alias reads it. validate kept counting that under either filter, and passed a
    file the app stops on for its missing field.
    """
    _without_env(monkeypatch, "token", "APP_token", "TOKEN", "APP_TOKEN")

    assert _app_loads(settings_cls, tmp_path, text) is expected_valid
    result = _validate(settings_cls, text)
    assert result.valid is expected_valid, (result.missing_required, result.type_errors)


class _MatchPrefixIgnoreEmptyForbidSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APP_", env_ignore_empty=True, extra="forbid", dotenv_filtering="match_prefix"
    )
    port: int = 1


@pytest.mark.parametrize(
    ("settings_cls", "text", "extra"),
    [
        (_MatchPrefixForbidSettings, "APP_OTHER=\nAPP_PORT=5\n", {"APP_OTHER"}),
        # Without the prefix the name is dropped, empty or not.
        (_MatchPrefixForbidSettings, "UNKNOWN=\nAPP_PORT=5\n", set()),
        # env_ignore_empty drops an empty value before the source filters the names.
        (_MatchPrefixIgnoreEmptyForbidSettings, "APP_OTHER=\nAPP_PORT=5\n", set()),
        # Without the option, the source skips an empty value.
        (_PrefixedForbidSettings, "APP_OTHER=\nAPP_PORT=5\n", set()),
    ],
)
def test_match_prefix_passes_on_a_prefixed_name_with_an_empty_value(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    text: str,
    extra: set[str],
) -> None:
    """Under ``dotenv_filtering="match_prefix"`` an empty prefixed name is an extra too.

    The dotenv source otherwise skips an undeclared name with an empty value, and validate
    skipped it under ``match_prefix`` as well: ``APP_OTHER=`` passed a file that
    ``extra="forbid"`` stops the app on.
    """
    _without_env(monkeypatch, "PORT", "APP_PORT", "APP_OTHER", "UNKNOWN")
    expected_valid = not extra

    assert _app_loads(settings_cls, tmp_path, text) is expected_valid
    result = _validate(settings_cls, text)
    assert (result.valid, result.extra_vars) == (expected_valid, extra), result.type_errors
    assert result.warnings == []


class _Opts(BaseModel):
    host: str
    port: int


class _Parent(BaseModel):
    options: _Opts


class _NestedOrderSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _Parent


_PARENT_JSON = '{"host":"h","port":5432}'


@pytest.mark.parametrize(
    ("lines", "expected_valid"),
    [
        # python-dotenv keeps a repeated key at its first line, with its last value:
        # the parent comes first, so PORT=bad is applied over it.
        (["DB__OPTIONS={parent}", "DB__OPTIONS__PORT=bad", "DB__OPTIONS={parent}"], False),
        # PORT=bad comes first, so the parent replaces it.
        (["DB__OPTIONS__PORT=bad", "DB__OPTIONS={parent}", "DB__OPTIONS__PORT=bad"], True),
        (["DB__OPTIONS__PORT=bad", "DB__OPTIONS={parent}"], True),
        (["DB__OPTIONS={parent}", "DB__OPTIONS__PORT=bad"], False),
    ],
)
def test_repeated_key_takes_the_place_of_its_first_line(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lines: list[str], expected_valid: bool
) -> None:
    _without_env(monkeypatch, "DB", "DB__OPTIONS", "DB__OPTIONS__PORT")
    cipher = _dotenvx_ciphertext(24)
    encrypted = "\n".join(lines).format(parent=cipher) + "\n"
    decrypted = "\n".join(lines).format(parent=_PARENT_JSON) + "\n"

    assert _app_loads(_NestedOrderSettings, tmp_path, decrypted) is expected_valid
    result = _validate(_NestedOrderSettings, encrypted)
    assert result.valid is expected_valid, result.type_errors


def _no_zero_port(value: dict[str, int]) -> dict[str, int]:
    if value.get("port") == 0:
        raise ValueError("port 0 rejected")
    return value


class _NestedFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__")
    db: dict[str, int]
    other: dict[str, int] = Field(alias="db")

    _check_db = field_validator("db")(_no_zero_port)


class _NestedLastSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__")
    other: dict[str, int] = Field(alias="db")
    db: dict[str, int]

    _check_db = field_validator("db")(_no_zero_port)


@pytest.mark.parametrize(
    ("settings_cls", "text", "expected_valid"),
    [
        # Both fields write the input key ``db``; the field declared last writes last.
        (_NestedFirstSettings, 'APP_DB__PORT=1\nDB={"port":0}\n', False),
        (_NestedFirstSettings, 'APP_DB__PORT=1\nDB={"port":2}\n', True),
        (_NestedFirstSettings, 'APP_DB__PORT=0\nDB={"port":2}\n', True),
        (_NestedLastSettings, 'APP_DB__PORT=0\nDB={"port":1}\n', False),
        (_NestedLastSettings, 'APP_DB__PORT=1\nDB={"port":0}\n', True),
        # A later field whose JSON is null writes nothing, so the earlier write stands.
        (_NestedFirstSettings, "APP_DB__PORT=1\nDB=null\nDB__PORT=2\n", True),
        (_NestedFirstSettings, "APP_DB__PORT=0\nDB=null\n", False),
    ],
)
def test_fields_writing_one_input_key_write_in_declaration_order(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    text: str,
    expected_valid: bool,
) -> None:
    _without_env(monkeypatch, "APP_DB", "APP_DB__PORT", "DB", "DB__PORT")

    assert _app_loads(settings_cls, tmp_path, text) is expected_valid
    result = _validate(settings_cls, text)
    assert result.valid is expected_valid, result.type_errors


class _Pg(BaseModel):
    kind: Literal["pg"] = "pg"
    password: str


class _My(BaseModel):
    kind: Literal["my"] = "my"
    password: str
    host: str = "h"


class _UnionSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    database: _Pg | _My


class _TaggedUnionSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    database: Annotated[_Pg | _My, Field(discriminator="kind")]


@pytest.mark.parametrize(
    ("settings_cls", "lines", "expected_valid"),
    [
        # pydantic puts the member's tag after the field in each error's location; the
        # union passes when one member does, here with the decrypted password.
        (_UnionSettings, ["DATABASE__PASSWORD={secret}"], True),
        (_UnionSettings, ["DATABASE__PASSWORD={secret}", "DATABASE__HOST=x"], True),
        (_UnionSettings, ["DATABASE__PASSWORD={secret}", "DATABASE__KIND=oracle"], False),
        (_TaggedUnionSettings, ["DATABASE__KIND=my", "DATABASE__PASSWORD={secret}"], True),
        (_TaggedUnionSettings, ["DATABASE__KIND=oracle", "DATABASE__PASSWORD={secret}"], False),
    ],
)
def test_union_of_models_with_an_encrypted_leaf_is_judged_by_its_members(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    lines: list[str],
    expected_valid: bool,
) -> None:
    _without_env(monkeypatch, "DATABASE", "DATABASE__PASSWORD", "DATABASE__HOST", "DATABASE__KIND")
    encrypted = "\n".join(lines).format(secret=_dotenvx_ciphertext(12)) + "\n"
    decrypted = "\n".join(lines).format(secret="pw-plain") + "\n"

    assert _app_loads(settings_cls, tmp_path, decrypted) is expected_valid
    result = _validate(settings_cls, encrypted)
    assert result.valid is expected_valid, result.type_errors
    if expected_valid is False:
        # Both members reject ``kind``; the encrypted password is not the reason.
        assert "kind" in result.type_errors["database"], result.type_errors
        assert "password" not in result.type_errors["database"]


class _NoPrefixTargetSettings(BaseSettings):
    # The typed dict allows only the three targets; pydantic-settings accepts None at runtime.
    model_config = SettingsConfigDict(
        env_prefix="APP_",
        env_prefix_target=None,  # pyrefly: ignore[bad-argument-type]
    )
    port: int = Field(default=1, ge=1)


@pytest.mark.parametrize(
    ("text", "expected_valid"),
    [
        # An explicit None names no target: no name gets the prefix, and APP_PORT is extra.
        ("PORT=5\n", True),
        ("APP_PORT=5\n", False),
        ("PORT=0\n", False),
    ],
)
def test_env_prefix_target_none_applies_no_prefix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str, expected_valid: bool
) -> None:
    _without_env(monkeypatch, "PORT", "APP_PORT")

    assert _app_loads(_NoPrefixTargetSettings, tmp_path, text) is expected_valid
    result = _validate(_NoPrefixTargetSettings, text)
    assert result.valid is expected_valid, (result.extra_vars, result.type_errors)


_T = TypeVar("_T")
# A generic alias whose Annotated metadata is unhashable: substituting ``_T`` must not hash
# the whole node, or the field keeps ``_T`` and stops being complex (#1129 review).
_Labeled = TypeAliasType("_Labeled", Annotated[_T, {"label": "example"}], type_params=(_T,))


class _LabeledSettings(BaseSettings):
    tags: _Labeled[list[str]] = []


@pytest.mark.parametrize(
    ("text", "expected_valid"),
    [('TAGS=["a","b"]\n', True), ("TAGS=a,b\n", False)],
)
def test_generic_alias_with_unhashable_metadata_keeps_its_type_argument(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str, expected_valid: bool
) -> None:
    _without_env(monkeypatch, "TAGS")

    assert _app_loads(_LabeledSettings, tmp_path, text) is expected_valid
    result = _validate(_LabeledSettings, text)
    assert result.valid is expected_valid, result.type_errors


class _ExtraBlocksChecksSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target="alias", extra="forbid")
    tok: int = Field(validation_alias=AliasChoices("TOK", "old"))

    @model_validator(mode="after")
    def _tok_not_zero(self) -> _ExtraBlocksChecksSettings:
        if self.tok == 0:
            raise ValueError("tok must not be 0")
        return self


def test_ignored_extra_does_not_skip_the_models_other_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With ``check_extra=False``, the unused ``old`` is not fed to the model.

    Fed under ``extra="forbid"``, it failed the model before its after-validator ran, the
    extra error was then ignored, and ``APP_TOK=0`` passed.
    """
    _without_env(monkeypatch, "APP_TOK", "TOK", "OLD")
    schema = SchemaLoader().extract_metadata(_ExtraBlocksChecksSettings)
    env = EnvParser().parse_string("APP_TOK=0\nold=1\n")

    ignoring = Validator().validate(env, schema, check_encryption=False, check_extra=False)
    checking = Validator().validate(env, schema, check_encryption=False)

    assert ignoring.valid is False
    assert "tok must not be 0" in ignoring.type_errors[MODEL_ERROR_KEY]
    assert checking.valid is False
    assert "old" in checking.extra_vars


class _StrictDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int


class _LaxDb(BaseModel):
    port: int


class _StrictNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _StrictDb


class _LaxNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _LaxDb


class _OptionalStrictNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _StrictDb | None = None


class _AliasedStrictDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(alias="p")


class _AliasedStrictNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _AliasedStrictDb


class _NilStrictNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", env_parse_none_str="NIL")
    db: _StrictDb | None = None


class _ConnPathDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(validation_alias=AliasPath("conn", "port"))


class _PortListDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(validation_alias=AliasPath("ports", 0))


class _ChoiceOrPathDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))


class _ConnPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _ConnPathDb


class _PortListSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _PortListDb


class _ChoiceOrPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _ChoiceOrPathDb


class _ConnPathDefaultDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(default=1, validation_alias=AliasPath("conn", "port"))


class _ConnPathDefaultSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _ConnPathDefaultDb


class _LaxPortListDb(BaseModel):
    port: int = Field(validation_alias=AliasPath("ports", 0))


class _LaxPortListSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _LaxPortListDb


class _LaxCasedPathDb(BaseModel):
    port: int = Field(validation_alias=AliasPath("conn", "Port"))


class _LaxCasedPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _LaxCasedPathDb


# ``a`` and ``b`` are both missing at ``p``; only ``a`` reads the encrypted ``conn.port``.
class _TwoReadersDb(BaseModel):
    a: int = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))
    b: int = Field(validation_alias=AliasChoices("p", "q"))


class _TwoReadersSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _TwoReadersDb


@pytest.mark.parametrize(
    ("settings_cls", "lines", "expected_valid"),
    [
        # The nested model forbids the undeclared ``typo`` whatever its decrypted value.
        (_StrictNestedSettings, ["DB__PORT=5432", "DB__TYPO={secret}"], False),
        (_StrictNestedSettings, ["DB__PORT={secret}"], True),
        (_LaxNestedSettings, ["DB__PORT=5432", "DB__TYPO={secret}"], True),
        (_OptionalStrictNestedSettings, ["DB__PORT=5432", "DB__TYPO={secret}"], False),
        # ``p`` is the field's alias, so the model declares it.
        (_AliasedStrictNestedSettings, ["DB__P={secret}"], True),
        # ``DB=NIL`` reaches the model as None, whole: no nested input is merged into it.
        (_NilStrictNestedSettings, ["DB=NIL", "DB__TYPO={secret}"], True),
        (_NilStrictNestedSettings, ['DB={{"port": 1}}', "DB__TYPO={secret}"], False),
        (_NilStrictNestedSettings, ["DB__PORT=1", "DB__TYPO={secret}"], False),
        # A model that reads ``conn`` by path still forbids a key it does not read.
        (_ConnPathSettings, ['DB__CONN={{"port": 5432}}', "DB__TYPO={secret}"], False),
    ],
)
def test_encrypted_nested_key_a_strict_model_does_not_declare_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    lines: list[str],
    expected_valid: bool,
) -> None:
    _without_env(monkeypatch, "DB", "DB__PORT", "DB__TYPO", "DB__CONN", "DB__P")
    encrypted = "\n".join(lines).format(secret=_dotenvx_ciphertext(8)) + "\n"
    decrypted = "\n".join(lines).format(secret="5433") + "\n"

    assert _app_loads(settings_cls, tmp_path, decrypted) is expected_valid
    result = _validate(settings_cls, encrypted)
    assert result.valid is expected_valid, result.type_errors
    if expected_valid is False:
        assert "typo" in result.type_errors["db"]


class _ValidationAliasDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(alias="legacy", validation_alias="p")


class _ValidationAliasSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", case_sensitive=True)
    db: _ValidationAliasDb


class _CipherParentSharedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: dict[str, int] = Field(min_length=1)
    other: dict[str, int] = Field(default_factory=dict, alias="db")


class _MinTwoKeysSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, str] = Field(min_length=2)


class _MaxOneKeySettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, str] = Field(max_length=1)


# ``other`` reads ``db``'s input key too, and is declared after it: it writes the key last.
class _WrittenOverStrictSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: _StrictDb
    other: dict[str, int] = Field(default_factory=dict, alias="db")


class _WrittenOverMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: dict[str, str] = Field(max_length=1)
    other: dict[str, str] = Field(default_factory=dict, alias="db")


class _Port(BaseModel):
    port: int


# Declared first, ``other`` reads ``DB__PORT``; ``db`` writes the shared key ``db`` last.
class _AliasFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    other: _Port = Field(alias="db")
    db: dict[str, str] = Field(default_factory=dict)


class _ByAliasOnlyDb(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, validate_by_name=False)
    port: int = Field(alias="p")


class _ByAliasOnlySettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", case_sensitive=True)
    db: _ByAliasOnlyDb


class _OptionsMax(BaseModel):
    options: dict[str, str] = Field(max_length=1)


class _OptionsMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _OptionsMax


class _OptionsMin(BaseModel):
    options: dict[str, str] = Field(min_length=2)


class _OptionsMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _OptionsMin


class _StrictY(BaseModel):
    model_config = ConfigDict(extra="forbid")
    y: str = ""


class _StrictOptions(BaseModel):
    options: _StrictY


class _StrictOptionsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _StrictOptions


class _IntKeysSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] = Field(max_length=1)


class _NilCheckedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", env_parse_none_str="NIL")
    db: _StrictDb | None = None

    @model_validator(mode="after")
    def _checked(self) -> _NilCheckedSettings:
        return self


class _NilKeptDb(BaseModel):
    options: _StrictDb | None = None


class _NilKeptSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", env_parse_none_str="NIL")
    db: _NilKeptDb


class _DefaultOptions(BaseModel):
    options: dict[str, str] = Field(default_factory=dict, max_length=1)


class _PartialDefaultSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", nested_model_default_partial_update=True
    )
    db: _DefaultOptions = _DefaultOptions(options={"host": "x"})


class _LowerKeysMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", str_to_lower=True)
    db: dict[str, str] = Field(max_length=1)


class _LowerKeysMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", str_to_lower=True)
    db: dict[str, str] = Field(min_length=2)


class _IntKeysMin(BaseModel):
    options: dict[int, str] = Field(min_length=2)


class _IntKeysMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _IntKeysMin


class _FrozenKey(BaseModel):
    model_config = ConfigDict(frozen=True)
    v: str = ""


class _ModelKeySettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[_FrozenKey, str] = Field(default_factory=dict, max_length=1)


class _UnionKeysSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | dict[str, str] = Field(default_factory=dict)


class _UnionKeysMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | dict[str, str] = Field(default_factory=dict, max_length=1)


class _UnionKeysMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | dict[str, str] = Field(min_length=2)


class _AbcField(BaseModel):
    abc: str = ""


class _KeysOrModelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | _AbcField = Field(default_factory=dict)


class _KeysOrTextSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | str = Field(default_factory=dict)


class _KeysOrStrictModelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | _StrictY = Field(default_factory=dict)


class _OptionalIntKeysMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | None = Field(default=None, max_length=1)


class _LeftToRightMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        dict[int, str] | dict[str, str], Field(union_mode="left_to_right"), Field(min_length=2)
    ]


class _LeftToRightMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        dict[int, str] | dict[str, str], Field(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _NullableOptions(BaseModel):
    options: dict[int, str] | None = None


class _NullableOptionsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _NullableOptions


# A union member's own limits: ``"1"`` and ``"+1"`` are one ``int`` key, short of two.
_MinTwoIntKeys = Annotated[dict[int, str], Field(min_length=2)]
_MaxOneStrKey = Annotated[dict[str, str], Field(max_length=1)]
_MaxTwoStrKeys = Annotated[dict[str, str], Field(max_length=2)]
_MinFourIntKeys = Annotated[dict[int, str], Field(min_length=4)]


class _MemberMinLeftToRightSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        _MinTwoIntKeys | dict[str, str], Field(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _MemberLimitsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _MinTwoIntKeys | _MaxOneStrKey = Field(default_factory=dict)


class _ValuesDecideWithinMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | dict[str, int] = Field(default_factory=dict, max_length=2)


class _ValuesDecideWithinMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | dict[str, int] = Field(min_length=1)


class _CoercedValuesMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, int] | dict[str, int] = Field(min_length=2)


class _CoercedValuesMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, int] | dict[str, int] = Field(default_factory=dict, max_length=1)


class _AnyMemberMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[Union[dict[int, str], Any], Field(max_length=1)] = Field(  # noqa: UP007
        default_factory=dict
    )


class _PickSwitchMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _MaxTwoStrKeys | dict[int, str] = Field(min_length=2)


class _MemberOwnMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _MinFourIntKeys | dict[str, int] = Field(default_factory=dict)


class _KeysOrNumbersSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | dict[str, int] = Field(default_factory=dict)


_MinTwoStrKeys = Annotated[dict[str, str], Field(min_length=2)]


class _SharedMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _MinTwoIntKeys | _MinTwoStrKeys = Field(default_factory=dict)


class _CoercedNumbersMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", coerce_numbers_to_str=True)
    db: dict[int, str] | dict[str, str] = Field(default_factory=dict, max_length=1)


# A member's unhashable marker: CPython 3.11 before gh-112281 cannot hash it in a Union.
_NotedIntKeys = TypeAliasType("_NotedIntKeys", Annotated[dict[int, str], {"note": "x"}])


class _NotedKeysMaxTwoSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _NotedIntKeys | dict[str, str] = Field(default_factory=dict, max_length=2)


class _NotedKeysMaxOneSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _NotedIntKeys | dict[str, str] = Field(default_factory=dict, max_length=1)


class _LiteralValuesMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, Literal["a"]] | dict[str, Literal["a"]] = Field(
        default_factory=dict, max_length=2
    )


class _LooseDb(BaseModel):
    model_config = ConfigDict(extra="allow")
    port: int


class _KeysOrLooseModelSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, str] | _LooseDb = Field(default_factory=dict)


# pydantic applies a mapping's markers in order: on the mapping the last limit holds, an
# alias's own before the ones around it, and ``Len(0, 5)`` sets no minimum.
_RepeatedMinIntKeys = Annotated[dict[int, str], MinLen(1), MinLen(2)]
_LoweredMinIntKeys = Annotated[dict[int, str], MinLen(2), MinLen(1)]
_MinOneIntKeys = Annotated[dict[int, str], MinLen(1)]
_AliasMinTwoIntKeys = TypeAliasType("_AliasMinTwoIntKeys", Annotated[dict[int, str], MinLen(2)])
_MinTwoUpToFiveIntKeys = Annotated[dict[int, str], MinLen(2), Len(0, 5)]


class _RepeatedMinFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        _RepeatedMinIntKeys | dict[str, str], Field(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _MinOneFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        _MinOneIntKeys | dict[str, str], Field(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _LoweredMinFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        _LoweredMinIntKeys | dict[str, str], Field(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _AliasMinLoweredFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        Annotated[_AliasMinTwoIntKeys, MinLen(1)] | dict[str, str],
        Field(union_mode="left_to_right"),
        Field(max_length=1),
    ] = Field(default_factory=dict)


class _LenKeepsMinFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        _MinTwoUpToFiveIntKeys | dict[str, str],
        Field(union_mode="left_to_right"),
        Field(max_length=1),
    ] = Field(default_factory=dict)


# On a union each of the field's limits checks the member it picks.
class _UnionRepeatedMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[int, str] | dict[str, str], MinLen(1), MinLen(2)]


class _UnionRepeatedMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[int, str] | dict[str, str], MaxLen(2), MaxLen(1)] = Field(
        default_factory=dict
    )


_AliasUnionMaxOne = TypeAliasType(
    "_AliasUnionMaxOne", Annotated[dict[int, str] | dict[str, str], MaxLen(1)]
)
_AliasUnionMaxThree = TypeAliasType(
    "_AliasUnionMaxThree", Annotated[dict[int, str] | dict[str, str], MaxLen(3)]
)


_AliasLeftToRightUnion = TypeAliasType(
    "_AliasLeftToRightUnion",
    Annotated[dict[int, str] | dict[str, str], Field(union_mode="left_to_right")],
)


class _AliasLeftToRightMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _AliasLeftToRightUnion = Field(default_factory=dict, max_length=1)


class _AliasUnionMaxOneSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _AliasUnionMaxOne = Field(default_factory=dict)


class _AliasUnionMaxThreeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _AliasUnionMaxThree = Field(default_factory=dict)


# A lone mapping's limits, its type's own and the field's, are set on it in turn.
class _RepeatedMinMappingSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[int, str], MinLen(2), MinLen(1)]


class _RepeatedMaxMappingSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[int, str], MaxLen(2), MaxLen(1)] = Field(default_factory=dict)


class _OptionalMemberMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _MinTwoIntKeys | None = Field(min_length=1)


_AliasMaxOneIntKeys = TypeAliasType("_AliasMaxOneIntKeys", Annotated[dict[int, str], MaxLen(1)])


class _AliasMaxOneSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _AliasMaxOneIntKeys = Field(default_factory=dict)


class _AliasMaxRaisedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _AliasMaxOneIntKeys = Field(default_factory=dict, max_length=2)


class _Color(Enum):
    RED = "red"


class _LiteralValuesMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, Literal["a"]] | dict[str, Literal["a"]] = Field(min_length=2)


class _EnumValuesMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, _Color] | dict[str, _Color] = Field(default_factory=dict, max_length=1)


class _DecimalValuesMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, Decimal] | dict[str, Decimal] = Field(default_factory=dict, max_length=1)


_NumberOrX = int | Literal["x"]


class _MixedValuesMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, _NumberOrX] | dict[str, _NumberOrX] = Field(default_factory=dict, max_length=2)


class _TitledSharedMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", title="Application settings")
    db: _MinTwoIntKeys | _MinTwoStrKeys = Field(default_factory=dict)


class _TitledShortTextSharedMinSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", title="Application settings", str_max_length=10
    )
    db: _MinTwoIntKeys | _MinTwoStrKeys = Field(default_factory=dict)


# pydantic applies the last ``union_mode`` it reads, the field's after its alias's.
class _AliasLeftToRightSmartMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[_AliasLeftToRightUnion, Field(union_mode="smart"), Field(max_length=1)] = Field(
        default_factory=dict
    )


class _LeftToRightThenSmartMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        dict[int, str] | dict[str, str],
        Field(union_mode="left_to_right"),
        Field(union_mode="smart"),
        Field(max_length=1),
    ] = Field(default_factory=dict)


# An app's own markers, which pydantic does not read.
@dataclass(frozen=True)
class _UiHint:
    min_length: int


@dataclass(frozen=True)
class _ModeHint:
    union_mode: str


class _HintedMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[str, str], _UiHint(min_length=2), MaxLen(5)] = Field(default_factory=dict)


class _RealMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[str, str], MinLen(2), MaxLen(5)] = Field(default_factory=dict)


class _HintedModeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        dict[int, str] | dict[str, str], _ModeHint(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _HintedMemberMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        Annotated[dict[int, str], _UiHint(min_length=2)] | dict[str, str],
        Field(union_mode="left_to_right"),
        Field(max_length=1),
    ] = Field(default_factory=dict)


# pydantic's own metadata class, used as the marker unmade, sets its class attributes.
class _MinTwoMarker(PydanticMetadata):
    min_length = 2


class _LeftToRightMarker(PydanticMetadata):
    union_mode = "left_to_right"


class _UnmadeMinMemberSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        Annotated[dict[int, str], _MinTwoMarker] | dict[str, str],
        Field(union_mode="left_to_right"),
        Field(max_length=1),
    ] = Field(default_factory=dict)


class _UnmadeModeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[dict[int, str] | dict[str, str], _LeftToRightMarker, Field(max_length=1)] = Field(
        default_factory=dict
    )


# An explicit ``Tag`` labels a member's errors in place of ``dict[int,str]``.
class _TaggedSharedMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: (
        Annotated[dict[int, str], Field(min_length=2), Tag("numeric")]
        | Annotated[dict[str, str], Field(min_length=2), Tag("text")]
    ) = Field(default_factory=dict)


class _AppCase(NamedTuple):
    settings_cls: type[BaseSettings]
    lines: list[str]
    plain: str  # what ``{secret}`` decrypts to
    app_loads: bool


@pytest.mark.parametrize(
    "case",
    [
        # ``legacy`` is only the field's alias: pydantic reads ``p``, its validation alias.
        _AppCase(_ValidationAliasSettings, ["db__p=5432", "db__legacy={secret}"], "1", False),
        _AppCase(_ValidationAliasSettings, ["db__p={secret}"], "5432", True),
        # ``DB`` (``other``) is written after ``db``'s nested override, and wins.
        _AppCase(
            _CipherParentSharedSettings,
            ["APP_DB={secret}", "APP_DB__PORT=bad", 'DB={{"port":2}}'],
            "{}",
            True,
        ),
        _AppCase(_CipherParentSharedSettings, ["APP_DB={secret}", "APP_DB__PORT=bad"], "{}", False),
        # The child read from ``DB__HOST`` is ``host``, beside the JSON key ``HOST``.
        _AppCase(_MinTwoKeysSettings, ['DB={{"HOST":"x"}}', "DB__HOST={secret}"], "y", True),
        _AppCase(_MinTwoKeysSettings, ['DB={{"host":"x"}}', "DB__HOST={secret}"], "y", False),
        # The encrypted key counts toward the limit, whatever it holds.
        _AppCase(_MaxOneKeySettings, ["DB__HOST=x", "DB__PASSWORD={secret}"], "pw", False),
        _AppCase(_MaxOneKeySettings, ['DB={{"host":"x"}}', "DB__HOST={secret}"], "y", True),
        # A ciphertext parent with encrypted children only: nothing plaintext to judge.
        _AppCase(_MinTwoKeysSettings, ["DB={secret}", "DB__C={secret}"], '{"a":"b"}', True),
        # ``other`` writes ``db`` after it, so ``APP_DB__TYPO`` never reaches the model.
        _AppCase(
            _WrittenOverStrictSettings,
            ["APP_DB__PORT=1", "APP_DB__TYPO={secret}", 'DB={{"port":2}}'],
            "x",
            True,
        ),
        _AppCase(
            _WrittenOverStrictSettings,
            ["APP_DB__PORT=1", "APP_DB__TYPO={secret}", "DB__PORT=2"],
            "x",
            True,
        ),
        _AppCase(
            _WrittenOverStrictSettings, ["APP_DB__PORT=1", "APP_DB__TYPO={secret}"], "x", False
        ),
        _AppCase(
            _WrittenOverMaxSettings, ["APP_DB__X={secret}", "APP_DB__Y=1", "DB__A=1"], "y", True
        ),
        # The model reads ``db``'s empty ``APP_DB``, which has no ``port``: the encrypted
        # ``DB__PORT`` of ``other`` never reaches it, and once hid the missing ``port``.
        _AppCase(_AliasFirstSettings, ["DB__PORT={secret}", "APP_DB={{}}"], "5433", False),
        _AppCase(_AliasFirstSettings, ["DB__PORT={secret}"], "5433", True),
        # ``DB__`` is the empty key under ``db``, which the strict model does not declare.
        _AppCase(_StrictNestedSettings, ["DB__PORT=1", "DB__={secret}"], "5", False),
        # An explicit ``validate_by_name=False`` wins over ``populate_by_name=True``.
        _AppCase(_ByAliasOnlySettings, ["db__p=1", "db__port={secret}"], "2", False),
        _AppCase(_ByAliasOnlySettings, ["db__p={secret}"], "2", True),
        # A parent assigned after an encrypted child replaces it; one assigned before keeps it.
        _AppCase(
            _OptionsMaxSettings,
            ["DB__OPTIONS__X={secret}", 'DB__OPTIONS={{"y":"v"}}'],
            "x",
            True,
        ),
        _AppCase(
            _OptionsMaxSettings,
            ['DB__OPTIONS={{"y":"v"}}', "DB__OPTIONS__X={secret}"],
            "x",
            False,
        ),
        _AppCase(
            _OptionsMinSettings,
            ['DB__OPTIONS={{"y":"v"}}', "DB__OPTIONS__X={secret}"],
            "x",
            True,
        ),
        _AppCase(
            _OptionsMinSettings,
            ["DB__OPTIONS__X={secret}", 'DB__OPTIONS={{"y":"v"}}'],
            "x",
            False,
        ),
        _AppCase(
            _StrictOptionsSettings,
            ["DB__OPTIONS__TYPO={secret}", 'DB__OPTIONS={{"y":"v"}}'],
            "x",
            True,
        ),
        _AppCase(
            _StrictOptionsSettings,
            ['DB__OPTIONS={{"y":"v"}}', "DB__OPTIONS__TYPO={secret}"],
            "x",
            False,
        ),
        # The model reads ``"1"`` and ``"+1"`` as one ``int`` key, and ``"2"`` as a second.
        _AppCase(_IntKeysSettings, ['DB={{"1":"x"}}', "DB__+1={secret}"], "y", True),
        _AppCase(_IntKeysSettings, ['DB={{"1":"x"}}', "DB__2={secret}"], "y", False),
        # ``DB=NIL`` takes no nested input, so nothing encrypted stops the model's checks.
        _AppCase(_NilCheckedSettings, ["DB=NIL", "DB__TYPO={secret}"], "5", True),
        _AppCase(_NilCheckedSettings, ["DB__PORT=1", "DB__TYPO={secret}"], "5", False),
        # A later ``NIL`` does not replace a parent that already holds a key: ``typo`` stays.
        _AppCase(
            _NilKeptSettings,
            ["DB__OPTIONS__PORT=1", "DB__OPTIONS__TYPO={secret}", "DB__OPTIONS=NIL"],
            "x",
            False,
        ),
        _AppCase(_NilKeptSettings, ["DB__OPTIONS__PORT={secret}", "DB__OPTIONS=NIL"], "1", True),
        # Under ``nested_model_default_partial_update`` the default's ``host`` is a key too.
        _AppCase(_PartialDefaultSettings, ["DB__OPTIONS__PASSWORD={secret}"], "s", False),
        _AppCase(_PartialDefaultSettings, ["DB__OPTIONS__HOST={secret}"], "s", True),
        # ``str_to_lower`` makes the JSON key ``HOST`` and the child ``host`` one key.
        _AppCase(_LowerKeysMaxSettings, ['DB={{"HOST":"x"}}', "DB__HOST={secret}"], "y", True),
        _AppCase(_LowerKeysMaxSettings, ['DB={{"HOST":"x"}}', "DB__PASSWORD={secret}"], "y", False),
        _AppCase(_LowerKeysMinSettings, ['DB={{"HOST":"x"}}', "DB__HOST={secret}"], "y", False),
        _AppCase(_LowerKeysMinSettings, ['DB={{"HOST":"x"}}', "DB__PASSWORD={secret}"], "y", True),
        # ``"1"`` and ``"+1"`` are one ``int`` key, short of ``min_length=2``; ``"2"`` is not.
        _AppCase(
            _IntKeysMinSettings, ['DB__OPTIONS={{"1":"x"}}', "DB__OPTIONS__+1={secret}"], "y", False
        ),
        _AppCase(
            _IntKeysMinSettings, ['DB__OPTIONS={{"1":"x"}}', "DB__OPTIONS__2={secret}"], "y", True
        ),
        # An encrypted key's name is plain text: the mapping's key type rejects ``abc``.
        _AppCase(_IntKeysSettings, ["DB__ABC={secret}"], "y", False),
        # A key type with a config of its own: its validator once crashed validate.
        _AppCase(_ModelKeySettings, ["DB__X={secret}"], "y", False),
        # A union reads a key by any of its members: ``abc`` is a ``str`` key, or a field.
        _AppCase(_UnionKeysSettings, ["DB__ABC={secret}"], "y", True),
        _AppCase(_KeysOrModelSettings, ["DB__ABC={secret}"], "y", True),
        _AppCase(_KeysOrTextSettings, ["DB__ABC={secret}"], "y", False),
        # A model that forbids extras takes only a key it declares.
        _AppCase(_KeysOrStrictModelSettings, ["DB__ABC={secret}"], "y", False),
        _AppCase(_KeysOrStrictModelSettings, ["DB__Y={secret}"], "y", True),
        # One member must take every key: the mapping rejects ``y`` and the model ``1``.
        _AppCase(_KeysOrStrictModelSettings, ["DB__1=v", "DB__Y={secret}"], "y", False),
        _AppCase(_KeysOrStrictModelSettings, ["DB__Y=v", "DB__1={secret}"], "y", False),
        _AppCase(_KeysOrStrictModelSettings, ["DB__1={secret}", "DB__Y={secret}"], "y", False),
        # A plain key no member takes is the model's own build's to report.
        _AppCase(_KeysOrStrictModelSettings, ["DB__ABC=v", "DB__Y={secret}"], "y", False),
        # ``left_to_right`` reads ``"1"`` and ``"+1"`` by the first mapping: one ``int`` key.
        _AppCase(_LeftToRightMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_LeftToRightMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        # ``Optional`` adds no mapping: ``"1"`` and ``"+1"`` are still one ``int`` key.
        _AppCase(_OptionalIntKeysMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_OptionalIntKeysMaxSettings, ["DB__1={secret}", "DB__2={secret}"], "y", False),
        # Its ``str`` keys keep ``"1"`` and ``"+1"`` apart, as the app's smart union reads them.
        _AppCase(_UnionKeysMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_UnionKeysMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        # A parent read as null gets none of its keys; an empty one gets them all.
        _AppCase(
            _NullableOptionsSettings, ["DB__OPTIONS=null", "DB__OPTIONS__ABC={secret}"], "y", True
        ),
        _AppCase(
            _NullableOptionsSettings, ["DB__OPTIONS={{}}", "DB__OPTIONS__ABC={secret}"], "y", False
        ),
        # The ``int`` member's own ``min_length=2`` rejects one key, so ``left_to_right`` reads
        # two ``str`` keys, over ``max_length=1``; without that limit the ``int`` member reads
        # them (``left-to-right-max-same``). The model built from ``{}`` passed.
        _AppCase(_MemberMinLeftToRightSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_MemberMinLeftToRightSettings, ["DB__1=y", "DB__+1={secret}"], "y", False),
        # No member takes ``"1"`` and ``"+1"`` within its own limits, with no limit of the
        # union's own; ``"1"`` and ``"2"`` are two ``int`` keys.
        _AppCase(_MemberLimitsSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_MemberLimitsSettings, ["DB__1={secret}", "DB__2={secret}"], "y", True),
        # The values decide the member, but one ``int`` key and two ``str`` keys both fit.
        _AppCase(_ValuesDecideWithinMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_ValuesDecideWithinMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "5", True),
        _AppCase(_ValuesDecideWithinMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_ValuesDecideWithinMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "5", True),
        # Coerced (``int``) values tie the members in smart mode: the first, ``int`` keys, wins.
        _AppCase(_CoercedValuesMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "5", False),
        _AppCase(_CoercedValuesMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "5", True),
        # Smart mode picks ``Any``, which keeps both keys; validate does not count for it.
        _AppCase(_AnyMemberMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        # A third key breaks the ``str`` member's own limit, and the ``int`` member reads one.
        _AppCase(_PickSwitchMinSettings, ["DB__1=y", "DB__+1=y", "DB__01={secret}"], "y", False),
        # A member's own ``min_length`` counts its own keys, not another member's; the
        # ``int`` member rejects ``x``, so its limit is not met.
        _AppCase(
            _MemberOwnMinSettings,
            ["DB__3=notint", "DB__1={secret}", "DB__+1={secret}", "DB__2={secret}"],
            "7",
            False,
        ),
        _AppCase(_MemberOwnMinSettings, ["DB__3=notint", "DB__X={secret}"], "7", False),
        # A ``Literal`` reads its value exactly: the ``str`` member keeps two keys, within two.
        _AppCase(_LiteralValuesMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "a", True),
        # One member must take the plain values and the encrypted key names together.
        _AppCase(_KeysOrNumbersSettings, ["DB__1=notint", "DB__ABC={secret}"], "7", False),
        _AppCase(_KeysOrNumbersSettings, ["DB__1=5", "DB__ABC={secret}"], "7", True),
        _AppCase(_KeysOrLooseModelSettings, ["DB__1=v", "DB__Y={secret}"], "7", False),
        _AppCase(_KeysOrLooseModelSettings, ["DB__1=v", "DB__PORT={secret}"], "7", True),
        # Both members' own ``min_length=2``: the ``str`` member takes ``"1"`` and ``"+1"``,
        # which the ``int`` member reads as one key; one key alone fits neither.
        _AppCase(_SharedMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_SharedMinSettings, ["DB__1={secret}"], "y", False),
        # A plain number reads coerced as a ``str`` value, so both members tie and the
        # ``int`` member, first, reads ``"1"`` and ``"+1"`` as one key; the text ``"7"``
        # reads exactly, and the ``str`` member keeps two keys.
        _AppCase(_CoercedNumbersMaxSettings, ['DB={{"1":7}}', "DB__+1={secret}"], "y", True),
        _AppCase(_CoercedNumbersMaxSettings, ['DB={{"1":"7"}}', "DB__+1={secret}"], "y", False),
        # A member's unhashable marker once raised ``TypeError`` out of validate on 3.11.6.
        _AppCase(_NotedKeysMaxTwoSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_NotedKeysMaxOneSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        # A member's last limit holds: the ``int`` member's one key is short of
        # ``MinLen(2)``, and the ``str`` member's two keys break the field's ``max_length``.
        _AppCase(_RepeatedMinFirstSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_MinOneFirstSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_LoweredMinFirstSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_AliasMinLoweredFirstSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_LenKeepsMinFirstSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_UnionRepeatedMinSettings, ["DB__1={secret}"], "y", False),
        _AppCase(_UnionRepeatedMaxSettings, ["DB__A={secret}", "DB__B={secret}"], "y", False),
        _AppCase(_AliasUnionMaxOneSettings, ["DB__A={secret}", "DB__B={secret}"], "y", False),
        _AppCase(_AliasUnionMaxThreeSettings, ["DB__A={secret}", "DB__B={secret}"], "y", True),
        # An alias's ``union_mode`` picks the first member, which reads one ``int`` key.
        _AppCase(_AliasLeftToRightMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_RepeatedMinMappingSettings, ["DB__1={secret}"], "y", True),
        _AppCase(_RepeatedMaxMappingSettings, ["DB__1={secret}", "DB__2={secret}"], "y", False),
        _AppCase(_OptionalMemberMinSettings, ["DB__1={secret}"], "y", True),
        _AppCase(_AliasMaxOneSettings, ["DB__1={secret}", "DB__2={secret}"], "y", False),
        _AppCase(_AliasMaxRaisedSettings, ["DB__1={secret}", "DB__2={secret}"], "y", True),
        # A ``Literal`` reads its value exactly, so the ``str`` member keeps two keys; an
        # enum or a ``Decimal`` coerces it, so the members tie and the ``int`` one, first,
        # reads one key.
        _AppCase(_LiteralValuesMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "a", True),
        _AppCase(_EnumValuesMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "red", True),
        _AppCase(_DecimalValuesMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "1", True),
        # Values that may read exactly (``x``) or coerced (``5``) leave both picks, which fit.
        _AppCase(_MixedValuesMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "x", True),
        _AppCase(_MixedValuesMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "5", True),
        # The model's title names no member; its other config shapes their labels.
        _AppCase(_TitledSharedMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_TitledSharedMinSettings, ["DB__1={secret}"], "y", False),
        _AppCase(
            _TitledShortTextSharedMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True
        ),
        # The last ``union_mode`` holds: smart mode keeps the ``str`` member's two keys.
        _AppCase(
            _AliasLeftToRightSmartMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False
        ),
        _AppCase(
            _LeftToRightThenSmartMaxSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False
        ),
        # pydantic reads no limit or mode from an app's own marker; a real ``MinLen`` holds.
        _AppCase(_HintedMinSettings, ["DB__A={secret}"], "y", True),
        _AppCase(_RealMinSettings, ["DB__A={secret}"], "y", False),
        _AppCase(_HintedModeSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_HintedMemberMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_UnmadeMinMemberSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", False),
        _AppCase(_UnmadeModeSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        # A member's own error comes under its ``Tag``, which matches it.
        _AppCase(_TaggedSharedMinSettings, ["DB__1={secret}", "DB__+1={secret}"], "y", True),
        _AppCase(_TaggedSharedMinSettings, ["DB__1={secret}"], "y", False),
    ],
    ids=[
        "legacy",
        "p",
        "later-db",
        "override",
        "HOST",
        "host",
        "max-over",
        "max-same",
        "cipher-parent",
        "written-over",
        "written-over-nested",
        "typo-read",
        "max-written-over",
        "port-hidden",
        "port-read",
        "empty-key",
        "by-alias-only",
        "by-alias-only-p",
        "max-replaced",
        "max-kept",
        "min-kept",
        "min-replaced",
        "typo-replaced",
        "typo-kept",
        "int-keys-one",
        "int-keys-two",
        "nil-checks-run",
        "nil-checks-blocked",
        "nil-keeps-typo",
        "nil-keeps-port",
        "partial-default-over",
        "partial-default-same",
        "lower-max-same",
        "lower-max-over",
        "lower-min-short",
        "lower-min-enough",
        "int-keys-min-one",
        "int-keys-min-two",
        "int-key-rejected",
        "model-key-rejected",
        "union-str-key",
        "union-model-key",
        "union-text-key-rejected",
        "union-strict-model-key-rejected",
        "union-strict-model-field",
        "union-no-member-takes-plain-and-encrypted",
        "union-no-member-takes-encrypted-and-plain",
        "union-no-member-takes-both-encrypted",
        "union-plain-key-no-member-takes",
        "left-to-right-min-short",
        "left-to-right-max-same",
        "optional-int-keys-max-same",
        "optional-int-keys-max-over",
        "union-max-over",
        "union-min-enough",
        "null-parent-gets-no-key",
        "empty-parent-gets-key",
        "member-min-left-to-right-encrypted",
        "member-min-left-to-right-plain-and-encrypted",
        "member-limits-none-takes",
        "member-limits-first-takes",
        "values-decide-within-max-text",
        "values-decide-within-max-number",
        "values-decide-within-min-text",
        "values-decide-within-min-number",
        "coerced-values-min-first-member",
        "coerced-values-max-first-member",
        "any-member-max-unjudged",
        "pick-switch-min-short",
        "member-own-min-own-count",
        "member-own-min-rejects-a-key",
        "literal-values-max-str-member-fits",
        "plain-value-and-key-name-apart",
        "plain-value-and-key-name-together",
        "model-member-misses-a-field",
        "model-member-takes-the-field",
        "shared-min-str-member-takes",
        "shared-min-one-key-short",
        "coerced-number-ties-first-member",
        "text-number-keeps-two-keys",
        "unhashable-marker-max-two",
        "unhashable-marker-max-one",
        "member-repeated-min-last-holds",
        "member-single-min-takes-one-key",
        "member-lowered-min-takes-one-key",
        "member-alias-min-lowered-around-it",
        "member-len-sets-no-min",
        "union-repeated-min-each-holds",
        "union-repeated-max-each-holds",
        "union-alias-max-one",
        "union-alias-max-three",
        "union-alias-left-to-right-max-one",
        "mapping-repeated-min-last-holds",
        "mapping-repeated-max-last-holds",
        "optional-member-min-lowered-by-field",
        "alias-mapping-max-one",
        "alias-mapping-max-raised-by-field",
        "literal-values-min-str-member",
        "enum-values-tie-first-member",
        "decimal-values-tie-first-member",
        "mixed-values-text-both-picks-fit",
        "mixed-values-number-both-picks-fit",
        "titled-shared-min-str-member-takes",
        "titled-shared-min-one-key-short",
        "titled-short-text-shared-min",
        "union-alias-left-to-right-overridden-smart",
        "union-left-to-right-overridden-smart",
        "app-marker-sets-no-min",
        "real-min-still-holds",
        "app-marker-sets-no-union-mode",
        "member-app-marker-sets-no-min",
        "member-unmade-pydantic-marker-min",
        "union-unmade-pydantic-marker-mode",
        "tagged-shared-min-str-member-takes",
        "tagged-shared-min-one-key-short",
    ],
)
def test_encrypted_nested_keys_are_counted_as_the_app_counts_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> None:
    """Each verdict on an encrypted nested key matches the app's on the decrypted file."""
    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is case.app_loads, result.type_errors


class _AliasedChecksSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, str] = Field(
        default_factory=dict, validation_alias=AliasChoices("DB", "DB_LEGACY")
    )

    @model_validator(mode="after")
    def _checked(self) -> _AliasedChecksSettings:
        return self


@pytest.mark.parametrize(
    ("lines", "checks_run"),
    [
        # The app reads ``ok``, written last through the other alias, and checks it.
        (["DB__HOST={secret}", "DB_LEGACY__HOST=ok"], True),
        (["DB_LEGACY__HOST={secret}", "DB__HOST=ok"], True),
        # The ciphertext is written last, so the model's validators would read its value.
        (["DB_LEGACY__HOST=ok", "DB__HOST={secret}"], False),
    ],
    ids=["plain-legacy-last", "plain-primary-last", "ciphertext-last"],
)
def test_a_key_written_again_through_another_alias_replaces_the_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lines: list[str], checks_run: bool
) -> None:
    """A key the app takes from a later variable, through another alias, replaces the first."""
    _without_env(monkeypatch, "DB", "DB_LEGACY")
    text = "\n".join(lines) + "\n"

    assert _app_loads(_AliasedChecksSettings, tmp_path, text.format(secret="y"))
    result = _validate(_AliasedChecksSettings, text.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is checks_run, result.type_errors
    if not checks_run:
        assert "could not run" in " ".join(result.type_errors["db"].split())


class _MixedValuesMaxOneSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[int, _NumberOrX] | dict[str, _NumberOrX] = Field(default_factory=dict, max_length=1)


def test_values_that_decide_the_pick_leave_the_length_unchecked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``x`` reads exactly and the ``str`` member keeps two keys; ``5`` is coerced, one key."""
    _without_env(monkeypatch, "DB", "APP_DB")
    text = "DB__1={secret}\nDB__+1={secret}\n"

    assert not _app_loads(_MixedValuesMaxOneSettings, tmp_path, text.format(secret="x"))
    assert _app_loads(_MixedValuesMaxOneSettings, tmp_path, text.format(secret="5"))
    result = _validate(_MixedValuesMaxOneSettings, text.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is False
    assert "could not check its length" in " ".join(result.type_errors["db"].split())


def _no_key_named_boom(key: str) -> str:
    if key == "boom":
        raise TypeError("no key may be named boom")
    return key


_BoomCheckedKey = Annotated[str, BeforeValidator(_no_key_named_boom)]


class _RaisingKeySettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[_BoomCheckedKey, str] = Field(default_factory=dict)


class _RaisingKeyMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[_BoomCheckedKey, str] = Field(min_length=2)


@pytest.mark.parametrize(
    "lines",
    ["DB__BOOM={secret}\nDB__X={secret}\n", "DB__BOOM=y\nDB__X={secret}\n"],
    ids=["encrypted-key", "plain-key"],
)
@pytest.mark.parametrize("settings_cls", [_RaisingKeySettings, _RaisingKeyMinSettings])
def test_key_validator_that_raises_fails_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings], lines: str
) -> None:
    """A key validator that raises ``TypeError`` fails the file; it once crashed validate.

    The app does not start on the key ``boom``. Validate's probe of the encrypted key's name
    raised the same ``TypeError`` out of ``Validator.validate`` instead of failing the file;
    a plain ``boom`` beside an encrypted key is left to the model's own build.
    """
    _without_env(monkeypatch, "DB")
    with pytest.raises(TypeError, match="no key may be named boom"):
        _app_loads(settings_cls, tmp_path, lines.format(secret="y"))

    result = _validate(settings_cls, lines.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is False
    assert "db" in result.type_errors


_BOOM_READS: list[str] = []


def _boom_rejected_then_raising(key: str) -> str:
    """Reject ``boom`` the first time it is read, and raise ``TypeError`` after: user state."""
    if key == "boom":
        _BOOM_READS.append(key)
        if len(_BOOM_READS) > 1:
            raise TypeError("boom was read a second time")
        raise ValueError("no key may be named boom")
    return key


class _BoomRejectedOnceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[Annotated[str, BeforeValidator(_boom_rejected_then_raising)], str] = Field(
        default_factory=dict
    )


def test_key_validator_reads_an_encrypted_key_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Validate asks a key validator about an encrypted key's name once (#1129 review).

    This one rejects ``boom``, and raises ``TypeError`` when asked again. Validate asked
    again for the rejection's message, outside its guard, and the ``TypeError`` left
    ``Validator.validate`` instead of failing the file.
    """
    _without_env(monkeypatch, "DB")
    _BOOM_READS.clear()
    assert _app_loads(_BoomRejectedOnceSettings, tmp_path, "DB__BOOM=y\n") is False
    _BOOM_READS.clear()

    result = _validate(_BoomRejectedOnceSettings, f"DB__BOOM={_dotenvx_ciphertext(8)}\n")

    assert result.valid is False
    assert "db" in result.type_errors
    assert _BOOM_READS == ["boom"]


@dataclass
class _PlainRecord:
    abc: str = ""


class _RawInputModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _keep_known(cls, data: Any) -> Any:
        return data


def test_key_readers_reads_each_union_member() -> None:
    """A union's mappings give their key types and its models take keys as fields.

    A member whose reading validate does not judge (``Any``, a validator of its own, a
    dataclass, a model that reads its raw input) leaves every key unjudged.
    """
    from envdrift.core.validator import _key_readers

    assert _key_readers(dict[int, str] | None) == ([int], [], False)
    assert _key_readers(dict[int, str] | dict) == ([int, Any], [], False)
    assert _key_readers(dict[int, str] | str) == ([int], [], False)
    assert _key_readers(dict[int, str] | _AbcField) == ([int], [_AbcField], False)
    assert _key_readers(Union[dict[int, str], Any]) == ([int], [], True)  # noqa: UP007
    assert _key_readers(dict[int, str] | _BoomCheckedKey) == ([int], [], True)
    assert _key_readers(dict[int, str] | _PlainRecord) == ([int], [], True)
    assert _key_readers(dict[int, str] | _RawInputModel) == ([int], [], True)
    assert _key_readers(int) == ([], [], False)


class _CheckRaisesModel(BaseModel):
    port: int = 1

    @model_validator(mode="after")
    def _check(self) -> _CheckRaisesModel:
        raise TypeError("the check itself fails")


def test_a_count_probe_that_cannot_run_leaves_the_count_unjudged() -> None:
    """A key validator that raises while validate counts the keys leaves the count unjudged.

    An unjudged count fails the file (``_count_verdict``) rather than dropping out of the
    possible counts, where it could leave a file reported valid. pydantic tags a union
    member's errors with its label, which ``_member_label`` gives.
    """
    from envdrift.core.validator import (
        _mapping_members,
        _MappingMember,
        _member_label,
        _possible_key_counts,
    )

    info = _RaisingKeySettings.model_fields["db"]
    members = _mapping_members(info.annotation)

    assert _possible_key_counts(info, members, {"x": "v"}, None) == {1}
    assert _possible_key_counts(info, members, {"boom": "v"}, None) is None
    assert _member_label(_MappingMember(int, str, ()), None) == "dict[int,str]"


def test_model_member_takes_plain_values_but_where_encrypted() -> None:
    """A union's model member takes plain values; an error at an encrypted key is no fault.

    A model whose own check raises takes nothing: validate cannot tell what it would read.
    """
    from envdrift.core.validator import _model_takes_values

    assert _model_takes_values(_LooseDb, {"x": "v"}, {"port"}, case_sensitive=False)
    assert not _model_takes_values(_LooseDb, {"x": "v"}, {"y"}, case_sensitive=False)
    assert not _model_takes_values(_LooseDb, {"port": "nan"}, set(), case_sensitive=False)
    assert not _model_takes_values(_CheckRaisesModel, {}, set(), case_sensitive=False)


def test_an_exported_nested_variable_does_not_decide_an_app_control(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An exported ``DB__OPTIONS__DEBUG`` no longer reaches the app control (#1129 review).

    pydantic-settings merged it into ``options``, where ``_StrictDb`` rejected ``debug``,
    so the control for ``NIL`` after an encrypted child failed before validate ran.
    """
    monkeypatch.setenv("DB__OPTIONS__DEBUG", "1")
    case = _AppCase(_NilKeptSettings, ["DB__OPTIONS__PORT={secret}", "DB__OPTIONS=NIL"], "1", True)

    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is True, result.type_errors


class _ValuesDecideMaxSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        dict[int, int] | dict[str, str], Field(union_mode="left_to_right"), Field(max_length=1)
    ] = Field(default_factory=dict)


class _ValuesDecideMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: Annotated[
        dict[int, int] | dict[str, str], Field(union_mode="left_to_right"), Field(min_length=2)
    ]


class _ValuesDecideSmartMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, int] | dict[int, str] = Field(min_length=2)


@pytest.mark.parametrize(
    "settings_cls",
    [_ValuesDecideMaxSettings, _ValuesDecideMinSettings, _ValuesDecideSmartMinSettings],
)
def test_union_whose_values_decide_the_key_count_fails_unchecked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, settings_cls: type[BaseSettings]
) -> None:
    """When the encrypted values decide which mapping of a union reads its keys, the file fails.

    ``DB__1`` and ``DB__+1`` are one ``int`` key or two ``str`` keys, by the member the union
    picks, and the pick turns on whether the values read as numbers: the app's verdict
    changes with the ciphertext, so validate fails the file rather than guess.
    """
    _without_env(monkeypatch, "DB")
    lines = "DB__1={secret}\nDB__+1={secret}\n"
    verdicts = {
        _app_loads(settings_cls, tmp_path, lines.format(secret=plain)) for plain in ("5", "y")
    }
    assert verdicts == {True, False}

    result = _validate(settings_cls, lines.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is False
    assert "encrypted values decide" in " ".join(result.type_errors["db"].split())


def _app_case_result(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> ValidationResult:
    """Check the app's verdict on the decrypted file, and validate the encrypted one."""
    _without_env(monkeypatch, "DB", "APP_DB")  # and every nested variable under them
    lines = "\n".join(case.lines) + "\n"

    assert (
        _app_loads(case.settings_cls, tmp_path, lines.format(secret=case.plain)) is case.app_loads
    )
    return _validate(case.settings_cls, lines.format(secret=_dotenvx_ciphertext(8)))


class _NamedFirstSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: _Port
    other: dict[str, str] = Field(default_factory=dict, alias="db")


class _NamedFirstMinSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: dict[str, str] = Field(min_length=2)
    other: dict[str, str] = Field(default_factory=dict, alias="db")


# ``db`` writes the key both fields read; ``other`` reads its keys as ``int``s, which
# makes ``"1"`` and ``"+1"`` one key, short of its ``min_length``.
class _IntKeysReaderSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: dict[str, str] = Field(default_factory=dict)
    other: dict[int, str] = Field(default_factory=dict, min_length=2, alias="db")


class _PasswordDb(BaseModel):
    password: str


class _SocketDb(BaseModel):
    socket: str


# Both fields read ``db`` as the same union: the model reads them alike (#1171 review).
class _SharedUnionSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _PasswordDb | _SocketDb
    other: _PasswordDb | _SocketDb = Field(alias="db")


# ``other`` reads ``legacy_db`` when the file sets it, and ``db`` only otherwise.
class _InactiveReaderSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    db: dict[str, str] = Field(min_length=2)
    other: dict[int, str] = Field(
        default_factory=dict, validation_alias=AliasChoices("legacy_db", "db")
    )


@pytest.mark.parametrize(
    "case",
    [
        _AppCase(_NamedFirstSettings, ["APP_DB__PORT={secret}"], "5433", True),
        _AppCase(_NamedFirstMinSettings, ["APP_DB__X={secret}", "APP_DB__A=1"], "y", True),
        # ``other`` reads the ``db`` the later ``db`` writes, encrypted ``port`` and all.
        _AppCase(_AliasFirstSettings, ["DB__PORT=1", "APP_DB__PORT={secret}"], "5433", True),
        # The value the model reads at ``db`` lacks what the encrypted keys do not give.
        _AppCase(_NamedFirstSettings, ["APP_DB__HOST={secret}"], "x", False),
        _AppCase(_NamedFirstMinSettings, ["APP_DB__X={secret}"], "y", False),
        _AppCase(_AliasFirstSettings, ["DB__PORT=1", "APP_DB__HOST={secret}"], "x", False),
        # Excused under ``db``'s ``str`` keys, the error is ``other``'s, under its ``int`` keys.
        _AppCase(_IntKeysReaderSettings, ["APP_DB__1=x", "APP_DB__+1={secret}"], "y", False),
        # Readers of one type raise the same errors: one union member takes the value.
        _AppCase(_SharedUnionSettings, ["DB__PASSWORD={secret}"], "pw", True),
        # ``other`` reads its first choice, set in the file, so not ``db``.
        _AppCase(
            _InactiveReaderSettings,
            ['LEGACY_DB={{"1":"x"}}', "DB__1=x", "DB__+1={secret}"],
            "y",
            True,
        ),
        # The source writes ``other``'s ``DB__*`` value under that first choice too.
        _AppCase(_InactiveReaderSettings, ["DB__1=x", "DB__+1={secret}"], "y", True),
    ],
    ids=[
        "required",
        "min-length",
        "earlier-reader",
        "required-missing",
        "min-length-short",
        "earlier-reader-missing",
        "every-reader-judges",
        "same-union-readers",
        "inactive-alias-choice",
        "first-choice-written-from-nested",
    ],
)
def test_error_at_a_key_a_name_shares_with_an_alias_is_the_named_field_s(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> None:
    """An error at the key ``db`` that both fields read is judged on the value read there.

    It was judged against the inputs of ``other``, which reads the key by alias, and the
    encrypted ``APP_DB__*`` of ``db``, the field whose value the model reads there, did not
    cover it (#1143). It is excused only when it is whichever field it came from, and is
    reported under ``db``.
    """
    _without_env(monkeypatch, "LEGACY_DB")
    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is case.app_loads, result.type_errors
    if not case.app_loads:
        assert "db" in result.type_errors, result.type_errors


def test_ciphertext_a_later_field_writes_over_does_not_hide_its_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``db`` writes ``{}`` over ``other``'s encrypted ``DB``, so ``other`` gets no ``port``.

    The ciphertext of ``other`` is left out of the check, and validate passed (#1144). The
    error at ``db`` is now judged on the inputs of ``db``, whose value the model reads (#1143).
    """
    case = _AppCase(_AliasFirstSettings, ["DB={secret}", "APP_DB={{}}"], '{"port": 5433}', False)
    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is case.app_loads, result.type_errors


def test_nested_key_helpers_skip_what_they_cannot_read() -> None:
    """The helpers find nothing where a path leaves mappings, or names no field."""
    from envdrift.core.alias_paths import _mapping_at, _model_input_keys

    # A path's first key heads it; a key that names the whole field does not.
    path_field = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))
    assert _model_input_keys("port", path_field, {}) == [("p", False), ("conn", True)]
    assert _mapping_at({"db": "x"}, ("db", "inner"), case_sensitive=False) is None
    assert _mapping_at({}, ("missing",), case_sensitive=False) == {}


def test_alias_path_helpers_read_keys_as_pydantic_does() -> None:
    """A path's keys after its first are read as written: an index, or a key in its case.

    pydantic tries a field's alias choices, then its name; a variable's key is a string in
    the variable's case (#1141).
    """
    from envdrift.core.alias_paths import (
        _choice_paths,
        _EncryptedKeys,
        _extra_key_read_by_path,
        _model_at,
        _on_path,
        _path_finds,
        _variable_keys,
    )

    info = _ChoiceOrPathDb.model_fields["port"]
    assert _choice_paths("port", info, {}) == [("p",), ("conn", "port")]
    assert _choice_paths("port", info, {"populate_by_name": True})[-1] == ("port",)
    assert _choice_paths("port", info, {"validate_by_alias": False}) == [("port",)]
    assert _path_finds({"ports": [5]}, ("ports", 0))
    assert _path_finds({"ports": [5]}, ("ports", -1))
    assert not _path_finds({"ports": [5]}, ("ports", 1))
    assert not _path_finds({"ports": {"0": 5}}, ("ports", 0))
    assert _on_path(("conn",), (), ("conn", "port"), case_sensitive=False)
    assert not _on_path(("conn", "port", "x"), (), ("conn", "port"), case_sensitive=False)
    assert not _on_path(("ports", "0"), (), ("ports", 0), case_sensitive=False)
    assert not _on_path(("conn", "port"), (), ("conn", "Port"), case_sensitive=False)
    assert _variable_keys(_LaxPortListDb, ("ports", 0), case_sensitive=False) == ("ports", 0)
    assert _variable_keys(_ConnPathDb, ("CONN", "Port"), case_sensitive=False) == ("conn", "Port")
    assert _model_at(_ConnPathDb, ("conn",), case_sensitive=False) is None
    assert _model_at(_StrictOptions, ("OPTIONS",), case_sensitive=False) is _StrictY
    # Without the nested input it would read, an extra key is left as pydantic reports it.
    encrypted = [("conn", "port")]
    keys = _EncryptedKeys((), encrypted, case_sensitive=False)
    assert not _extra_key_read_by_path(_ConnPathDb, ("conn",), keys, None)


# Each line with its decrypted value; the app loads every one of them. The model reads into
# the key's value by path, so it does not forbid the key.
_ALIAS_PATH_CASES: list[tuple[type[BaseSettings], str, str]] = [
    (_ConnPathSettings, "DB__CONN={secret}", '{"port": 5433}'),
    (_PortListSettings, "DB__PORTS={secret}", "[5433]"),
    (_ChoiceOrPathSettings, "DB__P={secret}", "5433"),
    # The path reads the encrypted key, and so uses ``conn`` (#1141).
    (_ConnPathSettings, "DB__CONN__PORT={secret}", "5433"),
    (_ConnPathSettings, "DB__CONN__HOST=x\nDB__CONN__PORT={secret}", "5433"),
    (_ConnPathDefaultSettings, "DB__CONN__PORT={secret}", "5433"),
    # ``port`` is missing by its first choice, ``p``, and read by its path (#1141).
    (_ChoiceOrPathSettings, "DB__CONN={secret}", '{"port": 5433}'),
    (_ChoiceOrPathSettings, "DB__CONN__PORT={secret}", "5433"),
]
_ALIAS_PATH_ENV = ("DB", "DB__CONN", "DB__CONN__PORT", "DB__PORTS", "DB__P")


@pytest.mark.parametrize(("settings_cls", "line", "plain"), _ALIAS_PATH_CASES)
def test_the_app_loads_each_alias_path_case(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    line: str,
    plain: str,
) -> None:
    """The verdict the next test expects is the app's, for the known gaps too."""
    _without_env(monkeypatch, *_ALIAS_PATH_ENV)

    assert _app_loads(settings_cls, tmp_path, line.format(secret=plain) + "\n") is True


@pytest.mark.parametrize(
    ("settings_cls", "line"), [(cls, line) for cls, line, _ in _ALIAS_PATH_CASES]
)
def test_encrypted_nested_key_an_alias_path_reads_passes(
    monkeypatch: pytest.MonkeyPatch, settings_cls: type[BaseSettings], line: str
) -> None:
    """An encrypted key that heads a model's ``AliasPath`` is declared, as the app reads it.

    ``DB__CONN=encrypted:...`` failed as ``conn: Extra inputs are not permitted`` under a
    model that reads ``conn.port``, a file the app loads. So did ``DB__CONN__PORT``, which
    the path reads, and ``DB__CONN`` failed as ``p: Field required``, the first of the
    field's choices, though the field reads it by its path (#1141).
    """
    _without_env(monkeypatch, *_ALIAS_PATH_ENV)

    result = _validate(settings_cls, line.format(secret=_dotenvx_ciphertext(8)) + "\n")

    assert result.valid is True, result.type_errors


@pytest.mark.parametrize(
    ("settings_cls", "line", "plain"),
    [
        # ``host`` is not on the path, which finds nothing, so ``conn`` stays an extra.
        (_ConnPathDefaultSettings, "DB__CONN__HOST={secret}", "x"),
        (_ChoiceOrPathSettings, "DB__CONN__OTHER={secret}", "x"),
        # The field reads ``p``, its first choice, so the path through ``conn`` is unused.
        (_ChoiceOrPathSettings, "DB__P=abc\nDB__CONN={secret}", '{"port": 5433}'),
        (_ChoiceOrPathSettings, "DB__P=1\nDB__CONN__PORT={secret}", "5433"),
        # A path reads ``0`` as an index and ``Port`` as written, which a variable's string
        # key ``0`` or ``port`` never is; the lax models once passed.
        (_PortListSettings, "DB__PORTS__0={secret}", "5433"),
        (_LaxPortListSettings, "DB__PORTS__0={secret}", "5433"),
        (_LaxCasedPathSettings, "DB__CONN__PORT={secret}", "5433"),
        # The key gives ``a`` its value, not ``b``, which is missing at ``p`` too.
        (_TwoReadersSettings, "DB__CONN__PORT={secret}", "5433"),
    ],
    ids=[
        "off-path-default",
        "off-path-missing",
        "first-choice-plain-bad",
        "first-choice-plain-extra",
        "index-strict",
        "index-lax",
        "cased-lax",
        "two-missing-readers",
    ],
)
def test_encrypted_nested_key_an_alias_path_cannot_read_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    line: str,
    plain: str,
) -> None:
    """An encrypted key the model's path would not read excuses nothing (#1141)."""
    _without_env(monkeypatch, *_ALIAS_PATH_ENV)

    assert _app_loads(settings_cls, tmp_path, line.format(secret=plain) + "\n") is False
    result = _validate(settings_cls, line.format(secret=_dotenvx_ciphertext(8)) + "\n")

    assert result.valid is False, result.type_errors
    assert "db" in result.type_errors


# Fields the settings model itself reads from inside a JSON value, by a multi-part AliasPath.
class _PathTokenSettings(BaseSettings):
    token: str = Field(validation_alias=AliasPath("PAYLOAD", "token"))


class _PathTokenDefaultSettings(BaseSettings):
    token: str = Field(default="x", validation_alias=AliasPath("PAYLOAD", "token"))


class _NestedPathPortSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    port: int = Field(default=1, validation_alias=AliasPath("PAYLOAD", "port"))


class _NestedPathTokenSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    token: str = Field(validation_alias=AliasPath("PAYLOAD", "token"))


class _TokenThenPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    token: str = Field(validation_alias=AliasChoices("TOKEN", AliasPath("PAYLOAD", "token")))


class _PathThenTokenSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    token: str = Field(validation_alias=AliasChoices(AliasPath("PAYLOAD", "token"), "TOKEN"))


class _PathByNameSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", extra="ignore", populate_by_name=True
    )
    token: str = Field(validation_alias=AliasPath("PAYLOAD", "token"))


class _PathNoDecodingSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", extra="ignore", enable_decoding=False
    )
    token: str = Field(validation_alias=AliasPath("PAYLOAD", "token"))


class _PrefixedPathSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", extra="ignore", env_prefix="APP_", env_prefix_target="all"
    )
    token: str = Field(validation_alias=AliasPath("PAYLOAD", "token"))


class _IndexPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    port: int = Field(validation_alias=AliasPath("PORTS", 0))


class _DeepPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    port: int = Field(validation_alias=AliasPath("PAYLOAD", "db", "port"))


class _CasedPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    token: str = Field(validation_alias=AliasPath("PAYLOAD", "Token"))


class _NilPathSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_nested_delimiter="__", extra="ignore", env_parse_none_str="NIL"
    )
    token: str = Field(default="d", validation_alias=AliasPath("PAYLOAD", "token"))


class _UnionPathSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    values_: list[int] | str = Field(default="d", validation_alias=AliasPath("PAYLOAD", "vals"))


class _DictPathSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    db: dict[str, int] = Field(validation_alias=AliasPath("PAYLOAD", "db"))


class _DictIndexPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    db: dict[str, int] = Field(validation_alias=AliasPath("PORTS", 0))


_PATH_ENV = ("PAYLOAD", "PORTS", "TOKEN", "APP_PAYLOAD")


@pytest.mark.parametrize(
    "case",
    [
        # The app JSON-decodes the variable and fails to start when it is not JSON.
        _AppCase(_PathTokenSettings, ["PAYLOAD=abc"], "", False),
        _AppCase(_PathTokenDefaultSettings, ["PAYLOAD=abc"], "", False),
        _AppCase(_PathTokenSettings, ['PAYLOAD={{"token":"abc"}}'], "", True),
        # The decoded value is checked, not the JSON text: ``{"port":5}`` is no int.
        _AppCase(_NestedPathPortSettings, ['PAYLOAD={{"port":5}}'], "", True),
        _AppCase(_IndexPathSettings, ["PORTS=[5]"], "", True),
        _AppCase(_DictPathSettings, ['PAYLOAD={{"db":{{"x":1}}}}'], "", True),
        # Under ``env_nested_delimiter`` the nested variables merge into the decoded value.
        _AppCase(_NestedPathPortSettings, ["PAYLOAD__PORT=abc"], "", False),
        _AppCase(_NestedPathTokenSettings, ["PAYLOAD__TOKEN=abc"], "", True),
        _AppCase(_NestedPathTokenSettings, ['PAYLOAD={{"x":1}}', "PAYLOAD__TOKEN=abc"], "", True),
        _AppCase(_NestedPathTokenSettings, ["PAYLOAD=abc", "PAYLOAD__TOKEN=abc"], "", False),
        _AppCase(_DeepPathSettings, ["PAYLOAD__DB__PORT=5"], "", True),
        _AppCase(_DeepPathSettings, ["PAYLOAD__DB__PORT=x"], "", False),
        _AppCase(_PrefixedPathSettings, ["APP_PAYLOAD__TOKEN=abc"], "", True),
        # A key read from a variable is a string, which an index or ``Token`` never matches.
        _AppCase(_IndexPathSettings, ["PORTS__0=5"], "", False),
        _AppCase(_CasedPathSettings, ["PAYLOAD__TOKEN=abc"], "", False),
        # The source merges them only when it reads the field by the path: by the name the
        # file sets, else by the last of the field's names.
        _AppCase(_TokenThenPathSettings, ["PAYLOAD__TOKEN=abc"], "", True),
        _AppCase(_PathThenTokenSettings, ["PAYLOAD__TOKEN=abc"], "", False),
        _AppCase(_PathByNameSettings, ["PAYLOAD__TOKEN=abc"], "", False),
        # ``enable_decoding=False`` gives the model the JSON text, but still merges.
        _AppCase(_PathNoDecodingSettings, ['PAYLOAD={{"token":"a"}}'], "", False),
        _AppCase(_PathNoDecodingSettings, ["PAYLOAD__TOKEN=abc"], "", True),
        # ``NIL`` is None, which holds no ``token``; a union with ``str`` takes bad JSON raw.
        _AppCase(_NilPathSettings, ["PAYLOAD=NIL"], "", True),
        _AppCase(_NilPathSettings, ["PAYLOAD__TOKEN=NIL"], "", False),
        _AppCase(_UnionPathSettings, ['PAYLOAD={{"vals":[1]}}'], "", True),
        _AppCase(_UnionPathSettings, ["PAYLOAD=abc"], "", True),
        # An encrypted nested variable is the value at its key, unless the path cannot read it.
        _AppCase(_NestedPathTokenSettings, ["PAYLOAD__TOKEN={secret}"], "abc", True),
        _AppCase(_DeepPathSettings, ["PAYLOAD__DB__PORT={secret}"], "5", True),
        _AppCase(_IndexPathSettings, ["PORTS__0={secret}"], "5", False),
        _AppCase(_CasedPathSettings, ["PAYLOAD__TOKEN={secret}"], "abc", False),
        # A complex field read by a path matches its keys exactly too (#1171 review).
        _AppCase(_DictIndexPathSettings, ["PORTS__0={secret}"], '{"x": 1}', False),
    ],
    ids=[
        "not-json",
        "not-json-default",
        "json",
        "json-not-int",
        "json-list-index",
        "json-dict",
        "nested-not-int",
        "nested-required",
        "nested-merged-into-json",
        "nested-beside-not-json",
        "nested-deep",
        "nested-deep-not-int",
        "nested-prefixed",
        "nested-index",
        "nested-cased",
        "choice-path-last",
        "choice-path-first",
        "path-by-name",
        "no-decoding-json",
        "no-decoding-nested",
        "none-text",
        "nested-none-text",
        "union-json",
        "union-not-json",
        "encrypted-nested",
        "encrypted-nested-deep",
        "encrypted-nested-index",
        "encrypted-nested-cased",
        "encrypted-nested-index-complex",
    ],
)
def test_alias_path_value_is_decoded_and_merged_as_the_app_reads_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> None:
    """A field read from inside a JSON value is fed the value the env source gives (#1133).

    validate passed ``PAYLOAD=abc``, which the app fails to decode, when the field has a
    default; it judged the JSON text as the field's own value; and it reported a field
    read from ``PAYLOAD__TOKEN`` missing and left ``PAYLOAD__PORT=abc`` unchecked.
    """
    _without_env(monkeypatch, *_PATH_ENV)
    lines = "\n".join(case.lines) + "\n"

    assert _app_loads(case.settings_cls, tmp_path, lines.format(secret=case.plain)) is (
        case.app_loads
    )
    result = _validate(case.settings_cls, lines.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is case.app_loads, (result.missing_required, result.type_errors)


class _ForbidSocketDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    socket: str


# A union member reads ``conn.port`` by a path.
class _UnionPathMemberSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _ConnPathDb | _ForbidSocketDb


class _LocByNameDb(BaseModel):
    model_config = ConfigDict(loc_by_alias=False)
    port: int = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))


class _LocByNameSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _LocByNameDb


# Both fields read ``db``; only ``db`` has a length limit, and ``other`` reads ``int`` keys.
class _LimitOnNamedReaderSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__", extra="ignore")
    db: dict[str, str] = Field(min_length=2)
    other: dict[int, str] = Field(default_factory=dict, alias="db")


# ``token``'s variable ``DB`` writes the key ``db`` over the value ``APP_DB`` gives ``db``.
class _PathWriterSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", extra="ignore")
    db: dict[str, int] = Field(default_factory=dict)
    token: str = Field("none", validation_alias=AliasPath("db", "token"))


# ``other`` reads ``PAYLOAD.other`` when the input has it, and only otherwise ``db``.
class _ResolvedPathChoiceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, str] = Field(min_length=2)
    other: dict[int, str] = Field(
        default_factory=dict, validation_alias=AliasChoices(AliasPath("PAYLOAD", "other"), "db")
    )


# ``other`` reads ``db`` when ``LEGACY_DB`` decodes to null, which leaves its key unset.
class _NullableChoiceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: dict[str, str] = Field(default_factory=dict)
    other: dict[int, str] = Field(
        default_factory=dict, min_length=2, validation_alias=AliasChoices("legacy_db", "db")
    )


# Shapes validate still judges unlike the app, each filed: the case, and why.
_FILED_GAPS: dict[str, tuple[_AppCase, str]] = {
    "union-member-path": (
        _AppCase(_UnionPathMemberSettings, ["DB__CONN__PORT={secret}"], "5433", True),
        "a union member's AliasPath is not judged (a known limit)",
    ),
    "loc-by-name": (
        _AppCase(_LocByNameSettings, ["DB__CONN={secret}"], '{"port": 5433}', True),
        "loc_by_alias=False puts a missing field at its name (a known limit)",
    ),
    "reader-cannot-raise": (
        _AppCase(_LimitOnNamedReaderSettings, ["APP_DB__1=x", "APP_DB__+1={secret}"], "y", True),
        "a reader whose type cannot raise an error judges it (a known limit)",
    ),
    "path-writer-over-an-earlier-value": (
        _AppCase(
            _PathWriterSettings, ['APP_DB={{"a": "1"}}', "DB={secret}"], '{"token": "t"}', False
        ),
        "an encrypted AliasPath variable written over an earlier field's key (a known limit)",
    ),
    "resolved-path-choice": (
        _AppCase(
            _ResolvedPathChoiceSettings,
            ['PAYLOAD={{"other": {{"5": "x"}}}}', "DB__1=x", "DB__+1={secret}"],
            "y",
            True,
        ),
        "a later choice still reads when an earlier AliasPath resolves (a known limit)",
    ),
    "first-choice-may-be-null": (
        _AppCase(
            _NullableChoiceSettings,
            ["LEGACY_DB={secret}", "DB__1=x", "DB__+1={secret}"],
            "null",
            False,
        ),
        "an encrypted first choice that can decrypt to null (a known limit)",
    ),
}


def _gap_lines(case: _AppCase, secret: str) -> str:
    return ("\n".join(case.lines) + "\n").format(secret=secret)


@pytest.mark.parametrize("case", [case for case, _ in _FILED_GAPS.values()], ids=list(_FILED_GAPS))
def test_the_app_s_verdict_on_each_filed_alias_shape(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> None:
    """The app's own verdict on each filed shape, unmarked: a change in it fails here, not as
    the expected failure of the validate test below (#1171 review)."""
    _without_env(monkeypatch, "DB", "APP_DB", "LEGACY_DB", "PAYLOAD")

    assert _app_loads(case.settings_cls, tmp_path, _gap_lines(case, case.plain)) is case.app_loads


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(case, marks=pytest.mark.xfail(strict=False, reason=reason), id=name)
        for name, (case, reason) in _FILED_GAPS.items()
    ],
)
def test_validate_judges_each_filed_alias_shape_as_the_app_does(
    monkeypatch: pytest.MonkeyPatch, case: _AppCase
) -> None:
    """validate's verdict on each filed shape, which should be the app's (#1171 review)."""
    _without_env(monkeypatch, "DB", "APP_DB", "LEGACY_DB", "PAYLOAD")

    result = _validate(case.settings_cls, _gap_lines(case, _dotenvx_ciphertext(8)))

    assert result.valid is case.app_loads, result.type_errors


class _SensitivePathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    api_key: str = Field(
        validation_alias=AliasPath("CONFIG", "value"), json_schema_extra={"sensitive": True}
    )


def test_the_app_reads_a_nested_variable_as_a_sensitive_path_field(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The app reads ``CONFIG__VALUE`` as the sensitive ``api_key`` (the control for #1180)."""
    _without_env(monkeypatch, "CONFIG")
    env_file = tmp_path / ".env"
    env_file.write_text("CONFIG__VALUE=s3cr3t-one\n", encoding="utf-8")

    assert _SensitivePathSettings(_env_file=env_file).api_key == "s3cr3t-one"


_NOT_SENSITIVE_1180 = "a sensitive AliasPath field's nested variable is not sensitive (see #1180)"


@pytest.mark.xfail(strict=False, reason=_NOT_SENSITIVE_1180)
def test_validate_takes_a_sensitive_path_field_s_nested_variable_as_a_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate counts the plaintext ``CONFIG__VALUE`` as an unencrypted secret."""
    _without_env(monkeypatch, "CONFIG")
    schema = SchemaLoader().extract_metadata(_SensitivePathSettings)

    result = Validator().validate(EnvParser().parse_string("CONFIG__VALUE=s3cr3t-one\n"), schema)

    assert "api_key" in result.unencrypted_secrets


@pytest.mark.xfail(strict=False, reason=_NOT_SENSITIVE_1180)
def test_diff_masks_a_sensitive_path_field_s_nested_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """diff marks the changed ``CONFIG__VALUE`` sensitive, so it prints it masked."""
    _without_env(monkeypatch, "CONFIG")
    schema = SchemaLoader().extract_metadata(_SensitivePathSettings)
    one = EnvParser().parse_string("CONFIG__VALUE=s3cr3t-one\n")

    diff = DiffEngine().diff(one, EnvParser().parse_string("CONFIG__VALUE=s3cr3t-two\n"), schema)

    assert [d.is_sensitive for d in diff.differences] == [True]


def test_only_a_model_says_how_it_reads_a_field_the_file_does_not_set() -> None:
    """Without the model class, validate cannot tell the field's last name: it merges nothing."""
    from dataclasses import replace

    from envdrift.core.validator import _reads_unset_field_by_path

    schema = SchemaLoader().extract_metadata(_NestedPathTokenSettings)
    field_meta = schema.fields["token"]

    assert _reads_unset_field_by_path(field_meta, schema) is True
    assert _reads_unset_field_by_path(field_meta, replace(schema, model_class=None)) is False


def test_alias_path_value_that_is_not_json_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    """The app fails to start on it, so validate fails the file, saying why (#1133).

    The value may be a secret, and ``validate --ci`` prints the message to its logs: it says
    where the JSON breaks, never what the value holds (#1171 review).
    """
    _without_env(monkeypatch, *_PATH_ENV)
    value = "s3cr3t-" + "not-json"

    result = _validate(_PathTokenDefaultSettings, f"PAYLOAD={value}\n")

    message = " ".join(result.type_errors["token"].split())
    assert result.valid is False
    assert "Expected valid JSON in PAYLOAD" in message, message
    assert "line 1, column 1" in message, message
    assert "s3cr3t" not in message, message


# ``PAYLOAD.a`` is a list for ``items`` and holds ``b`` for ``inner``, so no JSON serves both,
# and two fields read ``PAYLOAD`` whole as two types, which makes it a shared key.
class _SharedLaidOutSettings(BaseSettings):
    items: list[str] = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a")
    )
    inner: str = Field(
        default_factory=_raise_error, validation_alias=AliasPath("PAYLOAD", "a", "b")
    )
    whole: dict[str, Any] = Field(default_factory=dict, validation_alias="PAYLOAD")
    mapping: dict[str, object] = Field(default_factory=dict, validation_alias="PAYLOAD")


def test_an_error_against_a_layout_at_a_shared_key_is_excused_by_no_reader(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """No decrypted ``PAYLOAD`` loads, so validate fails the file (#1171 review).

    Judged as a shared key's, the list's error on the mapping laid out for ``inner`` was
    excused, since both fields that read ``PAYLOAD`` whole are left out, and validate passed.
    """
    _without_env(monkeypatch, "PAYLOAD")
    shapes = ('{"a": {"b": "x"}}', '{"a": ["x"]}', "{}")
    assert not any(_app_loads_payload(_SharedLaidOutSettings, tmp_path, s) for s in shapes)

    result = _validate(_SharedLaidOutSettings, f"PAYLOAD={_dotenvx_ciphertext(8)}\n")

    assert result.valid is False
    assert "no shape validate tried" in " ".join(str(result.type_errors).split())


class _CapitalizedStepSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__")
    payload: dict[str, str] = Field(default_factory=dict)
    token: str = Field(validation_alias=AliasPath("payload", "Token"))


class _LowercaseStepSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_nested_delimiter="__")
    payload: dict[str, str] = Field(default_factory=dict)
    token: str = Field(validation_alias=AliasPath("payload", "token"))


@pytest.mark.parametrize(
    ("settings_cls", "app_loads"),
    [(_CapitalizedStepSettings, False), (_LowercaseStepSettings, True)],
    ids=["capitalized-step", "lowercase-step"],
)
def test_a_path_step_is_matched_as_written_under_the_key_s_writer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    app_loads: bool,
) -> None:
    """``payload`` writes the key that ``token`` reads into, and the encrypted key is ``token``.

    The source lowercases ``APP_PAYLOAD__TOKEN``'s key, so ``Token`` misses it and the app
    fails. Judged under ``payload``, the writer, ``Token`` was folded to ``token`` and excused
    (#1171 review). A lowercase step still reads the encrypted key.
    """
    _without_env(monkeypatch, "PAYLOAD", "APP_PAYLOAD")
    lines = "PAYLOAD=null\nAPP_PAYLOAD__TOKEN={secret}\n"
    assert _app_loads(settings_cls, tmp_path, lines.format(secret="t")) is app_loads

    result = _validate(settings_cls, lines.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is app_loads, result.type_errors


class _DefaultedChoiceDb(BaseModel):
    port: str = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))
    label: str = Field("d", validation_alias=AliasChoices("p", "q"))


class _DefaultedChoiceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _DefaultedChoiceDb


def test_a_defaulted_field_at_the_same_first_choice_is_not_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Only ``port`` is missing at ``p``: ``label`` takes its default (#1171 review).

    Counted as missing there too, ``label`` kept the encrypted ``DB__CONN__PORT`` that ``port``
    reads from excusing the error, and validate failed a file the app loads.
    """
    case = _AppCase(_DefaultedChoiceSettings, ["DB__CONN__PORT={secret}"], "5433", True)

    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is True, result.type_errors


class _StrictChoiceOrPathDb(BaseModel):
    model_config = ConfigDict(extra="forbid")
    port: int = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))


class _StrictChoiceOrPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _StrictChoiceOrPathDb


# ``conn`` is a mapping field of its own, so the source decodes ``DB__CONN``'s JSON into one.
class _MappingConnDb(BaseModel):
    conn: dict[str, str] = Field(default_factory=dict)
    port: int = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))


class _MappingConnSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _MappingConnDb


# Ignores extra keys, so a JSON key ``CONN`` beside the variables' ``conn`` is no error.
class _LenientChoiceOrPathDb(BaseModel):
    port: int = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))


class _LenientChoiceOrPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _LenientChoiceOrPathDb


class _OuterDb(BaseModel):
    outer: _LenientChoiceOrPathDb


class _OuterChoiceOrPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _OuterDb


@pytest.mark.parametrize(
    "case",
    [
        _AppCase(
            _StrictChoiceOrPathSettings, ["DB__CONN=null", "DB__CONN__PORT={secret}"], "5433", False
        ),
        _AppCase(_StrictChoiceOrPathSettings, ["DB__CONN__PORT={secret}"], "5433", True),
        _AppCase(
            _MappingConnSettings,
            ['DB__CONN={{"host": "x"}}', "DB__CONN__PORT={secret}"],
            "5433",
            True,
        ),
        _AppCase(
            _LenientChoiceOrPathSettings,
            ['DB={{"CONN": "null"}}', "DB__CONN__PORT={secret}"],
            "5433",
            True,
        ),
        _AppCase(
            _LenientChoiceOrPathSettings,
            ['DB={{"conn": "null"}}', "DB__CONN__PORT={secret}"],
            "5433",
            True,
        ),
        _AppCase(
            _OuterChoiceOrPathSettings,
            ['DB__OUTER={{"conn": "null"}}', "DB__OUTER__CONN__PORT={secret}"],
            "5433",
            False,
        ),
        _AppCase(
            _OuterChoiceOrPathSettings,
            ['DB={{"outer": {{"conn": "null"}}}}', "DB__OUTER__CONN__PORT={secret}"],
            "5433",
            True,
        ),
        _AppCase(
            _OuterChoiceOrPathSettings,
            [
                'DB={{"outer": {{"conn": "null"}}}}',
                'DB__OUTER={{"x": "1"}}',
                "DB__OUTER__CONN__PORT={secret}",
            ],
            "5433",
            True,
        ),
        _AppCase(
            _OuterChoiceOrPathSettings,
            [
                'DB={{"outer": {{"conn": "null"}}}}',
                "DB__OUTER__CONN__PORT={secret}",
                'DB__OUTER={{"x": "1"}}',
            ],
            "5433",
            False,
        ),
        _AppCase(
            _OuterChoiceOrPathSettings,
            ["DB__OUTER=not-json", "DB__OUTER__CONN__PORT={secret}"],
            "5433",
            False,
        ),
    ],
    ids=[
        "text-parent-blocks-the-write",
        "no-parent",
        "mapping-parent-takes-the-write",
        "json-key-in-another-case",
        "json-value-under-the-variables",
        "json-a-variable-holds-blocks-the-write",
        "field-json-under-the-variables-below-a-model",
        "field-json-scalar-under-a-variable-s-mapping",
        "variable-s-mapping-written-over-the-child",
        "a-variable-the-source-cannot-decode",
    ],
)
def test_an_encrypted_child_counts_only_where_the_source_writes_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> None:
    """``DB__CONN=null`` leaves ``conn`` the text ``null``, so the source skips ``port``.

    The encrypted ``DB__CONN__PORT`` still excused ``p`` missing and ``conn`` extra, and validate
    passed a file the app rejects (#1171 review). Where ``conn`` is absent, or a mapping the
    source writes ``port`` into, it still counts. So it does under ``conn`` in the field's own
    JSON, in any case: the source merges the variables over it, and keeps a JSON key ``CONN``
    apart from their ``conn``, while validate folded the one into the other and failed a file
    the app loads (#1171 review). What the source writes is judged on the variables alone: a
    variable's mapping at ``outer`` once made the field's own ``outer.conn`` text count as
    theirs, and a file the app loads failed; a later one still writes over the child.
    """
    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is case.app_loads, result.type_errors


class _IndexedConn(BaseModel):
    port: int

    @model_validator(mode="before")
    @classmethod
    def _read_port(cls, data: Any) -> Any:
        return {**data, "port": data["port"]}  # indexes what it gets, as an app's check may


class _IndexedConnDb(BaseModel):
    conn: _IndexedConn


class _StrictIndexedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", strict=True)
    db: _IndexedConnDb


def test_a_probe_that_trips_a_check_of_the_model_s_own_does_not_end_validate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Under ``strict=True`` the source coerced the probe for ``DB__CONN`` through ``conn``'s
    type, whose ``mode="before"`` validator indexed it and raised ``TypeError`` out of
    validate, so no result came back (#1171 review).

    validate now returns one. The app loads the file, and validate fails it as main does:
    ``conn``'s own validator reads the encrypted value, which validate cannot give it.
    """
    case = _AppCase(_StrictIndexedSettings, ["DB__CONN={secret}"], '{"port": 5433}', True)

    result = _app_case_result(monkeypatch, tmp_path, case)

    assert isinstance(result, ValidationResult)
    assert result.valid is False
    reason = " ".join(str(result.type_errors.get("db")).split())
    assert "the model's own validators could not run" in reason, result.type_errors


class _UnionPortPathSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    port: int | float = Field(validation_alias=AliasPath("PAYLOAD", "port"))


@pytest.mark.parametrize(
    ("port", "app_loads"), [("bad", False), ("5", True)], ids=["no-member-takes-it", "int-takes-it"]
)
def test_a_union_member_s_tag_is_found_after_the_alias_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, port: str, app_loads: bool
) -> None:
    """pydantic tags the member after the path: ``("PAYLOAD", "port", "int")``.

    The tag was taken from right after the key, which removed ``port`` instead, and the
    encrypted ``PAYLOAD__INT`` and ``PAYLOAD__FLOAT`` excused the error: validate passed a file
    the app rejects (#1171 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    lines = (
        f'PAYLOAD={{{{"port": "{port}"}}}}\nPAYLOAD__INT={{secret}}\nPAYLOAD__FLOAT={{secret}}\n'
    )
    assert _app_loads(_UnionPortPathSettings, tmp_path, lines.format(secret="1")) is app_loads

    result = _validate(_UnionPortPathSettings, lines.format(secret=_dotenvx_ciphertext(8)))

    assert result.valid is app_loads, result.type_errors


class a(BaseModel):  # noqa: N801 - pydantic tags a union member by its class name
    x: int


class b(BaseModel):  # noqa: N801
    x: int


class _OverlappingPathsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    u: a | b = Field(
        validation_alias=AliasChoices(
            AliasPath("PAYLOAD", "port"), AliasPath("PAYLOAD", "port", "a")
        )
    )


@pytest.mark.parametrize(
    ("x", "app_loads"), [("bad", False), ("5", True)], ids=["no-member-takes-x", "a-takes-x"]
)
def test_a_union_member_s_tag_follows_the_alias_path_the_model_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, x: str, app_loads: bool
) -> None:
    """``u`` reads ``PAYLOAD.port``, its first choice, so its members' tags follow ``port``.

    The longest choice along the error's location, the unread ``AliasPath("PAYLOAD", "port",
    "a")``, was taken for the one read: ``x`` came out as the tag of member ``a``, and the
    encrypted ``PAYLOAD__PORT__A`` excused the error, so validate passed a file the app
    rejects (#1171 review).
    """
    _without_env(monkeypatch, "PAYLOAD")
    payload = 'PAYLOAD={"port": {"x": "' + x + '"}}\n'
    assert (
        _app_loads(_OverlappingPathsSettings, tmp_path, payload + 'PAYLOAD__PORT__A={"x": 1}\n')
        is app_loads
    )

    result = _validate(
        _OverlappingPathsSettings, payload + f"PAYLOAD__PORT__A={_dotenvx_ciphertext(8)}\n"
    )

    assert result.valid is app_loads, result.type_errors


class _OverlappingPathsWithMetaSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")
    u: a | b = Field(
        validation_alias=AliasChoices(
            AliasPath("PAYLOAD", "port"), AliasPath("PAYLOAD", "port", "a")
        )
    )
    label: str = Field(default_factory=_raise_error, validation_alias=AliasPath("META", "label"))


def test_each_layout_s_union_errors_are_judged_with_its_own_input(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The layout search for ``META`` judged a candidate before the model's input was known.

    ``_member_at`` then took the longest choice along ``PAYLOAD.port.a.x``, dropped ``x`` as
    member ``a``'s tag, and the encrypted ``PAYLOAD__PORT__A`` excused the error, so the search
    took a candidate the final judgment rejects (#1171 review). Each candidate is now judged
    with the input it was built from, as the final judgment is.
    """
    from envdrift.core import validator as validator_module

    verdicts: list[bool] = []
    loads = validator_module._LayoutTrial.loads

    def recorded(self: Any, outcome: Any) -> bool:
        verdicts.append(loads(self, outcome))
        return verdicts[-1]

    monkeypatch.setattr(validator_module._LayoutTrial, "loads", recorded)
    _without_env(monkeypatch, "PAYLOAD", "META")
    payload = 'PAYLOAD={"port": {"x": "bad"}}\n'
    plain = payload + 'PAYLOAD__PORT__A={"x": 1}\nMETA={"label": "l"}\n'
    assert not _app_loads(_OverlappingPathsWithMetaSettings, tmp_path, plain)
    secret = _dotenvx_ciphertext(8)

    result = _validate(
        _OverlappingPathsWithMetaSettings,
        payload + f"PAYLOAD__PORT__A={secret}\nMETA={secret}\n",
    )

    assert result.valid is False
    assert verdicts, "no layout was tried"
    assert not any(verdicts), verdicts


class _SwappedPayloadSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    payload: str = Field(validation_alias="PAYLOAD")
    port: int = Field(0, validation_alias=AliasPath("PAYLOAD", "port"))

    @model_validator(mode="before")
    @classmethod
    def _swap(cls, data: Any) -> Any:
        return {**data, "PAYLOAD": {"port": "bad"}}


def test_an_encrypted_stand_in_in_the_model_s_input_is_not_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A stand-in for the encrypted ``PAYLOAD`` sat in the model's input (#1171 review).

    Looking for the alias choice the model read, ``_member_at`` read its type with
    ``isinstance``, which raised ``_EncryptedValueReadError`` out of validate: the file got no
    result, and later files were not checked. A stand-in now ends a path that stops at it.
    """
    _without_env(monkeypatch, "PAYLOAD")
    assert not _app_loads(_SwappedPayloadSettings, tmp_path, 'PAYLOAD={"port": 5}\n')

    result = _validate(_SwappedPayloadSettings, f"PAYLOAD={_dotenvx_ciphertext(8)}\n")

    assert result.valid is False
    assert result.type_errors, result


class _OtherChoiceDb(BaseModel):
    port: str = Field(validation_alias=AliasChoices("p", AliasPath("conn", "port")))
    label: str = Field(validation_alias=AliasChoices("p", "q"))


class _OtherChoiceSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    db: _OtherChoiceDb


@pytest.mark.parametrize(
    "case",
    [
        _AppCase(_OtherChoiceSettings, ["DB__Q=7", "DB__CONN__PORT={secret}"], "5433", True),
        _AppCase(_OtherChoiceSettings, ["DB__CONN__PORT={secret}"], "5433", False),
    ],
    ids=["read-by-another-choice", "missing-too"],
)
def test_a_field_another_of_whose_choices_is_set_is_not_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: _AppCase
) -> None:
    """``label`` reads ``DB__Q``, so only ``port`` is missing at ``p`` (#1171 review).

    Counted as missing too, ``label`` kept the encrypted ``DB__CONN__PORT`` that ``port`` reads
    from excusing the error, and validate failed a file the app loads. Without ``DB__Q`` both
    are missing, and the file fails.
    """
    result = _app_case_result(monkeypatch, tmp_path, case)

    assert result.valid is case.app_loads, result.type_errors


class _DeepPathSettings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")
    port: int = Field(0, validation_alias=AliasPath("PAYLOAD", "port"))


def test_a_value_nested_too_deeply_to_parse_fails_its_field(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``json.loads`` raises ``RecursionError`` on it, which ended validate (#1171 review).

    The app fails to start on it; validate now fails the field, naming no value.
    """
    _without_env(monkeypatch, "PAYLOAD")
    deep = "[" * 200000 + "]" * 200000
    assert not _app_loads_payload(_DeepPathSettings, tmp_path, deep)

    result = _validate(_DeepPathSettings, f"PAYLOAD={deep}\n")

    message = " ".join(result.type_errors["port"].split())
    assert result.valid is False
    assert "Expected valid JSON in PAYLOAD" in message, message
    assert "[[" not in message, message


class _DeepListSettings(BaseSettings):
    deep: list[Any] = Field(default_factory=list)


class _DeepBesideSecretSettings(BaseSettings):
    deep: list[Any] = Field(default_factory=list)
    token: str = "none"

    @model_validator(mode="after")
    def _one_item_at_most(self) -> _DeepBesideSecretSettings:
        if len(self.deep) > 1:
            raise ValueError("deep takes one item at most")
        return self


class _DeepNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__")
    deep: dict[str, Any] = Field(default_factory=dict)


def _nested_list(depth: int) -> str:
    return "[" * depth + "]" * depth


@pytest.mark.parametrize(
    ("depth", "loads"),
    [
        # copy.deepcopy raised from about 500 levels, far below what any json.loads parses.
        (600, True),
        # Python 3.11's json.loads raises RecursionError here, and 3.14's parses.
        (5000, None),
        (200000, False),
    ],
)
def test_a_deeply_nested_json_value_gets_the_app_s_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, depth: int, loads: bool | None
) -> None:
    """validate raised ``RecursionError`` on it, and checked no later file (#1201).

    It copied the model's input, which no check reads unless a value is encrypted, and the
    copy raised on a value the app loads. A value this Python's ``json.loads`` cannot parse
    stops the app with the same error: validate fails its field, naming no value.
    """
    _without_env(monkeypatch, "DEEP")
    text = f"DEEP={_nested_list(depth)}\n"
    app_loads = _app_loads(_DeepListSettings, tmp_path, text)
    assert loads in (None, app_loads)

    result = _validate(_DeepListSettings, text)

    assert result.valid is app_loads, sorted(result.type_errors)
    assert sorted(result.type_errors) == ([] if app_loads else ["deep"])
    assert "[[" not in " ".join(result.type_errors.values())


class _NamedLikeAScalar(BaseModel):
    """A model the field's own message is kept for: only its name is a scalar's."""

    items: list[Any] = Field(default_factory=list)


_NamedLikeAScalar.__name__ = "int"


class _ScalarNamedModelSettings(BaseSettings):
    deep: _NamedLikeAScalar = Field(default_factory=_NamedLikeAScalar)


def test_a_model_named_like_a_scalar_keeps_the_message_that_names_no_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The friendly scalar message went by the type's name, and quotes the value (#1201).

    A model class named ``int`` got ``Expected integer, got '[[[[...'`` for a value nested
    too deeply to parse, in place of the message that names no value. The scalar messages
    are for the built-in types themselves.
    """
    _without_env(monkeypatch, "DEEP")
    text = f"DEEP={_nested_list(200000)}\n"
    assert _app_loads(_ScalarNamedModelSettings, tmp_path, text) is False

    result = _validate(_ScalarNamedModelSettings, text)

    message = " ".join(result.type_errors["deep"].split())
    assert result.valid is False
    assert "nested too deeply to parse" in message, message[:200]
    assert "[[" not in message, message[:200]


@pytest.mark.parametrize(
    ("settings_cls", "lines", "app_loads"),
    [
        # A model with a check of its own gets a stand-in for the encrypted TOKEN, and
        # validate copies its input to run that check again with the value None. The app
        # loads the file: validate cannot make the copy, so it cannot say so.
        (_DeepBesideSecretSettings, f"DEEP={_nested_list(600)}\nTOKEN={{secret}}\n", True),
        # The nested variable leaves the value's JSON to the model pass to decode.
        (
            _DeepNestedSettings,
            "DEEP=" + '{{"a":' * 200000 + "1" + "}}" * 200000 + "\nDEEP__B=1\n",
            False,
        ),
    ],
    ids=["copied-beside-a-stand-in", "decoded-in-the-model-pass"],
)
def test_a_deep_value_the_model_pass_cannot_handle_fails_the_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    lines: str,
    app_loads: bool,
) -> None:
    """A ``RecursionError`` in the model pass fails the file, unjudged, and names no value (#1201).

    validate cannot copy or decode the value there, so the model's validators do not run:
    that is no PASS, even for a file the app loads, and it must not end the run for the
    files after this one.
    """
    _without_env(monkeypatch, "DEEP", "TOKEN")
    assert _app_loads(settings_cls, tmp_path, lines.format(secret="t")) is app_loads

    result = _validate(settings_cls, lines.format(secret=_dotenvx_ciphertext(8)))

    message = " ".join(result.type_errors[MODEL_ERROR_KEY].split())
    assert result.valid is False
    assert "RecursionError" in message, message
    assert "could not judge this file" in message, message
    assert "[[" not in message and '{"a"' not in message, message


_DEEP_SCHEMA = """\
from typing import Any

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    deep: list[Any] = []
"""


def test_a_deep_value_in_one_file_does_not_end_the_run_for_the_next(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The command ended on the ``RecursionError``, with no result for any file (#1201)."""
    from typer.testing import CliRunner

    from envdrift.cli import app

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "200")
    _without_env(monkeypatch, "DEEP")
    (tmp_path / "deep_1201.py").write_text(_DEEP_SCHEMA, encoding="utf-8")
    (tmp_path / "deep.env").write_text(f"DEEP={_nested_list(200000)}\n", encoding="utf-8")
    (tmp_path / "flat.env").write_text("DEEP=[1]\n", encoding="utf-8")

    result = CliRunner().invoke(
        app, ["validate", "deep.env", "flat.env", "--schema", "deep_1201:Settings", "--ci"]
    )

    output = " ".join(result.output.split())
    assert result.exit_code == 1, output[:2000]
    assert "deep: Expected valid JSON for complex type" in output, output[:2000]
    assert "nested too deeply to parse" in output, output[:2000]
    assert (output.count("Validation FAILED"), output.count("Validation PASSED")) == (1, 1)
    assert "[[" not in output


class _RawFallbackSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target="alias", extra="ignore")
    values_: list[int] | str = Field(default="x", alias="items")


@pytest.mark.parametrize(
    ("text1", "text2", "expected_drift"),
    [
        # A fallback hands the field the raw text: two different strings to the app.
        ("items=[1]\n", "items=[ 1 ]\n", True),
        ("items=[1]\n", "items=[1]\n", False),
        # The primary binding is JSON-decoded: both are [1] to the app.
        ("APP_items=[1]\n", "APP_items=[ 1 ]\n", False),
    ],
)
def test_diff_compares_a_raw_fallback_as_the_text_the_app_gets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    text1: str,
    text2: str,
    expected_drift: bool,
) -> None:
    _without_env(monkeypatch, "ITEMS", "APP_ITEMS", "VALUES_")
    app1 = tmp_path / "one.env"
    app2 = tmp_path / "two.env"
    app1.write_text(text1, encoding="utf-8")
    app2.write_text(text2, encoding="utf-8")
    loaded1 = _RawFallbackSettings(_env_file=str(app1))
    loaded2 = _RawFallbackSettings(_env_file=str(app2))
    assert (loaded1.values_ != loaded2.values_) is expected_drift

    schema = SchemaLoader().extract_metadata(_RawFallbackSettings)
    result = DiffEngine().diff(
        EnvParser().parse_string(text1), EnvParser().parse_string(text2), schema=schema
    )

    assert result.has_drift is expected_drift


class _SharedRawFallbackSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target="alias", extra="ignore")
    parsed: Json[list[int]] = Field(default_factory=list, alias="items")
    text: list[int] | str = Field(default="", alias="items")


def test_diff_compares_every_field_a_raw_fallback_sets_as_raw_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Both fields read ``items`` raw: ``text`` holds two strings, so the files drift.

    The second field was compared with JSON decoding, and only ``parsed`` reads the two the
    same, so ``diff`` reported no drift.
    """
    _without_env(monkeypatch, "ITEMS", "APP_ITEMS")
    app1 = tmp_path / "one.env"
    app2 = tmp_path / "two.env"
    app1.write_text("items=[1]\n", encoding="utf-8")
    app2.write_text("items=[ 1 ]\n", encoding="utf-8")
    loaded1 = _SharedRawFallbackSettings(_env_file=str(app1))
    loaded2 = _SharedRawFallbackSettings(_env_file=str(app2))
    assert loaded1.parsed == loaded2.parsed
    assert loaded1.text != loaded2.text

    schema = SchemaLoader().extract_metadata(_SharedRawFallbackSettings)
    result = DiffEngine().diff(
        EnvParser().parse_string("items=[1]\n"),
        EnvParser().parse_string("items=[ 1 ]\n"),
        schema=schema,
    )

    assert [(d.name, d.diff_type.value) for d in result.differences] == [("items", "changed")]

"""Regression tests for #953 and #1128: pydantic-settings env-source option parity."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import pytest
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing_extensions import TypeAliasType

try:
    from pydantic_settings import ForceDecode, NoDecode
except ImportError:
    ForceDecode = None  # type: ignore[assignment]
    NoDecode = None  # type: ignore[assignment]

from envdrift.core.diff import DiffEngine
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import MODEL_ERROR_KEY, ValidationResult, Validator
from tests.validator_helpers import _dotenvx_ciphertext

_NEEDS_DECODE_ANNOTATIONS = pytest.mark.skipif(
    NoDecode is None or ForceDecode is None,
    reason="NoDecode/ForceDecode require pydantic-settings>=2.7",
)


def _real_app_starts(settings_cls: type[BaseSettings], env_path: Path) -> bool:
    try:
        settings_cls(_env_file=str(env_path))
    except Exception:
        return False
    return True


def _validate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    env_content: str,
) -> tuple[ValidationResult, bool]:
    import os

    schema = SchemaLoader().extract_metadata(settings_cls)
    candidate_names = set(settings_cls.model_fields)
    nested_prefixes: list[str] = []
    delim = schema.env_nested_delimiter
    for fm in schema.fields.values():
        candidate_names.update(fm.binding_names)
        candidate_names.update(fm.input_keys)
        candidate_names.update(env_name for env_name, _ in fm.dotenv_fallback_bindings)
        if delim:
            nested_prefixes.extend(f"{bname}{delim}".upper() for bname in fm.binding_names)
    upper_candidates = {c.upper() for c in candidate_names}
    for existing in list(os.environ):
        upper_existing = existing.upper()
        if upper_existing in upper_candidates or any(
            upper_existing.startswith(pref) for pref in nested_prefixes
        ):
            monkeypatch.delenv(existing, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(env_content, encoding="utf-8")

    env = EnvParser().parse(env_file)
    result = Validator().validate(env, schema, check_encryption=False)
    return result, _real_app_starts(settings_cls, env_file)


def _diff(tmp_path: Path, env1_text: str, env2_text: str, settings_cls: type[BaseSettings]):
    env1 = tmp_path / ".env.one"
    env2 = tmp_path / ".env.two"
    env1.write_text(env1_text, encoding="utf-8")
    env2.write_text(env2_text, encoding="utf-8")
    schema = SchemaLoader().extract_metadata(settings_cls)
    return DiffEngine().diff(EnvParser().parse(env1), EnvParser().parse(env2), schema=schema)


class _DbNoCustomValidators(BaseModel):
    PASSWORD: str = Field(default="", min_length=8)
    POOL_SIZE: Annotated[int, Field(ge=1)] = 5


class _PlainNestedSettings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="forbid")

    DATABASE: _DbNoCustomValidators


class TestNestedDelimiterParity:
    """#953: env_nested_delimiter, env_nested_max_split, overrides, and encrypted leaves."""

    def test_required_submodel_and_lookalike_extras(self, monkeypatch, tmp_path):
        class DatabaseSettings(BaseSettings):
            URL: str
            POOL_SIZE: int = 5

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", extra="forbid")

            DATABASE: DatabaseSettings

        for var in ("DATABASE", "DATABASE__URL", "DATABASE__POOL_SIZE", "DATABASEX_URL"):
            monkeypatch.delenv(var, raising=False)

        result, real_ok = _validate(
            monkeypatch,
            tmp_path,
            Settings,
            "DATABASE__URL=postgres://localhost/app\nDATABASE__POOL_SIZE=10\n",
        )
        assert real_ok is True
        assert result.valid is True
        assert result.missing_required == set()
        assert result.extra_vars == set()

        lookalike, lookalike_ok = _validate(
            monkeypatch,
            tmp_path,
            Settings,
            "DATABASE__URL=postgres://localhost/app\nDATABASEX_URL=extra\n",
        )
        assert lookalike_ok is False
        assert lookalike.valid is False
        assert lookalike.extra_vars == {"DATABASEX_URL"}

    def test_case_insensitive_lowercase_nested_model(self, monkeypatch, tmp_path):
        class LowerDb(BaseModel):
            url: str
            pool_size: int = 5

        class LowerSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", extra="forbid")

            database: LowerDb

        for var in ("DATABASE", "DATABASE__URL", "DATABASE__POOL_SIZE"):
            monkeypatch.delenv(var, raising=False)

        lower_res, lower_ok = _validate(
            monkeypatch,
            tmp_path,
            LowerSettings,
            "DATABASE__URL=postgres://localhost/app\nDATABASE__POOL_SIZE=10\n",
        )
        assert lower_ok is True
        assert lower_res.valid is True, lower_res.type_errors

    def test_invalid_or_missing_nested_leaf_fails(self, monkeypatch, tmp_path):
        class Database(BaseModel):
            model_config = ConfigDict(extra="forbid")

            URL: str = "sqlite:///local.db"
            POOL_SIZE: int = 5

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")

            DATABASE: Database = Database()

        for var in ("DATABASE", "DATABASE__URL", "DATABASE__POOL_SIZE", "DATABASE__UNKNOWN"):
            monkeypatch.delenv(var, raising=False)

        bad_int, real_ok = _validate(monkeypatch, tmp_path, Settings, "DATABASE__POOL_SIZE=ten\n")
        assert real_ok is False
        assert bad_int.valid is False
        assert "POOL_SIZE" in bad_int.type_errors["DATABASE"]

        bad_extra, extra_ok = _validate(
            monkeypatch, tmp_path, Settings, "DATABASE__UNKNOWN=surprise\n"
        )
        assert extra_ok is False
        assert bad_extra.valid is False
        assert "unknown" in bad_extra.type_errors["DATABASE"].lower()

        class RequiredUrlDb(BaseModel):
            URL: str
            POOL_SIZE: int = 5

        class RequiredLeafSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")

            DATABASE: RequiredUrlDb

        missing_leaf, leaf_ok = _validate(
            monkeypatch, tmp_path, RequiredLeafSettings, "DATABASE__POOL_SIZE=10\n"
        )
        assert leaf_ok is False
        assert missing_leaf.valid is False
        assert "URL" in missing_leaf.type_errors["DATABASE"]

    def test_env_nested_max_split_and_valid_override_of_parent_json(self, monkeypatch, tmp_path):
        class MaxSplitSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", env_nested_max_split=1)

            LABELS: dict[str, str]

        monkeypatch.delenv("LABELS__A__B", raising=False)
        split_res, split_ok = _validate(monkeypatch, tmp_path, MaxSplitSettings, "LABELS__A__B=v\n")
        assert split_ok is True
        assert split_res.valid is True

        # Greptile [31]: valid nested override replaces an invalid leaf in parent JSON.
        class PortDb(BaseModel):
            PORT: int

        class OverrideSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")

            DB: PortDb

        for var in ("DB", "DB__PORT"):
            monkeypatch.delenv(var, raising=False)

        overridden, real_override = _validate(
            monkeypatch,
            tmp_path,
            OverrideSettings,
            'DB={"PORT":"bad"}\nDB__PORT=5432\n',
        )
        assert real_override is True
        assert overridden.valid is True, overridden.type_errors

    def test_encrypted_nested_leaves_and_missing_required_sibling(self, tmp_path):
        cipher = _dotenvx_ciphertext(12)
        schema = SchemaLoader().extract_metadata(_PlainNestedSettings)

        env_ok = tmp_path / ".env.enc_ok"
        env_ok.write_text(
            f"DATABASE__PASSWORD={cipher}\nDATABASE__POOL_SIZE=10\n", encoding="utf-8"
        )
        res_ok = Validator().validate(EnvParser().parse(env_ok), schema, check_encryption=False)
        assert res_ok.valid is True, res_ok.type_errors

        env_bad_sibling = tmp_path / ".env.enc_bad"
        env_bad_sibling.write_text(
            f"DATABASE__PASSWORD={cipher}\nDATABASE__POOL_SIZE=0\n", encoding="utf-8"
        )
        res_bad = Validator().validate(
            EnvParser().parse(env_bad_sibling), schema, check_encryption=False
        )
        assert res_bad.valid is False
        assert "POOL_SIZE" in res_bad.type_errors["DATABASE"]

        # Greptile [30]: when all supplied nested leaves are encrypted, missing required
        # sibling fields (HOST) must still fail validation.
        class RequiredSiblingDb(BaseModel):
            PASSWORD: str
            HOST: str

        class RequiredSiblingSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")

            DB: RequiredSiblingDb

        env_missing_host = tmp_path / ".env.missing_host"
        env_missing_host.write_text(f"DB__PASSWORD={cipher}\n", encoding="utf-8")
        res_missing = Validator().validate(
            EnvParser().parse(env_missing_host),
            SchemaLoader().extract_metadata(RequiredSiblingSettings),
            check_encryption=False,
        )
        assert res_missing.valid is False
        assert "HOST" in res_missing.type_errors["DB"]

    def test_encrypted_nested_leaves_fail_closed_with_model_or_nested_validators(self, tmp_path):
        cipher = _dotenvx_ciphertext(12)
        env_ok = tmp_path / ".env.enc_ok"
        env_ok.write_text(
            f"DATABASE__PASSWORD={cipher}\nDATABASE__POOL_SIZE=10\n", encoding="utf-8"
        )

        class CheckedNestedSettings(_PlainNestedSettings):
            @model_validator(mode="after")
            def check_model(self):
                return self

        res_checked = Validator().validate(
            EnvParser().parse(env_ok),
            SchemaLoader().extract_metadata(CheckedNestedSettings),
            check_encryption=False,
        )
        assert res_checked.valid is False
        assert "DATABASE" in res_checked.type_errors

        # cubic [37]: nested BaseModel with @field_validator reading info.data fails closed.
        class DbWithSiblingFieldValidator(BaseModel):
            PASSWORD: str = ""
            POOL_SIZE: int = 5

            @field_validator("POOL_SIZE")
            @classmethod
            def check_pool_with_password(cls, v, info):
                if info.data.get("PASSWORD") == "strict" and v < 20:
                    raise ValueError("strict password requires pool >= 20")
                return v

        class NestedFieldValidatorSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")

            DATABASE: DbWithSiblingFieldValidator

        res_nested_fv = Validator().validate(
            EnvParser().parse(env_ok),
            SchemaLoader().extract_metadata(NestedFieldValidatorSettings),
            check_encryption=False,
        )
        assert res_nested_fv.valid is False
        assert "DATABASE" in res_nested_fv.type_errors

    def test_ciphertext_parent_still_validates_plaintext_nested_overrides(self, tmp_path):
        """Codex [51]: invalid plaintext nested override fails even when parent is ciphertext."""
        cipher = _dotenvx_ciphertext(16)
        schema = SchemaLoader().extract_metadata(_PlainNestedSettings)

        bad_override = tmp_path / ".env.cipher_parent_bad"
        bad_override.write_text(f"DATABASE={cipher}\nDATABASE__POOL_SIZE=0\n", encoding="utf-8")
        res_bad = Validator().validate(
            EnvParser().parse(bad_override), schema, check_encryption=False
        )
        assert res_bad.valid is False
        assert "POOL_SIZE" in res_bad.type_errors["DATABASE"]

        good_override = tmp_path / ".env.cipher_parent_ok"
        good_override.write_text(f"DATABASE={cipher}\nDATABASE__POOL_SIZE=10\n", encoding="utf-8")
        res_good = Validator().validate(
            EnvParser().parse(good_override), schema, check_encryption=False
        )
        assert res_good.valid is True, res_good.type_errors

        env_bad_top_json = tmp_path / ".env.bad_top_json"
        env_bad_top_json.write_text(
            "DATABASE={not-json\nDATABASE__POOL_SIZE=10\n", encoding="utf-8"
        )
        res_bad_top = Validator().validate(
            EnvParser().parse(env_bad_top_json), schema, check_encryption=False
        )
        assert res_bad_top.valid is False
        assert "DATABASE" in res_bad_top.type_errors


class TestDecodeAndBindingOptionsParity:
    """#953 & #1128: NoDecode, ForceDecode, env_parse_none_str, bindings, and pre-type crashes."""

    @_NEEDS_DECODE_ANNOTATIONS
    def test_no_decode_force_decode_and_type_alias_parity(self, monkeypatch, tmp_path):
        assert NoDecode is not None
        CsvInts = TypeAliasType("CsvInts", Annotated[list[int], NoDecode])  # noqa: N806

        class CsvSettings(BaseSettings):
            numbers: CsvInts

            @field_validator("numbers", mode="before")
            @classmethod
            def split_csv(cls, value):
                return [int(x) for x in value.split(",")] if isinstance(value, str) else value

        monkeypatch.delenv("NUMBERS", raising=False)
        csv_ok, real_csv_ok = _validate(monkeypatch, tmp_path, CsvSettings, "NUMBERS=1,2,3\n")
        assert real_csv_ok is True
        assert csv_ok.valid is True, csv_ok.type_errors

        json_bad, real_json_bad = _validate(monkeypatch, tmp_path, CsvSettings, "NUMBERS=[1,2,3]\n")
        assert real_json_bad is False
        assert json_bad.valid is False
        assert "numbers" in json_bad.type_errors

        diff_res = _diff(tmp_path, "NUMBERS=1,2,3\n", "NUMBERS=[1,2,3]\n", CsvSettings)
        assert diff_res.changed_count == 1

    @_NEEDS_DECODE_ANNOTATIONS
    def test_enable_decoding_false_and_force_decode(self, monkeypatch, tmp_path):
        class DisabledDecodeSettings(BaseSettings):
            model_config = SettingsConfigDict(enable_decoding=False)

            tags: list[str]
            forced: Annotated[list[int], ForceDecode] = [1]

            @field_validator("tags", mode="before")
            @classmethod
            def split_tags(cls, value):
                return value.split(",") if isinstance(value, str) else value

        for var in ("TAGS", "FORCED"):
            monkeypatch.delenv(var, raising=False)

        dis_ok, real_dis_ok = _validate(
            monkeypatch, tmp_path, DisabledDecodeSettings, "TAGS=a,b\nFORCED=[2,3]\n"
        )
        assert real_dis_ok is True
        assert dis_ok.valid is True, dis_ok.type_errors

        dis_bad, real_dis_bad = _validate(
            monkeypatch, tmp_path, DisabledDecodeSettings, "TAGS=a,b\nFORCED=2,3\n"
        )
        assert real_dis_bad is False
        assert dis_bad.valid is False
        assert "forced" in dis_bad.type_errors

    def test_pre_type_validator_raising_type_error_fails_closed(self, monkeypatch, tmp_path):
        """Greptile [32]: deferred base type check + crashed before-validator must fail."""

        class CrashedBeforeSettings(BaseSettings):
            PORT: int

            @field_validator("PORT", mode="before")
            @classmethod
            def bad_math(cls, value):
                return value + 1  # raises TypeError on str

        monkeypatch.delenv("PORT", raising=False)
        res, real_ok = _validate(monkeypatch, tmp_path, CrashedBeforeSettings, "PORT=bad\n")
        assert real_ok is False
        assert res.valid is False
        assert MODEL_ERROR_KEY in res.type_errors

    def test_env_parse_none_str_parity(self, monkeypatch, tmp_path):
        class NonNullSettings(BaseSettings):
            model_config = SettingsConfigDict(env_parse_none_str="null")

            DATABASE_URL: str
            OPTIONAL_URL: str | None = None

        for var in ("DATABASE_URL", "OPTIONAL_URL"):
            monkeypatch.delenv(var, raising=False)

        bad_null, real_bad = _validate(
            monkeypatch, tmp_path, NonNullSettings, "DATABASE_URL=null\n"
        )
        assert real_bad is False
        assert bad_null.valid is False
        assert "DATABASE_URL" in bad_null.type_errors

        good_null, real_good = _validate(
            monkeypatch,
            tmp_path,
            NonNullSettings,
            "DATABASE_URL=postgres://localhost/db\nOPTIONAL_URL=null\n",
        )
        assert real_good is True
        assert good_null.valid is True, good_null.type_errors

        diff_res = _diff(
            tmp_path,
            "DATABASE_URL=postgres://a\nOPTIONAL_URL=null\n",
            "DATABASE_URL=postgres://a\nOPTIONAL_URL=literal\n",
            NonNullSettings,
        )
        assert diff_res.changed_count == 1

    def test_populate_by_name_validate_by_name_alias_and_empty_extras(self, monkeypatch, tmp_path):
        class PopulateSettings(BaseSettings):
            model_config = SettingsConfigDict(
                populate_by_name=True, extra="forbid", env_ignore_empty=False
            )

            database_url: str = Field(alias="DB_URL", json_schema_extra={"sensitive": True})

        for var in ("DATABASE_URL", "DB_URL", "LEGACY_FLAG", "NON_EMPTY_EXTRA"):
            monkeypatch.delenv(var, raising=False)

        pop_res, real_pop = _validate(
            monkeypatch,
            tmp_path,
            PopulateSettings,
            "DATABASE_URL=postgres://x\nLEGACY_FLAG=\n",
        )
        assert real_pop is True
        assert pop_res.valid is True, pop_res.type_errors
        assert pop_res.extra_vars == set()

        non_empty_res, real_non_empty = _validate(
            monkeypatch,
            tmp_path,
            PopulateSettings,
            "DATABASE_URL=postgres://x\nNON_EMPTY_EXTRA=1\n",
        )
        assert real_non_empty is False
        assert non_empty_res.valid is False
        assert non_empty_res.extra_vars == {"NON_EMPTY_EXTRA"}

        class NameOnlySettings(BaseSettings):
            model_config = SettingsConfigDict(validate_by_alias=False, extra="forbid")

            database_url: str = Field(alias="DB_URL")

        by_name, real_by_name = _validate(
            monkeypatch, tmp_path, NameOnlySettings, "DATABASE_URL=postgres://x\n"
        )
        assert real_by_name is True
        assert by_name.valid is True

        by_alias, real_by_alias = _validate(
            monkeypatch, tmp_path, NameOnlySettings, "DB_URL=postgres://x\n"
        )
        assert real_by_alias is False
        assert by_alias.valid is False
        assert "database_url" in by_alias.missing_required
        assert by_alias.extra_vars == {"DB_URL"}

    @_NEEDS_DECODE_ANNOTATIONS
    def test_cli_validate_ci_end_to_end_on_issue_953_cases(self, monkeypatch, tmp_path):
        from typer.testing import CliRunner

        from envdrift.cli import app

        schema_py = tmp_path / "settings_953.py"
        schema_py.write_text(
            "from typing import Annotated\n"
            "from pydantic import Field, field_validator\n"
            "from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict\n\n"
            "class Db(BaseSettings):\n"
            "    URL: str\n"
            "    POOL_SIZE: int = 5\n\n"
            "class AppSettings(BaseSettings):\n"
            "    model_config = SettingsConfigDict(\n"
            "        env_nested_delimiter='__',\n"
            "        populate_by_name=True,\n"
            "        env_parse_none_str='null',\n"
            "        extra='forbid',\n"
            "    )\n"
            "    DATABASE: Db\n"
            "    numbers: Annotated[list[int], NoDecode]\n"
            "    api_url: str = Field(alias='EXTERNAL_API_URL')\n\n"
            "    @field_validator('numbers', mode='before')\n"
            "    @classmethod\n"
            "    def split_csv(cls, v):\n"
            "        return [int(x) for x in v.split(',')] if isinstance(v, str) else v\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        runner = CliRunner()

        valid_env = tmp_path / ".env.valid"
        valid_env.write_text(
            "DATABASE__URL=postgres://localhost/app\n"
            "DATABASE__POOL_SIZE=10\n"
            "NUMBERS=1,2,3\n"
            "API_URL=https://example.test\n"
            "LEGACY_EMPTY=\n",
            encoding="utf-8",
        )
        ok = runner.invoke(
            app, ["validate", str(valid_env), "--schema", "settings_953:AppSettings", "--ci"]
        )
        assert ok.exit_code == 0, " ".join(ok.output.split())

        bad_null_env = tmp_path / ".env.bad_null"
        bad_null_env.write_text(
            "DATABASE__URL=postgres://localhost/app\nNUMBERS=1,2,3\nAPI_URL=null\n",
            encoding="utf-8",
        )
        bad = runner.invoke(
            app, ["validate", str(bad_null_env), "--schema", "settings_953:AppSettings", "--ci"]
        )
        assert bad.exit_code == 1, " ".join(bad.output.split())
        assert "api_url" in " ".join(bad.output.split())

    def test_alias_prefix_target_with_extra_ignore_binds_prefixed_fallback_vars(
        self, monkeypatch, tmp_path
    ):
        """Item 3d ([59]): ``env_prefix_target='alias'`` + ``extra!='forbid'`` strips prefix."""
        from envdrift.core.encryption import EncryptionDetector

        class AliasTargetIgnoreSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="alias",
                extra="ignore",
            )
            port: int
            upstream: str = Field(default="", json_schema_extra={"sensitive": True})

        for var in ("PORT", "APP_PORT", "UPSTREAM", "APP_UPSTREAM"):
            monkeypatch.delenv(var, raising=False)

        bad_res, real_bad = _validate(
            monkeypatch,
            tmp_path,
            AliasTargetIgnoreSettings,
            "APP_PORT=abc\nAPP_UPSTREAM=plain_endpoint\n",
        )
        assert real_bad is False
        assert bad_res.valid is False
        assert "port" in bad_res.type_errors

        good_res, real_good = _validate(
            monkeypatch,
            tmp_path,
            AliasTargetIgnoreSettings,
            "APP_PORT=8080\n",
        )
        assert real_good is True
        assert good_res.valid is True, good_res.type_errors

        schema = SchemaLoader().extract_metadata(AliasTargetIgnoreSettings)
        env_parsed = EnvParser().parse_string("APP_PORT=8080\nAPP_UPSTREAM=plain_endpoint\n")
        val_enc = Validator().validate(env_parsed, schema, check_encryption=True)
        assert "upstream" in val_enc.unencrypted_secrets
        enc_report = EncryptionDetector().analyze(env_parsed, schema)
        assert "APP_UPSTREAM" in enc_report.plaintext_secrets

        diff_res = _diff(
            tmp_path,
            "APP_UPSTREAM=https://old.internal\n",
            "APP_UPSTREAM=https://new.internal\n",
            AliasTargetIgnoreSettings,
        )
        assert diff_res.differences[0].is_sensitive is True
        assert diff_res.differences[0].value1 == "********"
        assert diff_res.differences[0].value2 == "********"

    def test_sensitive_nested_complex_field_across_encrypt_diff_and_validate(
        self, monkeypatch, tmp_path
    ):
        """Item 7: exploded nested vars of a ``sensitive=True`` complex field stay sensitive."""
        from pydantic import BaseModel

        from envdrift.core.encryption import EncryptionDetector

        class UpstreamModel(BaseModel):
            endpoint: str

        class SensitiveNestedSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            upstream: UpstreamModel = Field(json_schema_extra={"sensitive": True})

        monkeypatch.delenv("UPSTREAM__ENDPOINT", raising=False)
        schema = SchemaLoader().extract_metadata(SensitiveNestedSettings)
        env_parsed = EnvParser().parse_string("UPSTREAM__ENDPOINT=https://secret.internal\n")

        enc_report = EncryptionDetector().analyze(env_parsed, schema)
        assert "UPSTREAM__ENDPOINT" in enc_report.plaintext_secrets

        val_res = Validator().validate(env_parsed, schema)
        assert val_res.valid is True
        assert "upstream" in val_res.unencrypted_secrets
        assert not any("not marked sensitive" in w for w in val_res.warnings)

        diff_res = _diff(
            tmp_path,
            "UPSTREAM__ENDPOINT=https://old.internal\n",
            "UPSTREAM__ENDPOINT=https://new.internal\n",
            SensitiveNestedSettings,
        )
        assert diff_res.differences[0].is_sensitive is True
        assert diff_res.differences[0].value2 == "********"

    def test_mixed_case_nested_delimiter_is_not_lowercased(self, monkeypatch, tmp_path):
        """Item 9 ([62]): ``env_nested_delimiter='_X_'`` matches pydantic-settings verbatim."""
        from pydantic import BaseModel

        class DbModel(BaseModel):
            url: str

        class MixedDelimSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="_X_")
            database: DbModel

        monkeypatch.delenv("DATABASE_X_URL", raising=False)
        res, real_ok = _validate(
            monkeypatch, tmp_path, MixedDelimSettings, "DATABASE_X_URL=postgres://localhost/db\n"
        )
        assert real_ok is False
        assert res.valid is False
        assert "database" in res.missing_required

    def test_nested_model_post_init_and_field_validator_with_info_fail_closed_on_ciphertext(
        self, monkeypatch, tmp_path
    ):
        """Item 10 + cubic [37]: nested ``model_post_init`` and ``info`` validator fail closed."""
        from pydantic import BaseModel

        cipher = "encrypted:BD" + "1" * 32

        class PostInitSub(BaseModel):
            secret: str
            port: int = 0

            def model_post_init(self, __context) -> None:
                if self.secret and self.port <= 0:
                    raise ValueError("port must be positive when secret is set")

        class PostInitSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            database: PostInitSub

        class InfoValidatorSub(BaseModel):
            secret: str
            port: int = 0

            @field_validator("port", mode="after")
            @classmethod
            def check_port_with_secret(cls, v: int, info) -> int:
                if info.data.get("secret") and v <= 0:
                    raise ValueError("port must be positive")
                return v

        class InfoValidatorSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            database: InfoValidatorSub

        for cls in (PostInitSettings, InfoValidatorSettings):
            schema = SchemaLoader().extract_metadata(cls)
            assert schema.has_own_checks is True
            env = EnvParser().parse_string(f'DATABASE__SECRET="{cipher}"\nDATABASE__PORT=0\n')
            res = Validator().validate(env, schema, check_encryption=False)
            assert res.valid is False
            assert "database" in res.type_errors

    def test_env_nested_max_split_zero_and_missing_alias_path_deduplication(
        self, monkeypatch, tmp_path
    ):
        """Items 14 & 15: ``env_nested_max_split=0`` splits fully; missing AliasPath once."""
        from pydantic import AliasPath, BaseModel

        cipher = "encrypted:BD" + "2" * 32

        class DeepSub(BaseModel):
            b: dict[str, int]

        class ZeroMaxSplitSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", env_nested_max_split=0)
            a: DeepSub

        schema_zero = SchemaLoader().extract_metadata(ZeroMaxSplitSettings)
        res_zero = Validator().validate(
            EnvParser().parse_string(f'A__B__C="{cipher}"\n'),
            schema_zero,
            check_encryption=False,
        )
        assert res_zero.valid is True, res_zero.type_errors

        class AliasPathSettings(BaseSettings):
            token: str = Field(validation_alias=AliasPath("auth", "token"))

        schema_ap = SchemaLoader().extract_metadata(AliasPathSettings)
        res_missing = Validator().validate(EnvParser().parse_string(""), schema_ap)
        assert res_missing.valid is False
        assert "token" in res_missing.missing_required
        assert "token" not in res_missing.type_errors

        res_empty_parent = Validator().validate(EnvParser().parse_string("AUTH={}\n"), schema_ap)
        assert res_empty_parent.valid is False
        assert "token" not in res_empty_parent.missing_required
        assert "token" in res_empty_parent.type_errors

    def test_pydantic_settings_private_helpers_canary_and_fallback(self, monkeypatch, tmp_path):
        """Item 5: verify ``DotEnvSettingsSource`` contract and older-2.x fallback paths."""
        from pydantic_settings import DotEnvSettingsSource

        import envdrift.core.validator as validator_mod

        assert callable(getattr(DotEnvSettingsSource, "get_field_value", None))
        assert callable(getattr(DotEnvSettingsSource, "prepare_field_value", None))

        monkeypatch.setattr(validator_mod, "_parse_env_vars", None)

        class FallbackSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_nested_delimiter="__",
                env_parse_none_str="NULL",
                env_ignore_empty=True,
            )
            db: dict[str, str | None]

        res, real_ok = _validate(
            monkeypatch,
            tmp_path,
            FallbackSettings,
            "DB__HOST=localhost\nDB__OPTIONAL=NULL\nDB__EMPTY=\n",
        )
        assert real_ok is True
        assert res.valid is True, res.type_errors

        class RequiredDb(BaseModel):
            host: str

        class OuterDb(BaseModel):
            sub: RequiredDb | None = None

            @model_validator(mode="after")
            def require_sub_preserved(self) -> OuterDb:
                if self.sub is None:
                    raise ValueError("EnvNoneType failed to preserve populated sub-dict")
                return self

        class RequiredDbFallbackSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_nested_delimiter="__",
                env_parse_none_str="NULL",
            )
            db: OuterDb

        res_merge, real_merge = _validate(
            monkeypatch,
            tmp_path,
            RequiredDbFallbackSettings,
            "DB__SUB__HOST=localhost\nDB__SUB=NULL\n",
        )
        assert real_merge is True
        assert res_merge.valid is True, res_merge.type_errors

        class NonNullableDbSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_nested_delimiter="__",
                env_parse_none_str="NULL",
            )
            db: RequiredDb

        res_top_null, real_top_null = _validate(
            monkeypatch,
            tmp_path,
            NonNullableDbSettings,
            "DB=NULL\nDB__HOST=localhost\n",
        )
        assert real_top_null is False
        assert res_top_null.valid is False
        assert "db" in res_top_null.type_errors

    def test_nested_null_or_non_dict_parent_and_non_dict_target_fail_closed(
        self, monkeypatch, tmp_path
    ):
        """``DATABASE=null`` + nested leaf and non-dict parents/targets fail like ``BaseSettings``."""
        cipher = "encrypted:BD" + "1" * 40

        class DbModel(BaseModel):
            PASSWORD: str

        class DbSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            DATABASE: DbModel

        class ListSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            HOSTS: list[str]

        class MinDictSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            LABELS: Annotated[dict[str, str], Field(min_length=1)]

        # DATABASE=null + DATABASE__PASSWORD=x fails the real app with Field required.
        res_null, real_null = _validate(
            monkeypatch, tmp_path, DbSettings, "DATABASE=null\nDATABASE__PASSWORD=x\n"
        )
        assert real_null is False
        assert res_null.valid is False
        assert "DATABASE" in res_null.type_errors

        # Even with an encrypted leaf, DATABASE=null cannot merge exploded vars.
        res_null_enc = Validator().validate(
            EnvParser().parse_string(f"DATABASE=null\nDATABASE__PASSWORD={cipher}\n"),
            SchemaLoader().extract_metadata(DbSettings),
            check_encryption=False,
        )
        assert res_null_enc.valid is False
        assert "DATABASE" in res_null_enc.type_errors

        # Non-dict plaintext parents with encrypted nested leaves still fail top-level type checks.
        for bad_parent in ("DATABASE=[1,2]", "DATABASE=5"):
            res_bad = Validator().validate(
                EnvParser().parse_string(f"{bad_parent}\nDATABASE__PASSWORD={cipher}\n"),
                SchemaLoader().extract_metadata(DbSettings),
                check_encryption=False,
            )
            assert res_bad.valid is False
            assert "DATABASE" in res_bad.type_errors

        # Exploded delimiter vars on a list[str] field produce a dict and fail list_type.
        res_list, real_list = _validate(monkeypatch, tmp_path, ListSettings, "HOSTS__0=localhost\n")
        assert real_list is False
        assert res_list.valid is False
        assert "HOSTS" in res_list.type_errors
        res_list_enc = Validator().validate(
            EnvParser().parse_string(f"HOSTS__0={cipher}\n"),
            SchemaLoader().extract_metadata(ListSettings),
            check_encryption=False,
        )
        assert res_list_enc.valid is False
        assert "HOSTS" in res_list_enc.type_errors

        # Meanwhile, a dict field with min_length=1 and only encrypted leaves still passes.
        res_dict_min = Validator().validate(
            EnvParser().parse_string(f"LABELS__PRIMARY={cipher}\n"),
            SchemaLoader().extract_metadata(MinDictSettings),
            check_encryption=False,
        )
        assert res_dict_min.valid is True, res_dict_min.type_errors

    def test_fallback_binding_exclusions_alias_choices_priority_and_key_sharing(
        self, monkeypatch, tmp_path
    ):
        """Primary bindings exclude cross-field fallbacks; AliasChoices & shared keys match."""
        from pydantic import AliasChoices

        class CrossFieldSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="alias",
                extra="ignore",
            )
            label: str = Field(alias="PORT")
            port: int = 8080

        res_cross, real_cross = _validate(
            monkeypatch, tmp_path, CrossFieldSettings, "APP_PORT=hi\n"
        )
        assert real_cross is True
        assert res_cross.valid is True, res_cross.type_errors

        class ChoicePrioritySettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="alias",
                extra="ignore",
            )
            x: int = Field(validation_alias=AliasChoices("main", "old"))

        res_win, real_win = _validate(
            monkeypatch, tmp_path, ChoicePrioritySettings, "APP_MAIN=5\nOLD=bad\n"
        )
        assert real_win is True
        assert res_win.valid is True, res_win.type_errors

        res_win2, real_win2 = _validate(
            monkeypatch, tmp_path, ChoicePrioritySettings, "APP_OLD=5\nMAIN=bad\n"
        )
        assert real_win2 is True
        assert res_win2.valid is True, res_win2.type_errors

        res_lose, real_lose = _validate(
            monkeypatch, tmp_path, ChoicePrioritySettings, "OLD=5\nMAIN=bad\n"
        )
        assert real_lose is False
        assert res_lose.valid is False

        class DbSub(BaseModel):
            port: int

        class SharedKeySettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", populate_by_name=True)
            db: DbSub = Field(validation_alias=AliasChoices("DB", "SHARED"))
            shared_val: int = Field(alias="SHARED", ge=10)

        res_shared, real_shared = _validate(
            monkeypatch,
            tmp_path,
            SharedKeySettings,
            'DB={"port":1}\nDB__PORT=2\nSHARED=5\n',
        )
        assert real_shared is False
        assert res_shared.valid is False
        assert "shared_val" in res_shared.type_errors

    def test_encrypted_nested_ancestor_overridden_by_plaintext_leaf_and_nested_only_typeerror(
        self, monkeypatch, tmp_path
    ):
        """Plaintext leaf after encrypted ancestor and nested-only TypeError both fail closed."""
        cipher = "encrypted:BD" + "3" * 34

        class DbOpts(BaseModel):
            host: str
            port: int

        class DbParent(BaseModel):
            options: DbOpts

        class NestedOrderSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            db: DbParent

        schema_order = SchemaLoader().extract_metadata(NestedOrderSettings)
        # Encrypted ancestor followed by invalid plaintext leaf override must fail.
        res_override = Validator().validate(
            EnvParser().parse_string(f"DB__OPTIONS={cipher}\nDB__OPTIONS__PORT=bad\n"),
            schema_order,
            check_encryption=False,
        )
        assert res_override.valid is False
        assert "db" in res_override.type_errors

        # Encrypted ancestor after invalid plaintext leaf overwrites it and suppresses leaf error.
        res_replaced = Validator().validate(
            EnvParser().parse_string(f"DB__OPTIONS__PORT=bad\nDB__OPTIONS={cipher}\n"),
            schema_order,
            check_encryption=False,
        )
        assert res_replaced.valid is True, res_replaced.type_errors

        class NestedTypeErrSub(BaseModel):
            port: int

        class NestedTypeErrSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            db: NestedTypeErrSub

            @field_validator("db", mode="before")
            @classmethod
            def bad_validator(cls, _v):
                raise TypeError("broken validator on nested-only input")

        res_te, real_te = _validate(monkeypatch, tmp_path, NestedTypeErrSettings, "DB__PORT=5432\n")
        assert real_te is False
        assert res_te.valid is False

    @pytest.mark.parametrize("case_sensitive", [False, True])
    @pytest.mark.parametrize(
        ("content", "expected_valid"),
        [
            ("{alias}=1\n", True),
            ("token=2\n", True),
            ("APP_{alias}=1\n", True),
            ("APP_{alias}=1\ntoken=2\n", True),
            ("APP_{alias}=1\n{alias}=2\n", True),
            ("{alias}=1\ntoken=2\n", False),
        ],
    )
    def test_extra_forbid_dual_binding_with_populate_by_name(
        self, monkeypatch, tmp_path, case_sensitive: bool, content: str, expected_valid: bool
    ):
        """Dual alias + field-name bindings match pydantic-settings under ``extra='forbid'``."""
        alias = "TOK" if case_sensitive else "tok"

        class DualBindingSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="alias",
                populate_by_name=True,
                case_sensitive=case_sensitive,
                extra="forbid",
            )
            token: int = Field(alias=alias)  # pyrefly: ignore[bad-argument-type]

        rendered = content.format(alias=alias)
        res, real_ok = _validate(monkeypatch, tmp_path, DualBindingSettings, rendered)
        assert real_ok is expected_valid
        assert res.valid is expected_valid, (rendered, res.extra_vars, res.type_errors)
        assert ("token" in res.extra_vars) is (not expected_valid)

    def test_extra_forbid_dual_binding_with_alias_choices(self, monkeypatch, tmp_path):
        """``AliasChoices`` primary + raw fallback under ``extra='forbid'`` flags unconsumed key."""
        from pydantic import AliasChoices

        class DualChoicesSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="alias",
                extra="forbid",
            )
            x: int = Field(validation_alias=AliasChoices("main", "old"))

        res_ok, real_c_ok = _validate(
            monkeypatch, tmp_path, DualChoicesSettings, "APP_OLD=5\nMAIN=6\n"
        )
        assert real_c_ok is True
        assert res_ok.valid is True

        res_bad, real_c_bad = _validate(
            monkeypatch, tmp_path, DualChoicesSettings, "APP_MAIN=5\nOLD=6\n"
        )
        assert real_c_bad is False
        assert res_bad.valid is False
        assert "OLD" in res_bad.extra_vars

    def test_raw_fallback_skips_env_parse_none_str_and_preserves_unknown_prefix_target(
        self, monkeypatch, tmp_path
    ):
        """Raw extras fallback skips ``env_parse_none_str``; unknown target stays unprefixed."""

        class FallbackNoneStrSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="alias",
                extra="ignore",
                env_parse_none_str="null",
            )
            name: str
            port: int | None = None

        res_name, real_name = _validate(
            monkeypatch, tmp_path, FallbackNoneStrSettings, "APP_NAME=null\n"
        )
        assert real_name is True
        assert res_name.valid is True, res_name.type_errors

        res_port, real_port = _validate(
            monkeypatch, tmp_path, FallbackNoneStrSettings, "APP_NAME=ok\nAPP_PORT=null\n"
        )
        assert real_port is False
        assert res_port.valid is False
        assert "port" in res_port.type_errors

        class TypoTargetSettings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_",
                env_prefix_target="Variable",  # type: ignore[typeddict-item]
                extra="ignore",
            )
            port: int = 8080

        res_typo, real_typo = _validate(monkeypatch, tmp_path, TypoTargetSettings, "PORT=abc\n")
        assert real_typo is False
        assert res_typo.valid is False
        assert "port" in res_typo.type_errors

    @pytest.mark.parametrize(
        "alias_source",
        [
            "T = TypeVar('T')\nCb = TypeAliasType('Cb', Callable[[T], int], type_params=(T,))\n",
            pytest.param(
                "type Cb[T] = Callable[[T], int]\n",
                marks=pytest.mark.skipif(
                    sys.version_info < (3, 12), reason="the type statement needs Python 3.12"
                ),
            ),
        ],
        ids=["TypeAliasType", "type-statement"],
    )
    def test_generic_callable_alias_and_distinct_coerced_union_types(self, alias_source: str):
        """A generic ``Callable[[T], int]`` alias works; ``1`` vs ``true`` on ``int | bool`` drifts.

        The ``type`` statement is a ``SyntaxError`` before Python 3.12, so it is compiled only
        there. ``TypeAliasType`` builds the same alias on every supported version.
        """
        from collections.abc import Callable
        from typing import TypeVar

        from envdrift.core.diff import DiffEngine

        ns: dict[str, object] = {
            "Callable": Callable,
            "BaseSettings": BaseSettings,
            "TypeAliasType": TypeAliasType,
            "TypeVar": TypeVar,
        }
        source = (
            alias_source + "class CbSettings(BaseSettings):\n"
            "    cb: Cb[str] | None = None\n"
            "    flag: int | bool = 0\n"
        )
        # Not under this module's ``from __future__ import annotations``, which ``exec``
        # inherits: ``cb`` stayed an unresolved forward reference, and neither the app nor
        # validate could build the model, which validate passed with a warning (#1098).
        exec(compile(source, "<settings>", "exec", dont_inherit=True), ns)  # noqa: S102
        assert ns["CbSettings"].__pydantic_complete__  # type: ignore[attr-defined]
        schema = SchemaLoader().extract_metadata(ns["CbSettings"])  # type: ignore[arg-type]
        assert Validator().validate(EnvParser().parse_string(""), schema, False).valid is True

        diff_res = DiffEngine().diff(
            EnvParser().parse_string("FLAG=1\n"),
            EnvParser().parse_string("FLAG=true\n"),
            schema=schema,
        )
        assert diff_res.has_drift is True

    def test_mapping_min_length_with_encrypted_leaves_and_trailing_newline_status(self):
        """``dict`` ``min_length=2`` checks encrypted leaf count; trailing newline is plaintext."""
        from envdrift.core.parser import EncryptionStatus

        cipher = "encrypted:BD" + "4" * 34

        class MinTwoDictSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__")
            labels: Annotated[dict[str, str], Field(min_length=2)]

        min2_schema = SchemaLoader().extract_metadata(MinTwoDictSettings)
        res_one = Validator().validate(
            EnvParser().parse_string(f"LABELS__A={cipher}\n"), min2_schema, check_encryption=False
        )
        assert res_one.valid is False
        assert "labels" in res_one.type_errors

        res_two = Validator().validate(
            EnvParser().parse_string(f"LABELS__A={cipher}\nLABELS__B={cipher}\n"),
            min2_schema,
            check_encryption=False,
        )
        assert res_two.valid is True, res_two.type_errors

        status, backend = EnvParser()._detect_encryption_status("`encrypted:abc`\n#x")
        assert status == EncryptionStatus.PLAINTEXT
        assert backend is None

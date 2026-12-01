"""Regression tests for #472: validate/diff verdicts must match pydantic-settings.

Every test here checks envdrift's verdict against the *real* pydantic-settings
behavior: the same .env is loaded through the actual ``BaseSettings`` class
in-process, and validate's verdict must agree with whether the real app would
start. Covers the six #472 findings:

1. bool spellings Pydantic accepts (on/off/t/f/y/n) must pass validate;
2. present-but-empty values for non-str fields must fail validate;
3. complex-typed fields (list/dict/nested) must be validated via JSON like the
   real env source;
4. non-ASCII unicode digits Pydantic rejects must fail validate;
5. schema-typed diff must not equate an int field's '1' with 'true';
6. dotenvx's DOTENV_PUBLIC_KEY* artifact is exempt from extra-vars/sensitive
   checks so the documented init -> encrypt -> validate loop stays green.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import Field, Json, RootModel, create_model
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing_extensions import TypeAliasType

from envdrift.core.diff import DiffEngine
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import ValidationResult, Validator

# `type Hosts = list[str]` is 3.12+ syntax; TypeAliasType is what it compiles
# to, and typing_extensions provides it on every supported Python.
Hosts = TypeAliasType("Hosts", list[str])


def _real_app_starts(settings_cls: type[BaseSettings], env_path: Path) -> bool:
    """Ground truth: does the real pydantic-settings class load this .env?"""
    try:
        settings_cls(_env_file=str(env_path))
    except Exception:
        # ValidationError for value errors, SettingsError for JSON-decode
        # failures on complex fields - either way the app crashes at startup.
        return False
    return True


def _validate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    settings_cls: type[BaseSettings],
    env_content: str,
) -> tuple[ValidationResult, bool]:
    """Run envdrift validate AND the real Settings class on the same .env.

    Clears the schema's field names from the process env first so ambient
    variables can't leak into the ground-truth instantiation.
    """
    for name in settings_cls.model_fields:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(env_content, encoding="utf-8")

    env = EnvParser().parse(env_file, lenient=True)
    schema = SchemaLoader().extract_metadata(settings_cls)
    result = Validator().validate(env, schema, check_encryption=False)
    return result, _real_app_starts(settings_cls, env_file)


class TestBoolSpellingParity:
    """#472 finding 1: every spelling Pydantic v2 lax bool parsing accepts."""

    @staticmethod
    def _settings() -> type[BaseSettings]:
        class Settings(BaseSettings):
            DEBUG: bool

        return Settings

    @pytest.mark.parametrize(
        "value", ["on", "off", "t", "f", "y", "n", "ON", "Off", "T", "Y", "true", "1", "no"]
    )
    def test_pydantic_accepted_bool_spelling_passes_validate(self, monkeypatch, tmp_path, value):
        result, real_ok = _validate(monkeypatch, tmp_path, self._settings(), f"DEBUG={value}\n")

        assert real_ok is True  # the real app loads this spelling
        assert result.type_errors == {}, result.type_errors
        assert result.valid is True

    @pytest.mark.parametrize("value", ["maybe", "2", "enabled"])
    def test_pydantic_rejected_bool_still_fails_validate(self, monkeypatch, tmp_path, value):
        result, real_ok = _validate(monkeypatch, tmp_path, self._settings(), f"DEBUG={value}\n")

        assert real_ok is False
        assert "DEBUG" in result.type_errors
        assert result.valid is False


class TestEmptyValueParity:
    """#472 finding 2: PORT= / PORT="" crash the real app; validate must fail."""

    @pytest.mark.parametrize("assignment", ["PORT=", 'PORT=""'])
    def test_empty_required_int_fails_validate(self, monkeypatch, tmp_path, assignment):
        class Settings(BaseSettings):
            PORT: int

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, f"{assignment}\n")

        assert real_ok is False  # int_parsing at startup
        assert "PORT" in result.type_errors, "empty int value must be a type error"
        assert result.valid is False

    def test_empty_float_fails_validate(self, monkeypatch, tmp_path):
        class Settings(BaseSettings):
            RATIO: float

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "RATIO=\n")

        assert real_ok is False
        assert "RATIO" in result.type_errors
        assert result.valid is False

    def test_empty_str_still_passes_validate(self, monkeypatch, tmp_path):
        """Control: '' is a valid str, the real app loads it."""

        class Settings(BaseSettings):
            NAME: str

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "NAME=\n")

        assert real_ok is True
        assert result.type_errors == {}
        assert result.valid is True

    def test_empty_str_with_min_length_constraint_fails_validate(self, monkeypatch, tmp_path):
        """The constraint pass must see the empty string pydantic will see."""

        class Settings(BaseSettings):
            NOTES: str = Field(min_length=5)

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "NOTES=\n")

        assert real_ok is False  # string_too_short at startup
        assert "NOTES" in result.type_errors
        assert result.valid is False

    def test_env_ignore_empty_true_keeps_empty_as_unset(self, monkeypatch, tmp_path):
        """With env_ignore_empty=True the real source drops the empty value, so
        an optional int field falls back to its default and the app starts -
        validate must not fail it."""

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_ignore_empty=True)

            PORT: int = 8000

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "PORT=\n")

        assert real_ok is True
        assert result.type_errors == {}
        assert result.valid is True

    def test_env_ignore_empty_true_required_empty_is_missing(self, monkeypatch, tmp_path):
        """#517 review (cubic P1): with env_ignore_empty=True the source drops
        the empty value, so a *required* field assigned ``PORT=`` is missing at
        startup - validate must fail it as missing, not skip the field."""

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_ignore_empty=True)

            PORT: int

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "PORT=\n")

        assert real_ok is False  # the real app crashes: missing input
        assert "PORT" in result.missing_required
        assert result.valid is False


class TestComplexTypeParity:
    """#472 finding 3: complex fields are JSON-decoded by the real env source."""

    def test_non_json_list_value_fails_validate(self, monkeypatch, tmp_path):
        class Settings(BaseSettings):
            TAGS: list[str]

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "TAGS=a,b,c\n")

        assert real_ok is False  # SettingsError: JSON parse of the env string
        assert "TAGS" in result.type_errors
        assert result.valid is False

    def test_valid_json_list_value_passes_validate(self, monkeypatch, tmp_path):
        class Settings(BaseSettings):
            TAGS: list[str]

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, 'TAGS=["a","b","c"]\n')

        assert real_ok is True
        assert result.type_errors == {}
        assert result.valid is True

    def test_json_of_wrong_shape_fails_validate(self, monkeypatch, tmp_path):
        """Valid JSON that is not a list still crashes the real app."""

        class Settings(BaseSettings):
            TAGS: list[str]

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "TAGS=123\n")

        assert real_ok is False
        assert "TAGS" in result.type_errors
        assert result.valid is False

    def test_dict_field_json_object_passes_and_garbage_fails(self, monkeypatch, tmp_path):
        class Settings(BaseSettings):
            LIMITS: dict[str, int]

        ok_result, ok_real = _validate(monkeypatch, tmp_path, Settings, 'LIMITS={"a": 1}\n')
        assert ok_real is True
        assert ok_result.valid is True

        bad_result, bad_real = _validate(monkeypatch, tmp_path, Settings, "LIMITS=nope\n")
        assert bad_real is False
        assert "LIMITS" in bad_result.type_errors
        assert bad_result.valid is False

    def test_complex_union_with_parse_failure_fallback(self, monkeypatch, tmp_path):
        """A union with a str member lets the raw string through JSON failure,
        exactly like pydantic-settings' allow_parse_failure."""

        class Settings(BaseSettings):
            ORIGINS: list[str] | str

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "ORIGINS=plain-string\n")

        assert real_ok is True
        assert result.type_errors == {}
        assert result.valid is True

    def test_complex_constraint_is_enforced_on_parsed_json(self, monkeypatch, tmp_path):
        """Constraints on a complex field apply to the *parsed* value."""

        class Settings(BaseSettings):
            TAGS: list[str] = Field(min_length=2)

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, 'TAGS=["only-one"]\n')

        assert real_ok is False  # too_short at startup
        assert "TAGS" in result.type_errors
        assert result.valid is False


class TestUnicodeDigitParity:
    """#472 finding 4: Pydantic rejects non-ASCII digits Python's int() accepts."""

    def test_fullwidth_digits_fail_validate(self, monkeypatch, tmp_path):
        class Settings(BaseSettings):
            PORT: int

        # U+FF14 U+FF12 is fullwidth "42": Python's int() accepts it, pydantic doesn't.
        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "PORT=\uff14\uff12\n")

        assert real_ok is False  # int_parsing at startup
        assert "PORT" in result.type_errors
        assert result.valid is False

    def test_ascii_digits_still_pass_validate(self, monkeypatch, tmp_path):
        class Settings(BaseSettings):
            PORT: int

        result, real_ok = _validate(monkeypatch, tmp_path, Settings, "PORT=42\n")

        assert real_ok is True
        assert result.valid is True


class TestDiffSchemaIntBoolParity:
    """#472 finding 5: int-typed diff must not equate '1' with 'true'."""

    @staticmethod
    def _diff(tmp_path, content1: str, content2: str, settings_cls):
        env1_file = tmp_path / ".env1"
        env1_file.write_text(content1, encoding="utf-8")
        env2_file = tmp_path / ".env2"
        env2_file.write_text(content2, encoding="utf-8")
        parser = EnvParser()
        schema = SchemaLoader().extract_metadata(settings_cls)
        return DiffEngine().diff(
            parser.parse(env1_file), parser.parse(env2_file), schema=schema, mask_values=False
        )

    @staticmethod
    def _int_settings():
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="ignore")

            PORT: int

        return Settings

    def test_int_field_1_vs_true_is_drift(self, tmp_path):
        """'true' crashes an int field; '1' loads. That is drift, not equality."""
        result = self._diff(tmp_path, "PORT=1\n", "PORT=true\n", self._int_settings())
        assert result.changed_count == 1

    def test_int_field_1_vs_01_is_not_drift(self, tmp_path):
        """Control (verified on main): both coerce to 1."""
        result = self._diff(tmp_path, "PORT=1\n", "PORT=01\n", self._int_settings())
        assert result.changed_count == 0

    def test_int_field_1_vs_2_is_drift(self, tmp_path):
        """Control (verified on main): genuinely different ints."""
        result = self._diff(tmp_path, "PORT=1\n", "PORT=2\n", self._int_settings())
        assert result.changed_count == 1

    def test_int_field_both_bool_aliases_is_drift(self, tmp_path):
        """Both sides fail int coercion: the universal bool-alias fallback must
        not declare 'true' == 'yes' for an int-typed field."""
        result = self._diff(tmp_path, "PORT=true\n", "PORT=yes\n", self._int_settings())
        assert result.changed_count == 1

    def test_validate_and_diff_agree_on_bool_spellings(self, monkeypatch, tmp_path):
        """The same tool must give one answer: DEBUG=on == DEBUG=true for a bool
        field (diff: no drift) AND DEBUG=on passes validate."""

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="ignore")

            DEBUG: bool

        diff_result = self._diff(tmp_path, "DEBUG=on\n", "DEBUG=true\n", Settings)
        assert diff_result.changed_count == 0

        validate_result, real_ok = _validate(monkeypatch, tmp_path, Settings, "DEBUG=on\n")
        assert real_ok is True
        assert validate_result.valid is True


class TestJsonFieldDiffParity:
    """#517 review: Json[...] field metadata must flow through diff too."""

    @staticmethod
    def _json_settings():
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="ignore")

            TAGS: Json[list[str]]

        return Settings

    def test_json_field_equivalent_json_is_not_drift(self, tmp_path):
        result = TestDiffSchemaIntBoolParity._diff(
            tmp_path, 'TAGS=["a","b"]\n', 'TAGS=["a", "b"]\n', self._json_settings()
        )
        assert result.changed_count == 0

    def test_json_field_one_sided_garbage_is_drift(self, tmp_path):
        """'nonsense' crashes the real app (Json decode); valid JSON loads."""
        result = TestDiffSchemaIntBoolParity._diff(
            tmp_path, 'TAGS=["a","b"]\n', "TAGS=nonsense\n", self._json_settings()
        )
        assert result.changed_count == 1


class TestDotenvxArtifactExemption:
    """#472 finding 6: DOTENV_PUBLIC_KEY* must not fail the quickstart loop."""

    @staticmethod
    def _settings() -> type[BaseSettings]:
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            API_KEY: str = Field(json_schema_extra={"sensitive": True})
            DEBUG: bool = False

        return Settings

    @staticmethod
    def _parse(tmp_path: Path, content: str):
        env_file = tmp_path / ".env"
        env_file.write_text(content, encoding="utf-8")
        return EnvParser().parse(env_file, lenient=True)

    def test_suffixed_public_key_is_not_an_extra_var(self, tmp_path):
        """An encrypted file's DOTENV_PUBLIC_KEY_<ENV> line passes extra=forbid."""
        public_key = "03a1b2c3d4e5f60718293a4b5c6d7e8f9001122334455667788990aabbccddeeff"
        env = self._parse(
            tmp_path,
            f'DOTENV_PUBLIC_KEY_PROD="{public_key}"\n'
            'API_KEY="encrypted:BDqDBmh4Y2x0BJ9ZAJzL"\n'
            "DEBUG=false\n",
        )
        schema = SchemaLoader().extract_metadata(self._settings())

        result = Validator().validate(env, schema, check_encryption=True)

        assert result.extra_vars == set(), result.extra_vars
        assert result.valid is True

    def test_unsuffixed_public_key_gets_no_sensitive_warning(self, tmp_path):
        """The bare DOTENV_PUBLIC_KEY artifact must not trigger the
        'mark it sensitive' name warning nor the extra-vars error."""
        env = self._parse(
            tmp_path,
            'DOTENV_PUBLIC_KEY="03a1b2c3d4e5f6"\n'
            'API_KEY="encrypted:BDqDBmh4Y2x0BJ9ZAJzL"\n'
            "DEBUG=false\n",
        )
        schema = SchemaLoader().extract_metadata(self._settings())

        result = Validator().validate(env, schema, check_encryption=True)

        assert result.extra_vars == set()
        assert result.valid is True
        assert not any("DOTENV_PUBLIC_KEY" in w for w in result.warnings), result.warnings

    def test_lookalike_prefix_var_is_still_extra(self, tmp_path):
        """Control: DOTENV_PUBLIC_KEYSTORE is NOT the artifact and stays extra."""
        env = self._parse(
            tmp_path,
            'DOTENV_PUBLIC_KEYSTORE=value\nAPI_KEY="encrypted:BDqDBmh4Y2x0BJ9ZAJzL"\nDEBUG=false\n',
        )
        schema = SchemaLoader().extract_metadata(self._settings())

        result = Validator().validate(env, schema, check_encryption=True)

        assert result.extra_vars == {"DOTENV_PUBLIC_KEYSTORE"}
        assert result.valid is False

    def test_extra_ignore_policy_emits_no_artifact_warning(self, tmp_path):
        """Under extra=ignore the artifact must not produce the extra-var warning."""

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="ignore")

            DEBUG: bool = False

        env = self._parse(tmp_path, 'DOTENV_PUBLIC_KEY_PROD="03abc"\nDEBUG=true\n')
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is True
        assert not any("DOTENV_PUBLIC_KEY_PROD" in w for w in result.warnings), result.warnings


class TestFullMatrixParity:
    """Sweep: validate's verdict equals the real pydantic-settings verdict."""

    @pytest.mark.parametrize(
        ("tp", "raw"),
        [
            (bool, "on"),
            (bool, "off"),
            (bool, "garbage"),
            (int, ""),
            (int, "\uff14\uff12"),  # fullwidth "42"
            (int, "42"),
            (int, "1_000"),
            (float, "1e3"),
            (float, ""),
            (str, ""),
            (list[str], "a,b,c"),
            (list[str], '["a","b"]'),
            (dict[str, int], '{"a": 1}'),
            (dict[str, int], "oops"),
            (int | None, ""),
            (int | None, "42"),
            # #517 review regressions: a Json marker makes the field
            # non-complex (raw string passes through; Json decodes it),
            # PEP 695 aliases resolve to their value, and RootModel is judged
            # by its root annotation. All three used to false-FAIL here.
            (Json[list[str]], '["a","b"]'),
            (Json[list[str]], "nonsense"),
            (Hosts, '["a","b"]'),
            (Hosts, "a,b"),
            (RootModel[str], "plain"),
            (RootModel[list[str]], '["a","b"]'),
            (RootModel[list[str]], "a,b"),
        ],
    )
    def test_verdict_matches_real_pydantic_settings(self, monkeypatch, tmp_path, tp, raw):
        settings_cls = create_model("Settings", __base__=BaseSettings, VALUE=(tp, ...))

        result, real_ok = _validate(monkeypatch, tmp_path, settings_cls, f"VALUE={raw}\n")

        assert result.valid == real_ok, (
            f"validate said valid={result.valid} but the real app "
            f"{'starts' if real_ok else 'crashes'} for VALUE: {tp} = {raw!r} "
            f"(type_errors={result.type_errors})"
        )


class TestEnvSourceOptionsParity:
    """#953: pydantic-settings env-source options must match runtime verdicts."""

    def test_nested_delimiter_required_submodel_passes_and_is_not_extra(
        self, monkeypatch, tmp_path
    ):
        """#953 item 1: DATABASE__* satisfies required DATABASE under extra='forbid'."""
        from pydantic import BaseModel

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
        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert result.type_errors == {}
        assert result.valid is True

        # A bare prefix without the delimiter boundary stays an extra variable.
        lookalike, lookalike_ok = _validate(
            monkeypatch,
            tmp_path,
            Settings,
            "DATABASE__URL=postgres://localhost/app\nDATABASEX_URL=extra\n",
        )
        assert lookalike_ok is False
        assert lookalike.extra_vars == {"DATABASEX_URL"}
        assert lookalike.valid is False

        # Case-insensitive lowercase nested BaseModel fields also bind UPPERCASE .env keys.
        class LowerDb(BaseModel):
            url: str
            pool_size: int = 5

        class LowerSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", extra="forbid")

            database: LowerDb

        lower_res, lower_ok = _validate(
            monkeypatch,
            tmp_path,
            LowerSettings,
            "DATABASE__URL=postgres://localhost/app\nDATABASE__POOL_SIZE=10\n",
        )
        assert lower_ok is True
        assert lower_res.valid is True, (
            lower_res.missing_required,
            lower_res.extra_vars,
            lower_res.type_errors,
        )

    def test_nested_delimiter_invalid_or_missing_leaf_fails_validate(self, monkeypatch, tmp_path):
        """#953 item 2: bad nested type or missing required nested field must fail."""
        from pydantic import BaseModel, ConfigDict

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
        assert "DATABASE" in bad_int.type_errors
        assert "POOL_SIZE" in bad_int.type_errors["DATABASE"]

        bad_extra, extra_ok = _validate(
            monkeypatch, tmp_path, Settings, "DATABASE__UNKNOWN=surprise\n"
        )
        assert extra_ok is False
        assert bad_extra.valid is False
        assert "DATABASE" in bad_extra.type_errors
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
        assert "DATABASE" in missing_leaf.type_errors
        assert "URL" in missing_leaf.type_errors["DATABASE"]

    def test_nested_delimiter_max_split_and_encrypted_leaves(self, monkeypatch, tmp_path):
        """env_nested_max_split and encrypted nested leaves behave safely."""
        from typing import Annotated

        from pydantic import BaseModel, Field, model_validator

        from tests.validator_helpers import _dotenvx_ciphertext

        class MaxSplitSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", env_nested_max_split=1)

            LABELS: dict[str, str]

        monkeypatch.delenv("LABELS__A__B", raising=False)
        split_res, split_ok = _validate(monkeypatch, tmp_path, MaxSplitSettings, "LABELS__A__B=v\n")
        assert split_ok is True
        assert split_res.valid is True

        # Plain nested model without custom validators: encrypted leaf passes while bad
        # sibling plaintext leaf still fails.
        class DbNoCustomValidators(BaseModel):
            PASSWORD: str = Field(default="", min_length=8)
            POOL_SIZE: Annotated[int, Field(ge=1)] = 5

        class PlainNestedSettings(BaseSettings):
            model_config = SettingsConfigDict(env_nested_delimiter="__", extra="forbid")

            DATABASE: DbNoCustomValidators

        cipher = _dotenvx_ciphertext(12)
        env_ok = tmp_path / ".env.enc_ok"
        env_ok.write_text(
            f"DATABASE__PASSWORD={cipher}\nDATABASE__POOL_SIZE=10\n", encoding="utf-8"
        )
        res_ok = Validator().validate(
            EnvParser().parse(env_ok),
            SchemaLoader().extract_metadata(PlainNestedSettings),
            check_encryption=False,
        )
        assert res_ok.valid is True, res_ok.type_errors

        env_bad_sibling = tmp_path / ".env.enc_bad"
        env_bad_sibling.write_text(
            f"DATABASE__PASSWORD={cipher}\nDATABASE__POOL_SIZE=0\n", encoding="utf-8"
        )
        res_bad = Validator().validate(
            EnvParser().parse(env_bad_sibling),
            SchemaLoader().extract_metadata(PlainNestedSettings),
            check_encryption=False,
        )
        assert res_bad.valid is False
        assert "POOL_SIZE" in res_bad.type_errors["DATABASE"]

        # With custom validators on the model, an encrypted nested leaf fails closed.
        class CheckedNestedSettings(PlainNestedSettings):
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

        # When every nested leaf is encrypted and no custom validator exists, DATABASE passes.
        env_all_enc = tmp_path / ".env.all_enc"
        env_all_enc.write_text(f"DATABASE__PASSWORD={cipher}\n", encoding="utf-8")
        res_all_enc = Validator().validate(
            EnvParser().parse(env_all_enc),
            SchemaLoader().extract_metadata(PlainNestedSettings),
            check_encryption=False,
        )
        assert res_all_enc.valid is True, res_all_enc.type_errors

        # A malformed top-level JSON value combined with nested delimiter vars fails cleanly.
        env_bad_top_json = tmp_path / ".env.bad_top_json"
        env_bad_top_json.write_text(
            "DATABASE={not-json\nDATABASE__POOL_SIZE=10\n", encoding="utf-8"
        )
        res_bad_top = Validator().validate(
            EnvParser().parse(env_bad_top_json),
            SchemaLoader().extract_metadata(PlainNestedSettings),
            check_encryption=False,
        )
        assert res_bad_top.valid is False
        assert "DATABASE" in res_bad_top.type_errors

    def test_no_decode_force_decode_and_enable_decoding_parity(self, monkeypatch, tmp_path):
        """#953 item 3: NoDecode, ForceDecode, and enable_decoding=False match runtime."""
        from typing import Annotated

        from pydantic import field_validator
        from pydantic_settings import ForceDecode, NoDecode

        class CsvSettings(BaseSettings):
            numbers: Annotated[list[int], NoDecode]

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

        # DiffEngine must also respect NoDecode so '1,2,3' vs '[1,2,3]' is drift, not equal.
        diff_res = TestDiffSchemaIntBoolParity._diff(
            tmp_path, "NUMBERS=1,2,3\n", "NUMBERS=[1,2,3]\n", CsvSettings
        )
        assert diff_res.changed_count == 1

    def test_env_parse_none_str_parity(self, monkeypatch, tmp_path):
        """#953 item 4: env_parse_none_str turns matching string into None before validation."""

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

        # DiffEngine also treats OPTIONAL_URL=null and OPTIONAL_URL="other" as unequal, and
        # two OPTIONAL_URL=null values as equal.
        diff_res = TestDiffSchemaIntBoolParity._diff(
            tmp_path,
            "DATABASE_URL=postgres://a\nOPTIONAL_URL=null\n",
            "DATABASE_URL=postgres://a\nOPTIONAL_URL=literal\n",
            NonNullSettings,
        )
        assert diff_res.changed_count == 1

    def test_populate_by_name_validate_by_name_alias_and_empty_extras(self, monkeypatch, tmp_path):
        """#953 item 5: populate_by_name / validate_by_name / validate_by_alias + empty extras."""

        class PopulateSettings(BaseSettings):
            model_config = SettingsConfigDict(populate_by_name=True, extra="forbid")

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
        assert pop_res.missing_required == set()
        assert pop_res.extra_vars == set()
        assert pop_res.valid is True, pop_res.type_errors

        # Non-empty extra under extra='forbid' still fails.
        non_empty_res, real_non_empty = _validate(
            monkeypatch,
            tmp_path,
            PopulateSettings,
            "DATABASE_URL=postgres://x\nNON_EMPTY_EXTRA=1\n",
        )
        assert real_non_empty is False
        assert non_empty_res.extra_vars == {"NON_EMPTY_EXTRA"}
        assert non_empty_res.valid is False

        # validate_by_alias=False accepts ONLY field name, rejecting alias.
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

    def test_cli_validate_ci_end_to_end_on_issue_953_cases(self, monkeypatch, tmp_path):
        """Real CLI (envdrift validate --ci) agrees with runtime on #953 cases."""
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

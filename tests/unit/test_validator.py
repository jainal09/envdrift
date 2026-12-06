"""Tests for Validator."""

import os
import re
import sys

import pytest
from pydantic import AliasChoices, AliasPath, Field, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import MODEL_ERROR_KEY, Validator
from tests.validator_helpers import (
    _dotenvx_ciphertext,
    _port_must_be_positive,
    _without_env,
)


class _PrefixedSensitiveSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MYAPP_", extra="forbid")

    api_key: str = Field(json_schema_extra={"sensitive": True})


class _AliasChoicesSensitiveSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MYAPP_", extra="forbid")

    api_key: str = Field(
        validation_alias=AliasChoices("API_KEY", "LEGACY_API_KEY"),
        json_schema_extra={"sensitive": True},
    )


class TestValidator:
    """Test cases for Validator."""

    def test_validate_missing_required(self, tmp_path, test_settings_class):
        """Detect missing required vars."""
        # Missing API_KEY and JWT_SECRET
        content = """
DATABASE_URL=postgres://localhost/db
REDIS_URL=redis://localhost:6379
HOST=0.0.0.0
PORT=8000
DEBUG=true
NEW_FEATURE_FLAG=enabled
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "API_KEY" in result.missing_required
        assert "JWT_SECRET" in result.missing_required

    def test_validate_extra_vars_forbid(self, tmp_path, test_settings_class):
        """Reject extra vars when schema has extra=forbid."""
        content = """
DATABASE_URL=postgres://localhost/db
REDIS_URL=redis://localhost:6379
API_KEY=test
JWT_SECRET=secret
HOST=0.0.0.0
PORT=8000
DEBUG=true
NEW_FEATURE_FLAG=enabled
EXTRA_VAR=not_in_schema
ANOTHER_EXTRA=also_not_in_schema
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "EXTRA_VAR" in result.extra_vars
        assert "ANOTHER_EXTRA" in result.extra_vars

    def test_validate_uppercase_env_lowercase_schema_case_insensitive(self, tmp_path):
        """UPPERCASE .env satisfies lowercase Pydantic fields (issue #306).

        Pydantic Settings defaults to case_sensitive=False, so an UPPERCASE
        .env loaded into lowercase model fields must validate. The validator
        must not report the fields as missing_required NOR the env vars as
        extra_vars.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            api_key: str = Field(json_schema_extra={"sensitive": True})
            database_url: str

        content = """
API_KEY=encrypted:secret
DATABASE_URL=postgres://localhost/db
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=True)

        # No false missing_required and no false extra_vars.
        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert result.valid is True
        # Encryption check should resolve API_KEY -> api_key (sensitive),
        # and since the value is encrypted it must not be flagged.
        assert result.unencrypted_secrets == set()

    def test_validate_uppercase_env_case_insensitive_detects_real_issues(self, tmp_path):
        """Case-insensitive matching still surfaces genuine missing/type/secret issues.

        With a lowercase schema and UPPERCASE .env, a truly absent required
        field is still missing_required, a plaintext sensitive value is still
        flagged unencrypted, and a bad type still errors (no false positives
        from case-folding, no false negatives either).
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            api_key: str = Field(json_schema_extra={"sensitive": True})
            port: int
            missing_one: str

        content = """
API_KEY=plaintext-secret
PORT=not_a_number
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=True)

        assert "missing_one" in result.missing_required
        assert "port" in result.type_errors
        # API_KEY plaintext resolves to sensitive api_key -> unencrypted.
        assert "api_key" in result.unencrypted_secrets
        assert result.valid is False

    def test_case_insensitive_collision_is_surfaced_not_silent(self, tmp_path):
        """Two .env keys differing only in case must not be silently dropped.

        With case-insensitive matching (issue #306), ``API_KEY`` and
        ``api_key`` collapse to the same lower-cased bucket. Pydantic Settings
        resolves this last-wins; the validator must stay deterministic (last
        occurrence wins) AND surface a warning so the dropped value is not lost
        silently (greptile P2).
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            api_key: str

        # Both spellings present; the last (lowercase) one wins for matching.
        content = """
API_KEY=first-value
api_key=second-value
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        # The collision must be reported, not swallowed.
        collision_warnings = [w for w in result.warnings if "collision" in w.lower()]
        assert len(collision_warnings) == 1, result.warnings
        warning = collision_warnings[0]
        assert "'API_KEY'" in warning
        assert "'api_key'" in warning
        # Deterministic last-wins: the later occurrence is kept, the earlier
        # one is reported as ignored.
        assert "value from 'api_key' is used" in warning
        assert "'API_KEY' ignored" in warning
        # Both names map to the schema field, so neither is a false extra var
        # and the required field is satisfied.
        assert result.extra_vars == set()
        assert result.missing_required == set()

    def test_no_collision_warning_without_case_clash(self, tmp_path):
        """Distinct env names that do not case-collide produce no collision warning."""

        class Settings(BaseSettings):
            api_key: str
            database_url: str

        content = """
API_KEY=secret
DATABASE_URL=postgres://localhost/db
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert [w for w in result.warnings if "collision" in w.lower()] == []

    def test_validate_extra_vars_ignore(self, tmp_path, permissive_settings_class):
        """Allow extra vars when schema has extra=ignore."""
        content = """
DATABASE_URL=postgres://localhost/db
HOST=0.0.0.0
EXTRA_VAR=allowed
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(permissive_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=False)

        # Should be valid - extra vars are ignored
        assert result.valid is True
        assert "EXTRA_VAR" not in result.extra_vars
        # But should have a warning
        assert any("EXTRA_VAR" in w for w in result.warnings)

    def test_validate_unencrypted_secrets(self, tmp_path, test_settings_class):
        """Detect unencrypted sensitive vars."""
        content = """
DATABASE_URL=postgres://localhost/db
REDIS_URL=redis://localhost:6379
API_KEY=plaintext-secret-exposed
JWT_SECRET=another-plaintext-secret
HOST=0.0.0.0
PORT=8000
DEBUG=true
NEW_FEATURE_FLAG=enabled
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=True)

        # Unencrypted secrets are warnings, not errors (valid is still True)
        assert result.valid is True
        assert result.warning_count > 0  # Has warnings for unencrypted secrets
        assert "DATABASE_URL" in result.unencrypted_secrets
        assert "REDIS_URL" in result.unencrypted_secrets
        assert "API_KEY" in result.unencrypted_secrets
        assert "JWT_SECRET" in result.unencrypted_secrets

    def test_validate_encrypted_secrets_pass(self, tmp_path, test_settings_class):
        """Pass when sensitive vars are encrypted."""
        content = """
DATABASE_URL="encrypted:BDQE123..."
REDIS_URL="encrypted:BDQE456..."
API_KEY="encrypted:BDQE789..."
JWT_SECRET="encrypted:BDQEabc..."
HOST=0.0.0.0
PORT=8000
DEBUG=true
NEW_FEATURE_FLAG=enabled
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=True)

        assert result.valid is True
        assert len(result.unencrypted_secrets) == 0

    def test_validate_type_mismatch(self, tmp_path, test_settings_class):
        """Detect obvious type mismatches."""
        content = """
DATABASE_URL=postgres://localhost/db
REDIS_URL=redis://localhost:6379
API_KEY=test
JWT_SECRET=secret
HOST=0.0.0.0
PORT=not_a_number
DEBUG=true
NEW_FEATURE_FLAG=enabled
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "PORT" in result.type_errors

    def test_validate_enforces_pydantic_field_constraints(self, tmp_path):
        """#18: field constraints (ge/le/Literal/min_length/pattern) must be enforced.

        validate previously did only name-based type checks and never instantiated
        the Settings class, so a config the real Pydantic schema REJECTS sailed
        through as 'Validation PASSED' (exit 0) — a false pass on the CI gate.
        """
        from typing import Literal

        from pydantic import Field
        from pydantic_settings import BaseSettings

        class ConstrainedSettings(BaseSettings):
            PORT: int = Field(ge=1, le=65535)
            LOG_LEVEL: Literal["debug", "info", "warning", "error"]
            APP_NAME: str = Field(min_length=3)
            VERSION: str = Field(pattern=r"^v\d+\.\d+\.\d+$")

        # Type-correct values that every constraint nonetheless rejects.
        env_file = tmp_path / ".env"
        env_file.write_text("PORT=99999\nLOG_LEVEL=trace\nAPP_NAME=ab\nVERSION=not-a-version\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(ConstrainedSettings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert set(result.type_errors) >= {"PORT", "LOG_LEVEL", "APP_NAME", "VERSION"}

    def test_validate_runs_custom_validator_on_plain_field(self, tmp_path):
        """A custom @field_validator on a plain-typed field is still enforced.

        The field is a bare ``str`` (no constraint metadata), so the only
        validation is the custom validator — has_constraints must flag it so the
        real model_validate pass runs and surfaces the rejection.
        """
        from pydantic import field_validator
        from pydantic_settings import BaseSettings

        class Settings(BaseSettings):
            NAME: str

            @field_validator("NAME")
            @classmethod
            def _no_spaces(cls, v: str) -> str:
                if " " in v:
                    raise ValueError("must not contain spaces")
                return v

        env_file = tmp_path / ".env"
        env_file.write_text("NAME=has spaces\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        assert schema.has_constraints is True  # custom validator detected

        result = Validator().validate(env, schema, check_encryption=False)
        assert result.valid is False
        assert "NAME" in result.type_errors

    def test_validate_constraint_pass_skips_missing_and_encrypted(self, tmp_path):
        """The constraint pass skips fields the env omits or encrypts, never
        double-reports a missing required field as a type error, and — per #472 —
        validates a present-but-empty value as the empty string pydantic-settings
        will actually see (so an empty min_length field fails like the real app).
        """
        from pydantic import Field
        from pydantic_settings import BaseSettings

        class Settings(BaseSettings):
            PORT: int = Field(ge=1, le=65535)  # present + valid
            SECRET: str = Field(min_length=10)  # encrypted -> can't constraint-check
            NOTES: str = Field(min_length=5)  # empty -> '' fails min_length (#472)
            REQUIRED_MISSING: str = Field(min_length=3)  # absent from env

        env_file = tmp_path / ".env"
        env_file.write_text("PORT=8080\nSECRET=encrypted:abc\nNOTES=\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        # Absent required field is reported as missing, not a min_length type error.
        assert "REQUIRED_MISSING" in result.missing_required
        assert "REQUIRED_MISSING" not in result.type_errors
        # Encrypted values are not flagged by the constraint pass.
        assert "SECRET" not in result.type_errors
        # The real app sees NOTES='' and raises string_too_short at startup.
        assert "NOTES" in result.type_errors

    @pytest.mark.parametrize(
        "constraint",
        ["field", "model"],
        ids=["field-min-length", "model-str-min-length"],
    )
    def test_constraint_pass_does_not_judge_an_encrypted_value_by_its_default(
        self, tmp_path, constraint
    ):
        """An encrypted value is left out, so the model checks the default instead.

        An empty default fails ``min_length=1``, whether the field or the model
        config sets it, and ``validate --ci`` failed a file whose real value it
        never saw. The error is dropped for that field only: an empty plaintext
        value and a field the file leaves out still fail, as in the real app.
        """
        if constraint == "field":

            class Settings(BaseSettings):
                API_KEY: str = Field("", min_length=1)
                NOTES: str = Field("x", min_length=1)
                ABSENT: str = Field("", min_length=1)

        else:

            class Settings(BaseSettings):
                model_config = SettingsConfigDict(str_min_length=1)
                API_KEY: str = ""
                NOTES: str = "x"
                ABSENT: str = ""

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nNOTES=\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert "API_KEY" not in result.type_errors, result.type_errors
        assert "NOTES" in result.type_errors  # empty plaintext: the app sees ''
        assert "ABSENT" in result.type_errors  # the app validates this default too

    @pytest.mark.parametrize("check", ["after", "before", "post-init"])
    def test_model_validator_does_not_judge_an_encrypted_value_by_its_default(
        self, tmp_path, check
    ):
        """A model check saw the default of a value that is encrypted (#1032).

        The constraint pass left the encrypted value out, so the model filled in the
        field's default, the validator rejected it, and ``validate --ci`` failed a
        file whose real value it never saw, saying the key the file sets is required.
        A stand-in takes its place now. Whether it is set is a read of a value envdrift
        cannot decrypt (it can be empty), so the error says that, naming the value: the
        second fix #1032 lists.
        """
        if check == "after":

            class Settings(BaseSettings):
                API_KEY: str = ""

                @model_validator(mode="after")
                def need_key(self):
                    if not self.API_KEY:
                        raise ValueError("API_KEY is required")
                    return self

        elif check == "before":

            class Settings(BaseSettings):
                API_KEY: str = ""

                @model_validator(mode="before")
                @classmethod
                def need_key(cls, data):
                    if not data.get("API_KEY"):
                        raise ValueError("API_KEY is required")
                    return data

        else:

            class Settings(BaseSettings):
                API_KEY: str = ""

                def model_post_init(self, context, /):
                    if not self.API_KEY:
                        raise ValueError("API_KEY is required")

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors[MODEL_ERROR_KEY]
        assert "API_KEY is required" not in message, message
        assert "read the encrypted API_KEY" in message, message
        assert not result.warnings

    def test_a_model_error_about_plaintext_values_beside_an_encrypted_one_fails(self, tmp_path):
        """Dropping every model error whenever a value is encrypted would pass ``MIN > MAX``."""

        class Settings(BaseSettings):
            API_KEY: str = ""
            MIN: int = 0
            MAX: int = 10

            @model_validator(mode="after")
            def ordered(self):
                if self.MIN > self.MAX:
                    raise ValueError("MIN must not exceed MAX")
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nMIN=5\nMAX=1\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors[MODEL_ERROR_KEY]
        assert "MIN must not exceed MAX" in message
        assert "stood in for the encrypted API_KEY" in message, message

    @pytest.mark.parametrize("check", ["after", "wrap", "post-init"])
    def test_an_encrypted_value_with_a_failing_default_does_not_stop_the_model_checks(
        self, tmp_path, check
    ):
        """The default ``""`` fails ``min_length=1``, which stopped the model's own checks.

        Pydantic runs ``mode="after"`` and ``"wrap"`` model validators, and
        ``model_post_init``, only once every field is valid, so dropping the default's
        error passed ``PORT=0``. The ciphertext stands in instead of the default, so
        the checks run and reject ``PORT=0`` whatever the secret is.
        """
        if check == "after":

            class Settings(BaseSettings):
                API_KEY: str = Field("", min_length=1)
                PORT: int = 8080

                @model_validator(mode="after")
                def port_positive(self):
                    _port_must_be_positive(self)
                    return self

        elif check == "wrap":

            class Settings(BaseSettings):
                API_KEY: str = Field("", min_length=1)
                PORT: int = 8080

                @model_validator(mode="wrap")
                @classmethod
                def port_positive(cls, data, handler):
                    model = handler(data)
                    _port_must_be_positive(model)
                    return model

        else:

            class Settings(BaseSettings):
                API_KEY: str = Field("", min_length=1)
                PORT: int = 8080

                def model_post_init(self, context, /):
                    _port_must_be_positive(self)

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False, result.type_errors
        assert set(result.type_errors) == {MODEL_ERROR_KEY}, result.type_errors
        assert "PORT must be positive" in result.type_errors[MODEL_ERROR_KEY]

    def test_a_plaintext_error_is_reported_beside_an_encrypted_value(self, tmp_path):
        """A plaintext field's own error is reported, and the encrypted value is not judged."""

        class Settings(BaseSettings):
            API_KEY: str = Field("", min_length=1)
            PORT: int = Field(8080, ge=1)

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert set(result.type_errors) == {"PORT"}, result.type_errors

    def test_without_a_stand_in_a_failing_default_still_says_the_checks_could_not_run(
        self, tmp_path
    ):
        """When envdrift cannot derive the model, an optional encrypted value is not checked.

        Its default fails ``min_length=1`` and would stop the model's own checks: the
        error says they could not run, rather than passing ``PORT=0``.
        """

        class Settings(BaseSettings):
            API_KEY: str = Field("", min_length=1)
            PORT: int = 8080

            def __init_subclass__(cls, **kwargs):
                raise TypeError("Settings is final")

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors["API_KEY"]
        assert "could not stand in" in message and "could not run" in message, message

    def test_without_a_stand_in_a_valid_default_does_not_pass_the_model_checks(
        self, tmp_path, monkeypatch
    ):
        """When envdrift cannot derive the model, an optional encrypted value fell back to its default.

        ``API_KEY=""`` is valid, and the check that rejects ``PORT=0`` once a key is set saw no
        key, so validate passed a file the app, given its key, rejects.
        """

        class Settings(BaseSettings):
            API_KEY: str = ""
            PORT: int = 8080

            def __init_subclass__(cls, **kwargs):
                raise TypeError("Settings is final")

            @model_validator(mode="after")
            def port_positive_with_a_key(self):
                if self.API_KEY:
                    _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("API_KEY=sk-live-key\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors["API_KEY"]
        assert "could not stand in" in message and "could not run" in message, message

    @pytest.mark.parametrize("check", ["after", "wrap", "post-init"])
    @pytest.mark.parametrize("port", ["0", "1"])
    def test_an_encrypted_required_value_does_not_stop_the_model_validators(
        self, tmp_path, check, port
    ):
        """A required field whose value is encrypted was left out, so pydantic reported it missing.

        That error is dropped (the base check sees the value), and the model's
        ``mode="after"``/``"wrap"`` validators and ``model_post_init`` never ran:
        ``PORT=0`` passed ``validate --ci`` (#1034). The ciphertext now stands in.
        """
        if check == "after":

            class Settings(BaseSettings):
                API_KEY: str
                PORT: int = 8080

                @model_validator(mode="after")
                def port_positive(self):
                    _port_must_be_positive(self)
                    return self

        elif check == "wrap":

            class Settings(BaseSettings):
                API_KEY: str
                PORT: int = 8080

                @model_validator(mode="wrap")
                @classmethod
                def port_positive(cls, data, handler):
                    model = handler(data)
                    _port_must_be_positive(model)
                    return model

        else:

            class Settings(BaseSettings):
                API_KEY: str
                PORT: int = 8080

                def model_post_init(self, context, /):
                    _port_must_be_positive(self)

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY=encrypted:BAAAexample\nPORT={port}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        if port == "1":
            assert result.valid is True, result.type_errors
        else:
            assert result.valid is False
            assert set(result.type_errors) == {MODEL_ERROR_KEY}, result.type_errors
            assert "PORT must be positive" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize("constrained", ["label", "payload"])
    def test_a_stand_in_never_replaces_a_value_another_field_reads(
        self, tmp_path, monkeypatch, constrained
    ):
        """Two fields can read one model input: ``payload`` by name, ``label`` by alias.

        The stand-in for the encrypted ``APP_payload`` replaced the plaintext ``x`` that
        ``label`` reads, so ``min_length=5`` judged the ciphertext, and a file the app rejects
        passed. pydantic-settings gives that input the value of the field declared last. Kept,
        the ``x`` passed ``payload``'s own ``min_length=5``: the stand-in kept any value its
        field rejected, not only the ciphertext.
        """
        payload_field = Field(min_length=5) if constrained == "payload" else Field()
        label_field = Field(alias="payload", min_length=5 if constrained == "label" else 0)

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            payload: str = payload_field
            label: str = label_field

            @model_validator(mode="after")
            def checks(self):
                return self

        _without_env(monkeypatch, "APP_payload", "payload")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("APP_payload=a-long-secret\npayload=x\n")
        with pytest.raises(ValidationError, match="at least 5 characters"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text("APP_payload=encrypted:BAAAexample\npayload=x\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "at least 5 characters" in " ".join(result.type_errors.values()), result.type_errors

    @pytest.mark.parametrize(("encrypted_last", "valid"), [(True, False), (False, True)])
    def test_a_shared_key_reads_the_value_of_the_field_declared_last(
        self, tmp_path, monkeypatch, encrypted_last, valid
    ):
        """``label`` reads ``payload`` by alias, and ``payload`` reads ``APP_payload``.

        pydantic-settings gives the shared ``payload`` input the value of the field declared
        last. Declared after ``label``, the encrypted ``APP_payload`` is what both read, but the
        check judged the plaintext ``relaxed`` and passed a file the app, given the decrypted
        ``strict``, rejects. Declared first, the plaintext is what both read, as validate checks.
        """

        class LabelFirst(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            label: str = Field(alias="payload")
            payload: str = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def strict_port(self):
                if self.payload == "strict":
                    _port_must_be_positive(self)
                return self

        class PayloadFirst(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            payload: str = ""
            label: str = Field(alias="payload")
            PORT: int = 8080

            @model_validator(mode="after")
            def strict_port(self):
                if self.payload == "strict":
                    _port_must_be_positive(self)
                return self

        model = LabelFirst if encrypted_last else PayloadFirst
        _without_env(monkeypatch, "payload", "APP_payload", "APP_PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("payload=relaxed\nAPP_payload=strict\nAPP_PORT=0\n")
        if valid:
            model(_env_file=decrypted)  # the app reads the plaintext, and accepts the file
        else:
            with pytest.raises(ValidationError, match="PORT must be positive"):
                model(_env_file=decrypted)  # the app reads the decrypted value, and rejects it
        env_file = tmp_path / ".env"
        env_file.write_text(f"payload=relaxed\nAPP_payload={_dotenvx_ciphertext(6)}\nAPP_PORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(model)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is valid
        if valid:
            assert MODEL_ERROR_KEY not in result.type_errors
        else:
            assert "read the encrypted label, payload" in result.type_errors[MODEL_ERROR_KEY]

    def test_an_encrypted_value_read_from_inside_json_does_not_pass_the_model_checks(
        self, tmp_path, monkeypatch
    ):
        """``AliasPath("PAYLOAD", "token")`` reads ``token`` from inside the JSON value of ``PAYLOAD``.

        No stand-in reaches it there: the model reported ``token`` missing, validate dropped
        that as a variable the file has, and the check that rejects ``PORT=0`` never ran.
        """

        class Settings(BaseSettings):
            token: str = Field(validation_alias=AliasPath("PAYLOAD", "token"))
            PORT: int = 8080

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "PAYLOAD", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text('PAYLOAD={"token": "x"}\nPORT=0\n')
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text("PAYLOAD=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors["token"]
        assert "inside the JSON value of PAYLOAD" in message and "could not run" in message

    def test_an_encrypted_secret_stands_in_as_the_type_its_field_reads(self, tmp_path):
        """The stand-in is what the field makes of the ciphertext: a ``SecretStr`` here."""
        from pydantic import SecretStr

        class Settings(BaseSettings):
            API_KEY: SecretStr
            PORT: int = 8080

            @model_validator(mode="after")
            def checks(self):
                if not isinstance(self.API_KEY, SecretStr):
                    raise ValueError("API_KEY must be a SecretStr")
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "PORT must be positive" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize("check", ["prefix", "compare"])
    def test_a_model_check_that_reads_an_encrypted_value_fails_validation(self, tmp_path, check):
        """A check that reads the value judges a plaintext envdrift does not have.

        ``API_KEY.startswith("sk_")`` judged the ciphertext, and an encrypted ``PORT`` was
        compared as its ciphertext text. Either way the verdict says nothing about the file.
        """

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            @model_validator(mode="after")
            def checks(self):
                if check == "prefix" and not self.API_KEY.startswith("sk_"):
                    raise ValueError("API_KEY must be a live key")
                _port_must_be_positive(self)
                return self

        encrypted = "API_KEY" if check == "prefix" else "PORT"
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY=sk_live\nPORT=8080\n{encrypted}=encrypted:BAAAexample\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors[MODEL_ERROR_KEY]
        assert f"read the encrypted {encrypted}" in message and "could not judge" in message

    def test_a_model_check_that_branches_on_an_encrypted_value_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """``PORT`` is checked only when ``POLICY`` is ``strict``, and ``POLICY`` is encrypted.

        Its ciphertext stood in, did not equal ``strict``, and the check was skipped:
        validate passed a file the app, given ``POLICY=strict``, rejects.
        """

        class Settings(BaseSettings):
            POLICY: str = "strict"
            PORT: int = 8080

            @model_validator(mode="after")
            def strict_port(self):
                if self.POLICY == "strict":
                    _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "POLICY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("POLICY=strict\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text("POLICY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted POLICY" in result.type_errors[MODEL_ERROR_KEY]

    def test_a_check_of_whether_an_encrypted_flag_is_set_does_not_pass(self, tmp_path, monkeypatch):
        """``PORT`` is checked unless ``FLAG`` is true, and ``FLAG: bool`` is encrypted.

        The stand-in was always true, so the check was skipped, though ``FLAG=false``
        decrypts as false and the app rejects ``PORT=0``: whether a bool or a number is true
        is a read of its value.
        """

        class Settings(BaseSettings):
            FLAG: bool = True
            PORT: int = 8080

            @model_validator(mode="after")
            def port_unless_flag(self):
                if not self.FLAG:
                    _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "FLAG", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("FLAG=false\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"FLAG={_dotenvx_ciphertext(5)}\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted FLAG" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize(
        ("text_bytes", "strip", "decrypted"),
        [(0, False, "API_KEY=\n"), (8, True, "API_KEY='        '\n")],
        ids=["empty", "blank-stripped"],
    )
    def test_whether_encrypted_text_is_set_is_a_read(
        self, tmp_path, monkeypatch, text_bytes, strip, decrypted
    ):
        """An encrypted value can be one the app reads as ``""``.

        dotenvx encrypts an empty ``API_KEY=`` too, and ``str_strip_whitespace`` makes ``""``
        of a value of spaces, whose ciphertext holds eight bytes of text. A check that the key
        is set passed such files, which the app rejects: whether text is set is a read of it.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(str_strip_whitespace=strip)

            API_KEY: str = ""

            @model_validator(mode="after")
            def need_key(self):
                if not self.API_KEY:
                    raise ValueError("API_KEY is required")
                return self

        _without_env(monkeypatch, "API_KEY")
        decrypted_file = tmp_path / ".env.decrypted"
        decrypted_file.write_text(decrypted)
        with pytest.raises(ValidationError, match="API_KEY is required"):
            Settings(_env_file=decrypted_file)  # the app, given the value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(text_bytes)}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize("spelling", ["isinstance", "match"])
    def test_a_check_of_the_type_of_an_encrypted_value_does_not_pass(
        self, tmp_path, monkeypatch, spelling
    ):
        """``PORT`` is checked once ``API_KEY`` is text, and ``API_KEY: str | None`` is encrypted.

        ``isinstance(API_KEY, str)`` was false of the stand-in, and so was ``case str():``,
        so the check was skipped, though the decrypted key is text and the app rejects
        ``PORT=0``: the type of a value is a read of it.
        """

        class Settings(BaseSettings):
            API_KEY: str | None = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def port_with_a_text_key(self):
                if spelling == "isinstance":
                    text = isinstance(self.API_KEY, str)
                else:
                    match self.API_KEY:
                        case str():
                            text = True
                        case _:
                            text = False
                if text:
                    _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("API_KEY=sk-live-key\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(11)}\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize(("port", "valid"), [("0", False), ("8080", True)])
    def test_a_type_check_of_a_plaintext_value_runs_beside_an_encrypted_one(
        self, tmp_path, port, valid
    ):
        """Only the stand-in raises when its type is asked: ``isinstance(PORT, int)`` runs."""

        class Settings(BaseSettings):
            API_KEY: str | None = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def int_port_positive(self):
                if isinstance(self.PORT, int):
                    _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(11)}\nPORT={port}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is valid
        if valid:
            assert MODEL_ERROR_KEY not in result.type_errors
        else:
            assert "PORT must be positive" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.xfail(
        sys.version_info < (3, 12),
        strict=False,
        reason="Python 3.11 lacks sys.monitoring for exact type() checks (see #1138)",
    )
    def test_a_check_of_the_exact_type_of_an_encrypted_value_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """``type(API_KEY) is str`` fails validation instead of skipping the check (#1126)."""

        class Settings(BaseSettings):
            API_KEY: str | None = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def port_with_a_text_key(self):
                if type(self.API_KEY) is str:
                    _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("API_KEY=sk-live-key\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(11)}\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    def test_a_field_check_that_reads_another_encrypted_value_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """``TOKEN``'s validator checks ``PORT`` only when ``POLICY`` is ``strict``; both are encrypted.

        It read the ``POLICY`` stand-in through ``info.data`` while it judged ``TOKEN``'s own
        ciphertext, whose verdict envdrift drops, and the read was dropped with it: validate
        passed a file the app, given ``POLICY=strict``, rejects.
        """
        from pydantic import field_validator

        class Settings(BaseSettings):
            POLICY: str = "strict"
            PORT: int = 8080
            TOKEN: str = ""

            @field_validator("TOKEN")
            @classmethod
            def strict_port(cls, value, info):
                if info.data.get("POLICY") == "strict" and info.data.get("PORT", 1) <= 0:
                    raise ValueError("PORT must be positive under the strict policy")
                return value

            @model_validator(mode="after")
            def checked(self):  # a check of the model's own, so encrypted values get stand-ins
                return self

        _without_env(monkeypatch, "POLICY", "PORT", "TOKEN")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("POLICY=strict\nPORT=0\nTOKEN=tok\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its values decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(
            f"POLICY={_dotenvx_ciphertext(6)}\nPORT=0\nTOKEN={_dotenvx_ciphertext(3)}\n"
        )

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted POLICY" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize("cause", ["validator", "env_parse_none_str"])
    @pytest.mark.parametrize(("port", "valid"), [("0", False), ("8080", True)])
    def test_an_encrypted_value_that_can_be_none_is_checked_as_none_too(
        self, tmp_path, monkeypatch, cause, port, valid
    ):
        """``PORT`` is checked only without a key, and the encrypted ``API_KEY`` can be None.

        A validator of the field's own makes ``disabled`` None, and ``env_parse_none_str``
        makes ``null`` None. The stand-in is never None, and ``is None`` asks it nothing, so
        validate passed ``PORT=0``, which the app, given the decrypted value, rejects. With
        ``PORT=8080`` the check passes either way, and so does validate.
        """
        from pydantic import field_validator

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(
                env_parse_none_str="null" if cause == "env_parse_none_str" else None
            )

            API_KEY: str | None = None
            PORT: int = 8080

            @model_validator(mode="after")
            def port_without_a_key(self):
                if self.API_KEY is None:
                    _port_must_be_positive(self)
                return self

        class WithValidator(Settings):
            @field_validator("API_KEY")
            @classmethod
            def disabled_is_none(cls, value):
                return None if value == "disabled" else value

        model = WithValidator if cause == "validator" else Settings
        none_text = "disabled" if cause == "validator" else "null"
        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text(f"API_KEY={none_text}\nPORT={port}\n")
        if valid:
            model(_env_file=decrypted)  # the app accepts the file with its value decrypted
        else:
            with pytest.raises(ValidationError, match="PORT must be positive"):
                model(_env_file=decrypted)  # the app rejects it
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(len(none_text))}\nPORT={port}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(model)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is valid
        if valid:
            assert MODEL_ERROR_KEY not in result.type_errors
        else:
            message = result.type_errors[MODEL_ERROR_KEY]
            assert "encrypted API_KEY is None" in message and "could not judge" in message

    @pytest.mark.parametrize("kind", ["text", "secret"])
    def test_a_check_that_an_encrypted_value_is_set_passes_when_nothing_makes_it_none(
        self, tmp_path, kind
    ):
        """A decrypted value is text, which only the field's own validators make None.

        With none of those, nor ``env_parse_none_str``, a check that the key is set passes,
        for a ``SecretStr`` too: its validators are pydantic's own.
        """
        from pydantic import SecretStr

        class Text(BaseSettings):
            API_KEY: str | None = None

            @model_validator(mode="after")
            def need_key(self):
                if self.API_KEY is None:
                    raise ValueError("API_KEY is required")
                return self

        class Secret(BaseSettings):
            API_KEY: SecretStr | None = None

            @model_validator(mode="after")
            def need_key(self):
                if self.API_KEY is None:
                    raise ValueError("API_KEY is required")
                return self

        model = Text if kind == "text" else Secret
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(model)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is True
        assert result.type_errors == {}

    @pytest.mark.parametrize(("port", "valid"), [("0", False), ("8080", True)])
    def test_a_before_validator_sees_the_none_env_parse_none_str_makes(
        self, tmp_path, monkeypatch, port, valid
    ):
        """``env_parse_none_str`` makes ``null`` None before any validator runs.

        A ``mode="before"`` model validator that checks ``PORT`` only without a key saw the
        stand-in in both runs, and validate passed ``PORT=0``, which the app, given the
        decrypted ``null``, rejects. With ``PORT=8080`` the check passes either way.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_parse_none_str="null")

            API_KEY: str | None = None
            PORT: int = 8080

            @model_validator(mode="before")
            @classmethod
            def port_without_a_key(cls, data):
                if data.get("API_KEY") is None and int(data.get("PORT", 1)) <= 0:
                    raise ValueError("PORT must be positive without a key")
                return data

        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text(f"API_KEY=null\nPORT={port}\n")
        if valid:
            Settings(_env_file=decrypted)  # the app accepts the file with its value decrypted
        else:
            with pytest.raises(ValidationError, match="PORT must be positive"):
                Settings(_env_file=decrypted)  # the app rejects it
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(4)}\nPORT={port}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is valid
        if not valid:
            assert "encrypted API_KEY is None" in result.type_errors[MODEL_ERROR_KEY]

    def test_a_field_validator_that_reads_an_encrypted_value_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """``PORT``'s validator checks it only when ``POLICY`` is ``strict``; the model has no other check.

        Only a model-level check gave encrypted values stand-ins, so ``info.data`` held
        ``POLICY``'s default, ``relaxed``, and validate passed a file the app, given the
        decrypted ``strict``, rejects.
        """
        from pydantic import field_validator

        class Settings(BaseSettings):
            POLICY: str = "relaxed"
            PORT: int = 8080

            @field_validator("PORT")
            @classmethod
            def strict_port(cls, value, info):
                if info.data.get("POLICY") == "strict" and value <= 0:
                    raise ValueError("PORT must be positive under the strict policy")
                return value

        _without_env(monkeypatch, "POLICY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("POLICY=strict\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"POLICY={_dotenvx_ciphertext(6)}\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted POLICY" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize(("port", "valid"), [("0", False), ("8080", True)])
    def test_a_field_validator_that_reads_only_plaintext_still_judges_the_file(
        self, tmp_path, port, valid
    ):
        """With a stand-in for the encrypted, required ``API_KEY``, ``PORT``'s own check runs."""
        from pydantic import field_validator

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            @field_validator("PORT")
            @classmethod
            def positive(cls, value):
                if value <= 0:
                    raise ValueError("PORT must be positive")
                return value

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\nPORT={port}\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is valid
        if valid:
            assert result.type_errors == {}
        else:
            assert "PORT must be positive" in result.type_errors["PORT"]

    @pytest.mark.parametrize("name", ["PORT", "port", "Port"])
    def test_a_control_is_kept_from_an_exported_variable_of_any_case(
        self, tmp_path, monkeypatch, name
    ):
        """An exported ``PORT``, ``port`` or ``Port`` replaced the file's ``PORT=0``.

        pydantic-settings reads the environment before the file, by any case, so the
        control that proves the app rejects the file did not raise. ``_without_env`` keeps
        each of them out.
        """

        class Settings(BaseSettings):
            PORT: int = 8080

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        monkeypatch.setenv(name, "1")
        _without_env(monkeypatch, "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("PORT=0\n")

        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)

    @pytest.mark.parametrize("name", ["DB__OPTIONS__DEBUG", "db__options__debug", "Db__Port"])
    def test_a_control_is_kept_from_an_exported_nested_variable(self, monkeypatch, name):
        """An exported variable nested under a listed name goes with it, by any case.

        pydantic-settings merges ``DB__OPTIONS__DEBUG`` into the file's ``DB`` mapping, and
        a strict nested model then rejected the key in the app control (#1129 review).
        Variables that only share the name's text, or nest it lower, stay.
        """
        unrelated = {"DBX__PORT": "1", "OTHER__DB": "1", "DB_PORT": "1", "XDB__PORT": "1"}
        monkeypatch.setenv(name, "1")
        for key, value in unrelated.items():
            monkeypatch.setenv(key, value)

        _without_env(monkeypatch, "DB")

        assert name not in os.environ
        assert {key: os.environ.get(key) for key in unrelated} == unrelated

    def test_a_before_validator_that_reads_an_encrypted_value_does_not_pass(self, tmp_path):
        """It dropped ``API_KEY`` for want of an ``sk_`` prefix, which no ciphertext has.

        pydantic then reported ``API_KEY`` missing, validate dropped that as a variable the
        file has, and the check that rejects ``PORT=0`` never ran.
        """

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            @model_validator(mode="before")
            @classmethod
            def drop_a_test_key(cls, data):
                if not str(data.get("API_KEY", "")).startswith("sk_"):
                    data = {key: value for key, value in data.items() if key != "API_KEY"}
                return data

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    def test_a_validator_that_drops_a_stand_in_for_a_default_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """A before-validator dropped what lacks a dunder probe, the stand-in among it.

        ``API_KEY`` then took its default, ``""``, no error said it was missing, and the
        check of ``PORT``, which runs once a key is set, was skipped: validate passed a file
        the app, given the decrypted key, rejects. A dunder probe raises ``AttributeError`` on
        ``_StandIn`` without triggering a read error, so only the stand-in's absence from the
        model shows the drop.
        """

        class Settings(BaseSettings):
            API_KEY: str = ""
            PORT: int = 8080

            @model_validator(mode="before")
            @classmethod
            def builtin_primitives_only(cls, data):
                return {
                    key: value for key, value in data.items() if hasattr(value, "__getnewargs__")
                }

            @model_validator(mode="after")
            def port_with_a_key(self):
                if self.API_KEY:
                    _port_must_be_positive(self)
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("API_KEY=sk-live-key\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors["API_KEY"]
        assert "replaced" in message and "could not run" in message, message

    def test_a_validator_that_drops_a_stand_in_does_not_pass_the_file(self, tmp_path):
        """Dropped without a read, the stand-in left ``API_KEY`` missing, which validate dropped."""

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            @model_validator(mode="before")
            @classmethod
            def drop_the_key(cls, data):
                return {key: value for key, value in data.items() if key != "API_KEY"}

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors["API_KEY"]
        assert "removed" in message and "could not run" in message, message

    @pytest.mark.parametrize("port", ["0", "1"])
    def test_encrypted_values_that_share_an_input_key_get_one_verdict(self, tmp_path, port):
        """``payload`` (``APP_payload``) and ``label`` (alias ``payload``) read one model input.

        Each stand-in went to that input unless one was there, in the order of a set: the
        ``int`` field accepted only its own, so the verdict changed with the hash seed.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            payload: int = 0
            label: str = Field("", alias="payload")
            PORT: int = 8080

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text(
            f"APP_payload=encrypted:BAAAfirst\npayload=encrypted:BAAAsecond\nAPP_PORT={port}\n"
        )

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        if port == "1":
            assert result.valid is True, result.type_errors
        else:
            assert set(result.type_errors) == {MODEL_ERROR_KEY}, result.type_errors

    @pytest.mark.parametrize(
        ("choices", "valid"),
        [
            (AliasChoices("PAYLOAD", AliasPath("PAYLOAD", "token")), True),
            (AliasChoices(AliasPath("PAYLOAD", "token"), "PAYLOAD"), False),
        ],
        ids=["plain-first", "nested-first"],
    )
    def test_an_encrypted_value_is_read_by_its_first_alias_choice(self, tmp_path, choices, valid):
        """pydantic-settings reads ``PAYLOAD`` by the first choice that names it.

        Plain first, the field holds the whole value, and a stand-in reaches it: validate
        failed it, saying the checks could not run, as if the field read it from inside JSON.
        """

        class Settings(BaseSettings):
            token: str = Field(validation_alias=choices)
            PORT: int = 8080

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("PAYLOAD=encrypted:BAAAexample\nPORT=1\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is valid, result.type_errors

    def test_model_checks_that_cannot_finish_with_a_stand_in_fail_validation(self, tmp_path):
        """``re.fullmatch`` reads the stand-in in C, where no read of it can be seen.

        It raises TypeError: the checks did not finish, so they did not check the file,
        and that is no PASS.
        """

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            @model_validator(mode="after")
            def live_key(self):
                if not re.fullmatch(r"sk_\w+", self.API_KEY):
                    raise ValueError("API_KEY must be a live key")
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors[MODEL_ERROR_KEY]
        assert "raised TypeError" in message and "did not finish" in message, message
        assert "encrypted API_KEY" in message
        assert not result.warnings

    def test_a_model_envdrift_cannot_derive_from_fails_validation(self, tmp_path):
        """With no stand-in, the encrypted required value stops the checks, and the error says so."""

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            def __init_subclass__(cls, **kwargs):
                raise TypeError("Settings is final")

            @model_validator(mode="after")
            def port_positive(self):
                _port_must_be_positive(self)
                return self

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=encrypted:BAAAexample\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        message = result.type_errors["API_KEY"]
        assert "could not stand in" in message and "could not run" in message, message

    @pytest.mark.parametrize("check", ["post-init", "root-validator"])
    @pytest.mark.parametrize("api_key", ["plaintext", "encrypted:BAAAexample"])
    def test_a_schema_whose_only_check_is_model_level_still_runs_it(self, tmp_path, check, api_key):
        """With no constraint or other validator, the model pass did not run at all."""
        if check == "post-init":

            class Settings(BaseSettings):
                API_KEY: str
                PORT: int = 8080

                def model_post_init(self, context, /):
                    _port_must_be_positive(self)

        else:
            from pydantic import root_validator

            with pytest.warns(DeprecationWarning):

                class Settings(BaseSettings):
                    API_KEY: str
                    PORT: int = 8080

                    @root_validator(skip_on_failure=True)
                    @classmethod
                    def port_positive(cls, values):
                        if values["PORT"] <= 0:
                            raise ValueError("PORT must be positive")
                        return values

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={api_key}\nPORT=0\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False, result.type_errors
        assert "PORT must be positive" in result.type_errors[MODEL_ERROR_KEY]

    def test_constraint_pass_skips_empty_when_env_ignore_empty(self, tmp_path):
        """With env_ignore_empty=True the env source drops '' (the field is
        unset), so the constraint pass must not feed it to the model (#472)."""
        from pydantic import Field
        from pydantic_settings import BaseSettings, SettingsConfigDict

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_ignore_empty=True)

            NOTES: str = Field("default-note", min_length=5)

        env_file = tmp_path / ".env"
        env_file.write_text("NOTES=\n", encoding="utf-8")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        # The real app starts (the default is used); validate must agree.
        assert "NOTES" not in result.type_errors
        assert result.valid is True

    def test_constraint_pass_fails_closed_on_non_validation_error(self, tmp_path):
        """An unexpected model error fails the file without echoing setting values.

        The app raises it when it builds the settings, and does not start. validate
        recorded only a warning, so ``--ci`` passed the file (#1098).
        """
        sentinel = "do-not-echo-" + "sensitive-value"

        class Settings(BaseSettings):
            api_key: str

            @model_validator(mode="after")
            def reject(self):
                raise RuntimeError(f"bad key: {self.api_key}")

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={sentinel}\n", encoding="utf-8")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert result.type_errors == {
            MODEL_ERROR_KEY: "building the model from this file raised RuntimeError and did "
            "not finish (re-run the model directly for details)"
        }
        assert result.warnings == []
        assert sentinel not in str(result)

    def test_a_crashing_default_factory_runs_only_in_the_model_build(self):
        """A factory that raises fails a file that leaves its field unset (#1098 review).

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
    def test_an_encrypted_fields_default_factory_never_runs(self, annotation):
        """The app reads an encrypted field's plaintext and never calls its factory (#1098 review).

        Left out of the model build, the field took its default there, so a factory that
        raised failed a file the app loads.
        """
        from pydantic import create_model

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

    def test_validate_constraint_pass_keeps_base_type_message(self, tmp_path):
        """A field failing both the base-type check and Pydantic keeps the
        base-type message — the constraint pass must not override it.
        """
        from pydantic import Field
        from pydantic_settings import BaseSettings

        class Settings(BaseSettings):
            PORT: int = Field(ge=1, le=65535)

        env_file = tmp_path / ".env"
        env_file.write_text("PORT=not_a_number\n")

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert "PORT" in result.type_errors
        assert "Expected integer" in result.type_errors["PORT"]

    def test_validate_does_not_false_fail_on_complex_typed_field(self, tmp_path):
        """#443 review: a valid config with a complex (list) field must not be
        rejected. pydantic-settings parses such fields from JSON in its env source;
        the constraint pass skips them rather than reject the raw string.
        """
        from pydantic import Field
        from pydantic_settings import BaseSettings

        class Settings(BaseSettings):
            TAGS: list[str]
            PORT: int = Field(ge=1, le=65535)  # a constraint -> has_constraints True

        env_file = tmp_path / ".env"
        env_file.write_text('TAGS=["a","b","c"]\nPORT=8080\n')

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is True
        assert "TAGS" not in result.type_errors

    def test_validate_suspicious_plaintext(self, tmp_path, permissive_settings_class):
        """Warn about plaintext values matching secret patterns."""
        content = """
DATABASE_URL=postgres://user:password@localhost/db
HOST=0.0.0.0
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(permissive_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=True)

        # Should have warnings about suspicious values
        assert len(result.warnings) > 0
        assert any("GITHUB_TOKEN" in w for w in result.warnings)

    def test_is_value_suspicious(self):
        """Test secret pattern detection."""
        validator = Validator()

        # Should be suspicious
        assert validator.is_value_suspicious("sk-live-abc123") is True
        assert validator.is_value_suspicious("ghp_xxxx") is True
        assert validator.is_value_suspicious("AKIAIOSFODNN7EXAMPLE") is True
        assert validator.is_value_suspicious("postgres://user:pass@host/db") is True

        # Should not be suspicious
        assert validator.is_value_suspicious("hello") is False
        assert validator.is_value_suspicious("localhost") is False
        assert validator.is_value_suspicious("8000") is False

    def test_is_name_suspicious(self):
        """Test sensitive variable name detection."""
        validator = Validator()

        # Should be suspicious
        assert validator.is_name_suspicious("API_KEY") is True
        assert validator.is_name_suspicious("JWT_SECRET") is True
        assert validator.is_name_suspicious("DB_PASSWORD") is True
        assert validator.is_name_suspicious("AUTH_TOKEN") is True

        # Should not be suspicious
        assert validator.is_name_suspicious("HOST") is False
        assert validator.is_name_suspicious("PORT") is False
        assert validator.is_name_suspicious("DEBUG") is False

    def test_generate_fix_template(self, tmp_path, test_settings_class):
        """Test fix template generation."""
        content = """
DATABASE_URL=postgres://localhost/db
HOST=0.0.0.0
PORT=8000
DEBUG=true
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=False)
        template = validator.generate_fix_template(result, schema)

        # Should include missing required vars
        assert "REDIS_URL" in template
        assert "API_KEY" in template
        assert "JWT_SECRET" in template
        assert "NEW_FEATURE_FLAG" in template

    def test_validation_result_properties(self, tmp_path, test_settings_class):
        """Test ValidationResult properties."""
        content = """
DATABASE_URL=postgres://localhost/db
HOST=0.0.0.0
PORT=not_a_number
DEBUG=true
EXTRA=extra
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        validator = Validator()
        result = validator.validate(env, schema, check_encryption=False)

        assert result.has_errors is True
        assert result.error_count > 0
        assert result.warning_count >= 0


class TestValidatorAliasMatching:
    """#443: a field with a Pydantic alias is matched against the .env by its
    alias (the real env-var name), so init's non-identifier-key fields validate
    instead of false-reporting MISSING (the init→validate round-trip)."""

    @staticmethod
    def _schema():
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            X_API_KEY: str = Field(alias="X-API-KEY")
            DATABASE_URL: str

        return SchemaLoader().extract_metadata(Settings)

    def test_extract_metadata_captures_alias(self):
        schema = self._schema()
        assert schema.fields["X_API_KEY"].alias == "X-API-KEY"
        assert schema.fields["DATABASE_URL"].alias is None

    def test_aliased_field_present_under_its_alias_validates(self, tmp_path):
        """The non-identifier key in the .env matches the aliased field."""
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://x\nX-API-KEY=secret\n", encoding="utf-8")
        env = EnvParser().parse(env_file, lenient=True)

        result = Validator().validate(env, self._schema(), check_encryption=False)

        assert result.valid is True, result.missing_required | result.extra_vars
        assert not result.missing_required
        # The alias key is the field, not an unknown extra under extra="forbid".
        assert not result.extra_vars

    def test_aliased_field_absent_is_reported_missing(self, tmp_path):
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://x\n", encoding="utf-8")
        env = EnvParser().parse(env_file, lenient=True)

        result = Validator().validate(env, self._schema(), check_encryption=False)

        assert result.valid is False
        assert "X_API_KEY" in result.missing_required


class TestValidatorEnvPrefix:
    """#669: validation mirrors pydantic-settings ``env_prefix`` bindings."""

    @pytest.mark.parametrize(
        (
            "settings_cls",
            "env_name",
            "expected_alias",
            "expected_env_name",
            "expected_binding_names",
        ),
        [
            (
                _PrefixedSensitiveSettings,
                "MYAPP_API_KEY",
                None,
                "MYAPP_api_key",
                ("MYAPP_api_key",),
            ),
            (
                _AliasChoicesSensitiveSettings,
                "API_KEY",
                "API_KEY",
                "API_KEY",
                ("API_KEY", "LEGACY_API_KEY"),
            ),
            (
                _AliasChoicesSensitiveSettings,
                "LEGACY_API_KEY",
                "API_KEY",
                "API_KEY",
                ("API_KEY", "LEGACY_API_KEY"),
            ),
        ],
        ids=["plain-prefixed", "alias-choice-first", "alias-choice-later"],
    )
    def test_prefixed_sensitive_binding_validates_without_contradictory_warnings(
        self,
        tmp_path,
        settings_cls,
        env_name,
        expected_alias,
        expected_env_name,
        expected_binding_names,
    ):
        secret = "sk-" + "live-abcdef1234567890"
        env_file = tmp_path / ".env"
        env_file.write_text(f"{env_name}={secret}\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(settings_cls)

        result = Validator().validate(env, schema)

        assert schema.fields["api_key"].alias == expected_alias
        assert schema.fields["api_key"].env_name == expected_env_name
        assert schema.fields["api_key"].binding_names == expected_binding_names
        assert result.valid is True
        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert result.unencrypted_secrets == {"api_key"}
        assert not [warning for warning in result.warnings if "not marked sensitive" in warning]

    def test_prefixed_type_and_constraint_errors_use_model_field_keys(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="MYAPP_", extra="forbid")

            port: int
            retry_count: int = Field(ge=1)

        env_file = tmp_path / ".env"
        env_file.write_text("MYAPP_PORT=not-an-int\nMYAPP_RETRY_COUNT=0\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert "Expected integer" in result.type_errors["port"]
        assert "greater than or equal to 1" in result.type_errors["retry_count"]
        assert result.valid is False

    def test_aliases_bypass_env_prefix(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="MYAPP_", extra="forbid")

            api_key: str = Field(alias="AUTH_TOKEN")
            legacy_key: str = Field(validation_alias="LEGACY_TOKEN")

        env_file = tmp_path / ".env"
        env_file.write_text("AUTH_TOKEN=value\nLEGACY_TOKEN=legacy\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert schema.fields["api_key"].env_name == "AUTH_TOKEN"
        assert schema.fields["legacy_key"].env_name == "LEGACY_TOKEN"
        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert result.valid is True

    def test_alias_choices_first_choice_binds_without_env_prefix(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            api_key: str = Field(validation_alias=AliasChoices("API_KEY", "LEGACY_API_KEY"))

        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=value\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert schema.fields["api_key"].alias == "API_KEY"
        assert schema.fields["api_key"].env_name == "API_KEY"
        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert result.valid is True

    @pytest.mark.parametrize(
        ("content", "expected_value"),
        [
            ("ENVDRIFT_PRIMARY_PORT_673=7\n", 7),
            ("ENVDRIFT_LEGACY_PORT_673=8\n", 8),
            (
                "ENVDRIFT_PRIMARY_PORT_673=7\nENVDRIFT_LEGACY_PORT_673=not-an-integer\n",
                7,
            ),
        ],
        ids=["first-choice", "later-choice", "first-choice-wins"],
    )
    def test_alias_choices_match_pydantic_settings_binding_order(
        self, tmp_path, content, expected_value
    ):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            port: int = Field(
                ge=1,
                validation_alias=AliasChoices(
                    "ENVDRIFT_PRIMARY_PORT_673", "ENVDRIFT_LEGACY_PORT_673"
                ),
            )

        env_file = tmp_path / ".env"
        env_file.write_text(content, encoding="utf-8")

        assert Settings(_env_file=env_file).port == expected_value

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert result.type_errors == {}
        assert result.valid is True

    @pytest.mark.parametrize(
        ("value", "expected_error"),
        [
            ("not-an-integer", "Expected integer"),
            ("0", "greater than or equal to 1"),
        ],
        ids=["base-type", "constraint"],
    )
    def test_alias_choice_later_value_runs_type_and_constraint_checks(
        self, tmp_path, value, expected_error
    ):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            port: int = Field(
                ge=1,
                validation_alias=AliasChoices(
                    "ENVDRIFT_PRIMARY_PORT_673", "ENVDRIFT_LEGACY_PORT_673"
                ),
            )

        env_file = tmp_path / ".env"
        env_file.write_text(f"ENVDRIFT_LEGACY_PORT_673={value}\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert expected_error in result.type_errors["port"]
        assert result.valid is False

    def test_mixed_alias_choice_uses_bound_validation_key_for_constraints(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            port: int = Field(
                ge=1,
                validation_alias=AliasChoices(AliasPath("NESTED_PORT", "value"), "LEGACY_PORT"),
            )

        env_file = tmp_path / ".env"
        env_file.write_text("LEGACY_PORT=0\n", encoding="utf-8")

        with pytest.raises(ValidationError) as pydantic_error:
            Settings(_env_file=env_file)
        assert pydantic_error.value.errors()[0]["type"] == "greater_than_equal"

        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)
        result = Validator().validate(env, schema, check_encryption=False)

        assert result.missing_required == set()
        assert result.extra_vars == set()
        assert "greater than or equal to 1" in result.type_errors["port"]
        assert result.valid is False

    def test_alias_choice_later_value_satisfies_optional_field(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(extra="forbid")

            token: str = Field(
                default="fallback",
                validation_alias=AliasChoices("CURRENT_TOKEN", "LEGACY_TOKEN"),
            )

        env_file = tmp_path / ".env"
        env_file.write_text("LEGACY_TOKEN=value\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert result.missing_optional == set()
        assert result.extra_vars == set()
        assert result.valid is True

    def test_sensitive_alias_choices_cover_every_present_candidate(self, tmp_path):
        env_file = tmp_path / ".env"
        env_file.write_text(
            "API_KEY=encrypted:protected\nLEGACY_API_KEY=ordinary\n", encoding="utf-8"
        )
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(_AliasChoicesSensitiveSettings)

        result = Validator().validate(env, schema)

        assert result.extra_vars == set()
        assert result.unencrypted_secrets == {"api_key"}
        assert not [warning for warning in result.warnings if "not marked sensitive" in warning]

    def test_alias_choices_respect_case_sensitive_matching(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(case_sensitive=True, extra="forbid")

            token: str = Field(validation_alias=AliasChoices("CurrentToken", "LegacyToken"))

        exact_file = tmp_path / ".env.exact"
        exact_file.write_text("LegacyToken=value\n", encoding="utf-8")
        wrong_case_file = tmp_path / ".env.wrong"
        wrong_case_file.write_text("LEGACYTOKEN=value\n", encoding="utf-8")
        schema = SchemaLoader().extract_metadata(Settings)

        exact = Validator().validate(EnvParser().parse(exact_file), schema)
        wrong_case = Validator().validate(EnvParser().parse(wrong_case_file), schema)

        assert exact.valid is True
        assert wrong_case.missing_required == {"token"}
        assert wrong_case.extra_vars == {"LEGACYTOKEN"}
        assert wrong_case.valid is False

    def test_prefixed_empty_required_field_respects_env_ignore_empty(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="MYAPP_", env_ignore_empty=True, extra="forbid"
            )

            port: int

        env_file = tmp_path / ".env"
        env_file.write_text("MYAPP_PORT=\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(Settings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert result.missing_required == {"port"}
        assert result.extra_vars == set()
        assert result.type_errors == {}
        assert result.valid is False

    def test_case_sensitive_prefix_and_field_name_require_exact_case(self, tmp_path):
        class Settings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="MyApp_", case_sensitive=True, extra="forbid"
            )

            api_key: str

        exact_file = tmp_path / ".env.exact"
        exact_file.write_text("MyApp_api_key=value\n", encoding="utf-8")
        wrong_case_file = tmp_path / ".env.wrong"
        wrong_case_file.write_text("MYAPP_API_KEY=value\n", encoding="utf-8")
        schema = SchemaLoader().extract_metadata(Settings)

        exact = Validator().validate(EnvParser().parse(exact_file), schema, check_encryption=False)
        wrong_case = Validator().validate(
            EnvParser().parse(wrong_case_file), schema, check_encryption=False
        )

        assert schema.case_sensitive is True
        assert schema.fields["api_key"].env_name == "MyApp_api_key"
        assert exact.valid is True
        assert wrong_case.missing_required == {"api_key"}
        assert wrong_case.extra_vars == {"MYAPP_API_KEY"}
        assert wrong_case.valid is False


class TestKnownValidatorGaps:
    """Regression tests for previously confirmed validator gaps."""

    def test_model_level_validator_rejection_fails_validation(self, tmp_path):
        """A @model_validator rejection must surface as an error, not a false PASS."""

        class RejectingSettings(BaseSettings):
            port: int = Field(ge=1)

            @model_validator(mode="after")
            def reject(self):
                raise ValueError("model-level rejection")

        env_file = tmp_path / ".env"
        env_file.write_text("PORT=5\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(RejectingSettings)

        result = Validator().validate(env, schema, check_encryption=False)

        assert result.valid is False
        assert result.type_errors.keys() == {"__model__"}
        assert "model-level rejection" in result.type_errors["__model__"]
        assert Validator().generate_fix_template(result, schema) == ""

    def test_aliased_sensitive_field_gets_no_contradictory_warning(self, tmp_path):
        """A field marked sensitive must not also warn 'not marked sensitive' via its alias."""

        class AliasedSensitiveSettings(BaseSettings):
            api_key: str = Field(alias="X_API_KEY", json_schema_extra={"sensitive": True})

        env_file = tmp_path / ".env"
        env_file.write_text("X_API_KEY=sk-live-abcdef1234567890\n", encoding="utf-8")
        env = EnvParser().parse(env_file)
        schema = SchemaLoader().extract_metadata(AliasedSensitiveSettings)

        result = Validator().validate(env, schema)

        assert "api_key" in result.unencrypted_secrets  # correctly detected as sensitive
        assert not [w for w in result.warnings if "not marked sensitive" in w]

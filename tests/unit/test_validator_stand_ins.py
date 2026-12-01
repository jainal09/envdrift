"""The stand-ins of validate's constraint pass, in the runs that check a value as None.

``test_validator.py`` holds the rest of the validator's tests; these check how the checks of
a model see an encrypted value: a stand-in that no check can read, ``None`` where the app can
find one, and the ciphertext for the field's own checks (#1032, #1034, #1127).
"""

from __future__ import annotations

import re
from typing import Annotated

import pytest
from pydantic import (
    AfterValidator,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import MODEL_ERROR_KEY, Validator
from tests.validator_helpers import _dotenvx_ciphertext, _without_env


def _validate(env_file, model):
    """validate's verdict on ``env_file`` against ``model``, encryption not checked."""
    schema = SchemaLoader().extract_metadata(model)
    return Validator().validate(EnvParser().parse(env_file), schema, check_encryption=False)


class TestStandIns:
    @pytest.mark.parametrize(("port", "valid"), [("0", False), ("8080", True)])
    def test_a_before_validator_sees_the_none_of_a_field_that_cannot_be_none(
        self, tmp_path, monkeypatch, port, valid
    ):
        """``env_parse_none_str`` makes ``None`` of ``null`` for any field, whatever its type.

        ``API_KEY: str`` cannot be None, so no run checked it as None, and a ``mode="before"``
        model validator that puts a default in its place only with a positive ``PORT`` passed
        ``PORT=0``, which the app, given the decrypted ``null``, rejects.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_parse_none_str="null")

            API_KEY: str
            PORT: int = 8080

            @model_validator(mode="before")
            @classmethod
            def anonymous_key(cls, data):
                if data.get("API_KEY") is None:
                    if int(data.get("PORT", 1)) <= 0:
                        raise ValueError("PORT must be positive without a key")
                    data["API_KEY"] = "anonymous"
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

        result = _validate(env_file, Settings)

        assert result.valid is valid, result.type_errors
        if not valid:
            assert "is None" in result.type_errors[MODEL_ERROR_KEY]

    def test_a_field_that_cannot_be_none_is_not_failed_for_it(self, tmp_path):
        """Checked as ``None``, a ``str`` field fails its own type; that is no verdict of the file.

        Its plaintext is unknown, as for its constraints, so only the model's checks count.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_parse_none_str="null")

            API_KEY: str
            PORT: int = 8080

            @model_validator(mode="after")
            def checked(self):
                return self

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\nPORT=8080\n")

        result = _validate(env_file, Settings)

        assert result.valid is True, result.type_errors
        assert result.type_errors == {}

    def test_a_secret_that_cannot_be_none_keeps_its_secret_stand_in_there(self, tmp_path):
        """``API_KEY: SecretStr`` cannot be None: in that run it keeps a stand-in, as a secret.

        A bare stand-in there has no ``get_secret_value``, so a check that only asked for
        the secret judged the file otherwise than with the ``SecretStr`` the first run gave.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_parse_none_str="null")

            API_KEY: SecretStr
            PORT: int = 8080

            @model_validator(mode="after")
            def has_a_secret(self):
                self.API_KEY.get_secret_value()
                return self

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\nPORT=8080\n")

        result = _validate(env_file, Settings)

        assert result.valid is True, result.type_errors
        assert result.type_errors == {}

    def test_each_run_gets_a_copy_of_the_input_of_its_own(self, tmp_path, monkeypatch):
        """A ``mode="before"`` validator that changes a list in place changed the next run's too.

        The run that checks ``API_KEY`` as None then popped from the empty list, raised
        ``IndexError``, and validate failed a file the app accepts.
        """

        class Settings(BaseSettings):
            HOSTS: list[str] = []
            FIRST: str = ""
            API_KEY: str | None = None

            @model_validator(mode="before")
            @classmethod
            def first_host(cls, data):
                data["FIRST"] = data["HOSTS"].pop(0)
                return data

            @field_validator("API_KEY")
            @classmethod
            def off(cls, value):
                return None if value == "disabled" else value

        _without_env(monkeypatch, "HOSTS", "API_KEY")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text('HOSTS=["edge"]\nAPI_KEY=disabled\n')
        Settings(_env_file=decrypted)  # the app accepts the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f'HOSTS=["edge"]\nAPI_KEY={_dotenvx_ciphertext(8)}\n')

        result = _validate(env_file, Settings)

        assert result.valid is True, result.type_errors
        assert result.type_errors == {}

    def test_a_check_that_fails_without_a_placed_stand_in_is_a_warning(self, tmp_path):
        """A stand-in for ``payload`` was made, but the plaintext ``payload=relaxed`` is what it reads.

        ``label`` reads the same key and is declared last, so no stand-in reached the model.
        A ``RuntimeError`` of the model's then failed the file, saying envdrift stood in for
        ``payload``; with no stand-in in place, it is a warning, as it was before.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            payload: str = ""
            label: str = Field(alias="payload")

            @model_validator(mode="after")
            def broken(self):
                raise RuntimeError("a check of the app's own that cannot run here")

        env_file = tmp_path / ".env"
        env_file.write_text(f"APP_payload={_dotenvx_ciphertext(6)}\npayload=relaxed\n")

        result = _validate(env_file, Settings)

        assert MODEL_ERROR_KEY not in result.type_errors, result.type_errors
        assert any("RuntimeError" in warning for warning in result.warnings), result.warnings

    def test_a_read_of_another_stand_in_that_python_itself_refuses_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """``re.fullmatch`` refuses the ``POLICY`` stand-in with a ``TypeError``, asking it nothing.

        ``TOKEN``'s own validator raised it while its ciphertext was checked, and envdrift
        dropped it as that check's verdict, so validate passed a file the app, given
        ``POLICY=strict``, rejects.
        """

        class Settings(BaseSettings):
            POLICY: str = "relaxed"
            PORT: int = 8080
            TOKEN: str = ""

            @field_validator("TOKEN")
            @classmethod
            def strict_port(cls, value, info):
                if re.fullmatch("strict", info.data["POLICY"]) and info.data["PORT"] <= 0:
                    raise ValueError("PORT must be positive under the strict policy")
                return value

        _without_env(monkeypatch, "POLICY", "PORT", "TOKEN")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("POLICY=strict\nPORT=0\nTOKEN=tok\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its values decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(
            f"POLICY={_dotenvx_ciphertext(6)}\nPORT=0\nTOKEN={_dotenvx_ciphertext(3)}\n"
        )

        result = _validate(env_file, Settings)

        assert result.valid is False
        assert "TypeError" in result.type_errors[MODEL_ERROR_KEY]

    @pytest.mark.parametrize("form", ["field_validator", "Annotated"])
    def test_a_validator_that_branches_on_its_own_encrypted_value_does_not_pass(
        self, tmp_path, monkeypatch, form
    ):
        """``POLICY``'s own validator checks ``PORT`` only when ``POLICY`` is ``strict`` (#1127).

        It ran on the ciphertext, which is not ``strict``, so the check of ``PORT=0`` never
        ran, and validate passed a file the app, given the decrypted ``strict``, rejects. A
        validator that takes ``info`` can read other fields, so its verdict is unknown.
        """

        def strict_needs_a_port(value, info):
            if value == "strict" and info.data.get("PORT", 1) <= 0:
                raise ValueError("PORT must be positive under the strict policy")
            return value

        if form == "field_validator":

            class Settings(BaseSettings):
                PORT: int = 8080
                POLICY: str = "relaxed"

                checked = field_validator("POLICY")(strict_needs_a_port)

        else:

            class Settings(BaseSettings):
                PORT: int = 8080
                POLICY: Annotated[str, AfterValidator(strict_needs_a_port)] = "relaxed"

        _without_env(monkeypatch, "POLICY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("PORT=0\nPOLICY=strict\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"PORT=0\nPOLICY={_dotenvx_ciphertext(6)}\n")

        result = _validate(env_file, Settings)

        assert result.valid is False
        assert "takes info" in result.type_errors["POLICY"], result.type_errors

    def test_a_validator_of_its_own_value_alone_still_passes_an_encrypted_value(self, tmp_path):
        """Without ``info`` a validator judges only the field's own value, which is unknown.

        Its verdict on the ciphertext is dropped, as for the field's constraints, so a key
        whose plaintext envdrift cannot see passes, and the plaintext ``PORT`` is still checked.
        """

        class Settings(BaseSettings):
            API_KEY: str
            PORT: int = 8080

            @field_validator("API_KEY")
            @classmethod
            def looks_like_a_key(cls, value):
                if not value.startswith("sk_"):
                    raise ValueError("API_KEY must start with sk_")
                return value

            @model_validator(mode="after")
            def positive_port(self):
                if self.PORT <= 0:
                    raise ValueError("PORT must be positive")
                return self

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(12)}\nPORT=8080\n")

        result = _validate(env_file, Settings)

        assert result.valid is True, result.type_errors
        assert result.type_errors == {}

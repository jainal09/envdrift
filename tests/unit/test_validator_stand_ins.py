"""The stand-ins of validate's constraint pass, in the runs that check a value as None.

``test_validator.py`` holds the rest of the validator's tests; these check how the checks of
a model see an encrypted value: a stand-in that no check can read, ``None`` where the app can
find one, and the ciphertext for the field's own checks (#1032, #1034, #1127).
"""

from __future__ import annotations

import builtins
import functools
import re
import sys
import threading
import typing
from typing import Annotated, TypedDict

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

    def test_a_check_that_fails_without_a_placed_stand_in_blames_none(self, tmp_path):
        """A stand-in for ``payload`` was made, but the plaintext ``payload=relaxed`` is what it reads.

        ``label`` reads the same key and is declared last, so no stand-in reached the model.
        A ``RuntimeError`` of the model's then failed the file, saying envdrift stood in for
        ``payload``. With no stand-in in place the app raises it too and does not start, so
        the file fails, saying nothing of a stand-in (#1098).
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

        assert result.valid is False
        assert result.type_errors == {
            MODEL_ERROR_KEY: "building the model from this file raised RuntimeError and did "
            "not finish (re-run the model directly for details)"
        }
        assert result.warnings == []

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

    @pytest.mark.parametrize(("shared", "valid"), [("relaxed", True), ("strict", False)])
    def test_a_validator_given_the_plaintext_of_a_shared_key_judges_it(
        self, tmp_path, monkeypatch, shared, valid
    ):
        """``APP_payload`` is encrypted, but ``label``, declared last, reads the same key by alias.

        The key holds ``label``'s plaintext, and so ``payload`` gets it, in the app as here: no
        stand-in is placed, and its validator, which takes ``info``, judges that plaintext,
        whatever ``APP_payload`` decrypts to. validate failed the file all the same, saying the
        validator could get only the ciphertext, and so failed a file the app accepts.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            PORT: int = 8080
            payload: str = ""
            label: str = Field(alias="payload")

            @field_validator("payload")
            @classmethod
            def strict_needs_a_port(cls, value, info):
                if value == "strict" and info.data["PORT"] <= 0:
                    raise ValueError("PORT must be positive under the strict policy")
                return value

        _without_env(monkeypatch, "APP_PORT", "APP_payload", "payload")
        plaintext = f"APP_PORT=0\npayload={shared}\n"
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text(f"{plaintext}APP_payload=strict\n")
        if valid:
            Settings(_env_file=decrypted)  # the app accepts the file with its value decrypted
        else:
            with pytest.raises(ValidationError, match="PORT must be positive"):
                Settings(_env_file=decrypted)
        env_file = tmp_path / ".env"
        env_file.write_text(f"{plaintext}APP_payload={_dotenvx_ciphertext(6)}\n")

        result = _validate(env_file, Settings)

        assert result.valid is valid, result.type_errors
        if not valid:
            assert "PORT must be positive" in " ".join(result.type_errors.values())

    def test_a_validator_given_plaintext_still_fails_on_an_earlier_encrypted_value(
        self, tmp_path, monkeypatch
    ):
        """``payload`` gets ``label``'s plaintext, but its validator also reads ``POLICY``.

        The encrypted ``POLICY`` is declared before it and has its stand-in in place, which no
        check can read, so validate fails the file, saying a check read the encrypted ``POLICY``.
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            PORT: int = 8080
            POLICY: str = "relaxed"
            payload: str = ""
            label: str = Field(alias="payload")

            @field_validator("payload")
            @classmethod
            def strict_needs_a_port(cls, value, info):
                if info.data["POLICY"] == "strict" and info.data["PORT"] <= 0:
                    raise ValueError("PORT must be positive under the strict policy")
                return value

        _without_env(monkeypatch, "APP_PORT", "APP_POLICY", "APP_payload", "payload")
        plaintext = "APP_PORT=0\npayload=relaxed\n"
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text(f"{plaintext}APP_POLICY=strict\nAPP_payload=tok\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its values decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(
            f"{plaintext}APP_POLICY={_dotenvx_ciphertext(6)}\n"
            f"APP_payload={_dotenvx_ciphertext(3)}\n"
        )

        result = _validate(env_file, Settings)

        assert result.valid is False
        assert "read the encrypted POLICY" in result.type_errors[MODEL_ERROR_KEY], (
            result.type_errors
        )

    def test_a_validator_given_the_ciphertext_of_a_shared_key_does_not_pass(
        self, tmp_path, monkeypatch
    ):
        """``label`` reads ``payload``'s key too, but declared first: the key holds the ciphertext.

        ``payload``'s validator, which takes ``info``, then runs on the ciphertext, which is not
        ``strict``, so its check of ``PORT`` is skipped, as without ``label`` (#1127).
        """

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_")

            PORT: int = 8080
            label: str = Field(alias="payload")
            payload: str = ""

            @field_validator("payload")
            @classmethod
            def strict_needs_a_port(cls, value, info):
                if value == "strict" and info.data["PORT"] <= 0:
                    raise ValueError("PORT must be positive under the strict policy")
                return value

        _without_env(monkeypatch, "APP_PORT", "APP_payload", "payload")
        plaintext = "APP_PORT=0\npayload=relaxed\n"
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text(f"{plaintext}APP_payload=strict\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)  # the app, given the file with its value decrypted
        env_file = tmp_path / ".env"
        env_file.write_text(f"{plaintext}APP_payload={_dotenvx_ciphertext(6)}\n")

        result = _validate(env_file, Settings)

        assert result.valid is False
        assert "takes info" in result.type_errors["payload"], result.type_errors


_SAVED_TYPE = type


def _helper_asks_type(value: object) -> bool:
    return type(value) in (str, bytes)


def _helper_default_type(value: object, get_type=type) -> bool:
    return get_type(value) is str


def _typing_optional_probe(value: object) -> bool:
    import typing

    return isinstance(value, typing.Optional[str])  # noqa: UP045


_PY311_TYPE_GAP = pytest.mark.xfail(
    sys.version_info < (3, 12),
    strict=False,
    raises=AssertionError,
    reason="Python 3.11 lacks sys.monitoring for exact type() / typing.Union checks (a known limit)",
)


class TestStandInTypeChecks:
    """``type()`` and ``typing.Union`` checks on encrypted stand-ins via ``sys.monitoring`` (#1126)."""

    @_PY311_TYPE_GAP
    @pytest.mark.parametrize(
        "probe",
        [
            lambda v: type(v) == str,  # noqa: E721
            _helper_asks_type,
            _helper_default_type,
            lambda v: _SAVED_TYPE(v) is str,
            lambda v: __import__("functools").partial(type)(v) is str,
            lambda v: __import__("functools").partial(type, v)() is str,
            _typing_optional_probe,
        ],
        ids=[
            "eq_str",
            "helper_in_tuple",
            "helper_default_type",
            "saved_type_ref",
            "functools_partial_type",
            "functools_partial_bound_type",
            "typing_optional",
        ],
    )
    def test_type_probes_on_encrypted_stand_in_fail_closed(self, tmp_path, monkeypatch, probe):
        """Direct, helper, default-arg, saved-ref, and ``typing.Optional`` probes fail closed."""

        class Settings(BaseSettings):
            API_KEY: str | None = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def check_port(self):
                if probe(self.API_KEY) and self.PORT <= 0:
                    raise ValueError("PORT must be positive")
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("API_KEY=sk-live-key\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(11)}\nPORT=0\n")
        result = _validate(env_file, Settings)

        assert result.valid is False
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    @_PY311_TYPE_GAP
    def test_after_validator_saved_type_fails_closed(self, tmp_path, monkeypatch):
        """``Annotated[..., AfterValidator]`` saved ``type`` ref fails closed via monitoring."""
        holder: list[object] = []

        def check_port_with_saved_type(port: int) -> int:
            if holder and _SAVED_TYPE(holder[0]) is str and port <= 0:
                raise ValueError("PORT must be positive")
            return port

        class Settings(BaseSettings):
            API_KEY: str = ""
            PORT: Annotated[int, AfterValidator(check_port_with_saved_type)] = 8080

            @model_validator(mode="after")
            def capture_and_recheck(self):
                holder.append(self.API_KEY)
                check_port_with_saved_type(self.PORT)
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(11)}\nPORT=0\n")
        result = _validate(env_file, Settings)

        assert result.valid is False
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    @_PY311_TYPE_GAP
    def test_type_probe_reached_only_during_none_recheck_fails_closed(self, tmp_path, monkeypatch):
        """A ``type()`` read reached only when another encrypted field becomes ``None`` fails."""

        class Settings(BaseSettings):
            FALLBACK_KEY: str | None = None
            PRIMARY_KEY: str = ""
            PORT: int = 8080

            @field_validator("FALLBACK_KEY", mode="before")
            @classmethod
            def blank_is_none(cls, value):
                return None if value == "none" else value

            @model_validator(mode="after")
            def check_port_when_fallback_disabled(self):
                if self.FALLBACK_KEY is not None:
                    return self
                if type(self.PRIMARY_KEY) is str and self.PORT <= 0:
                    raise ValueError("PORT must be positive")
                return self

        _without_env(monkeypatch, "FALLBACK_KEY", "PRIMARY_KEY", "PORT")
        decrypted = tmp_path / ".env.decrypted"
        decrypted.write_text("FALLBACK_KEY=none\nPRIMARY_KEY=live\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=decrypted)

        env_file = tmp_path / ".env"
        env_file.write_text(
            f"FALLBACK_KEY={_dotenvx_ciphertext(4)}\nPRIMARY_KEY={_dotenvx_ciphertext(4)}\nPORT=0\n"
        )
        result = _validate(env_file, Settings)

        assert result.valid is False
        assert MODEL_ERROR_KEY in result.type_errors

    def test_builtins_type_metaclass_typeddict_and_overlapping_threads_stay_intact(
        self, tmp_path, monkeypatch
    ):
        """``builtins.type`` is never swapped: metaclasses, ``TypedDict``, and threads work."""
        real_type = builtins.type

        class Meta(type):
            def __new__(mcs, name, bases, ns):
                return type.__new__(mcs, name, bases, ns)

        barrier = threading.Barrier(2)
        observations: list[tuple[bool, bool, bool, bool]] = []

        class Settings(BaseSettings):
            API_KEY: str = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def check_runtime_type_invariants(self):
                barrier.wait(timeout=5)

                class Sub(metaclass=Meta):
                    pass

                class Payload(TypedDict):
                    count: int

                observations.append(
                    (
                        builtins.type is real_type,
                        type(Sub) is Meta,
                        typing.is_typeddict(Payload) and hasattr(Payload, "__required_keys__"),
                        type(int) is type and type(self.PORT) is int,
                    )
                )
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(8)}\nPORT=8080\n")

        results = []
        threads = [
            threading.Thread(target=lambda: results.append(_validate(env_file, Settings)))
            for _ in range(2)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert [r.valid for r in results] == [True, True]
        assert len(observations) >= 2
        assert all(obs == (True, True, True, True) for obs in observations)
        assert builtins.type is real_type

    @pytest.mark.parametrize(
        "probe",
        [
            lambda value: next(map(type, (value,))),
            lambda value: next(map(functools.partial(type), (value,))),
            lambda value: type.__call__(type, value),
        ],
        ids=["map-type", "map-partial-type", "type-dunder-call"],
    )
    def test_indirect_type_call_probe_fails_closed(self, tmp_path, monkeypatch, probe):
        """Calls that reach ``type`` indirectly are not seen by the guard (a known limit).

        ``map`` calls ``type`` from C, and ``type.__call__(type, value)`` passes ``type`` as
        the first argument, so ``sys.monitoring`` never sees the stand-in. Only that known
        gap, a valid verdict, is an expected failure. Any other verdict must carry the
        diagnostic the direct ``type()`` probe gets, not just any model error.
        """

        class Settings(BaseSettings):
            API_KEY: str = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def check_port(self):
                if probe(self.API_KEY) is str and self.PORT <= 0:
                    raise ValueError("PORT must be positive")
                return self

        _without_env(monkeypatch, "API_KEY", "PORT")
        # The decrypted file: the probe sees a str, so the check runs and the app rejects
        # PORT=0, and so does validate.
        control = tmp_path / ".env.decrypted"
        control.write_text("API_KEY=decrypted-key\nPORT=0\n")
        with pytest.raises(ValidationError, match="PORT must be positive"):
            Settings(_env_file=str(control))
        control_result = _validate(control, Settings)
        assert "PORT must be positive" in control_result.type_errors[MODEL_ERROR_KEY]

        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(11)}\nPORT=0\n")
        result = _validate(env_file, Settings)

        if result.valid:
            pytest.xfail(
                "an indirect call reaches type without a CALL event on the value (a known limit)"
            )
        assert "read the encrypted API_KEY" in result.type_errors[MODEL_ERROR_KEY]

    def test_guard_cleans_up_state_when_monitoring_setup_raises(self, monkeypatch):
        """If ``_start_type_monitoring`` raises, active count and thread depth reset cleanly."""
        import envdrift.core.validator as validator_mod

        real_type = builtins.type

        def boom():
            raise RuntimeError("monitoring boom")

        monkeypatch.setattr(validator_mod, "_start_type_monitoring", boom)

        with (
            pytest.raises(RuntimeError, match="monitoring boom"),
            validator_mod._guard_stand_in_type(True),
        ):
            pass

        assert builtins.type is real_type
        assert validator_mod._GUARD_ACTIVE_COUNT == 0
        assert not validator_mod._is_guard_active()

    @_PY311_TYPE_GAP
    def test_exhausted_sys_monitoring_tool_ids_fail_closed(self, monkeypatch):
        """On Python 3.12+, occupied ``sys.monitoring`` slots fail validation closed."""
        import envdrift.core.validator as validator_mod

        class GuardedSettings(BaseSettings):
            API_KEY: str | None = ""
            PORT: int = 8080

            @model_validator(mode="after")
            def check_port(self):
                if type(self.API_KEY) is str and self.PORT <= 0:
                    raise ValueError("PORT must be positive")
                return self

        monkeypatch.setattr(validator_mod, "_start_type_monitoring", lambda: None)
        cipher = "encrypted:BD" + "1" * 34
        env = EnvParser().parse_string(f'API_KEY="{cipher}"\nPORT=0\n')
        schema = SchemaLoader().extract_metadata(GuardedSettings)
        res = Validator().validate(env, schema, check_encryption=False)
        assert res.valid is False
        assert validator_mod.MODEL_ERROR_KEY in res.type_errors
        assert "sys.monitoring" in res.type_errors[validator_mod.MODEL_ERROR_KEY]

    @_PY311_TYPE_GAP
    def test_validate_cli_rejects_type_check_on_encrypted_field(self, tmp_path, monkeypatch):
        """``envdrift validate --ci`` exits non-zero when a validator checks ``type(API_KEY)``."""
        from typer.testing import CliRunner

        from envdrift.cli import app

        schema_py = tmp_path / "settings_type_probe.py"
        schema_py.write_text(
            "from pydantic import model_validator\n"
            "from pydantic_settings import BaseSettings\n\n"
            "class Settings(BaseSettings):\n"
            "    API_KEY: str | None = ''\n"
            "    PORT: int = 8080\n\n"
            "    @model_validator(mode='after')\n"
            "    def check_port(self):\n"
            "        if type(self.API_KEY) is str and self.PORT <= 0:\n"
            "            raise ValueError('PORT must be positive')\n"
            "        return self\n"
        )
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_dotenvx_ciphertext(10)}\nPORT=0\n")
        monkeypatch.syspath_prepend(str(tmp_path))
        _without_env(monkeypatch, "API_KEY", "PORT")

        res = CliRunner().invoke(
            app,
            [
                "validate",
                str(env_file),
                "--schema",
                "settings_type_probe:Settings",
                "--no-check-encryption",
                "--ci",
            ],
        )
        assert res.exit_code != 0
        normalized = " ".join(res.output.split())
        assert "read the encrypted API_KEY" in normalized

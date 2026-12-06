"""Tests for envdrift.core.schema loader helpers."""

from __future__ import annotations

import warnings
from textwrap import dedent
from types import SimpleNamespace
from typing import Annotated, cast

import pytest
from pydantic import (
    AfterValidator,
    AliasChoices,
    AliasPath,
    Field,
    SecretStr,
    field_validator,
    model_validator,
    root_validator,
)
from pydantic.warnings import PydanticDeprecatedSince20
from pydantic_settings import BaseSettings, SettingsConfigDict

from envdrift.core.schema import (
    FieldMetadata,
    SchemaLoader,
    SchemaLoadError,
    SchemaMetadata,
    _runs_a_user_function,
)


def test_field_metadata_helpers():
    """FieldMetadata and SchemaMetadata helpers should reflect required/optional/sensitive."""
    required = FieldMetadata(
        name="required",
        required=True,
        sensitive=False,
        default=None,
        description=None,
        field_type=str,
        annotation="str",
    )
    optional = FieldMetadata(
        name="optional",
        required=False,
        sensitive=False,
        default="x",
        description=None,
        field_type=str,
        annotation="str",
    )
    sensitive = FieldMetadata(
        name="secret",
        required=False,
        sensitive=True,
        default=None,
        description=None,
        field_type=str,
        annotation="str",
    )

    schema = SchemaMetadata(
        class_name="Settings",
        module_path="settings",
        fields={"required": required, "optional": optional, "secret": sensitive},
    )

    assert required.is_optional is False
    assert optional.is_optional is True
    assert schema.required_fields == ["required"]
    assert "optional" in schema.optional_fields
    assert "secret" in schema.optional_fields
    assert schema.sensitive_fields == ["secret"]


def test_added_metadata_fields_keep_the_earlier_positions():
    """``FieldMetadata`` and ``SchemaMetadata`` are exported from ``envdrift.core``.

    ``default_factory`` (#1099) and ``env_prefix`` (#1134) went in mid-class at first, which
    moved every field after them: a caller passing those by position got the wrong one.
    """
    field = FieldMetadata("port", False, False, 1, None, int, "int", "PORT_IN", "APP_PORT")
    schema = SchemaMetadata("Settings", "settings", {}, "forbid", None, False, False, False, "__")

    assert (field.alias, field.env_name, field.default_factory) == ("PORT_IN", "APP_PORT", None)
    assert (schema.env_nested_delimiter, schema.env_prefix) == ("__", "")


def test_load_uses_service_dir(tmp_path):
    """Load should resolve modules from a provided service_dir."""
    module_path = tmp_path / "mysettings.py"
    module_path.write_text(
        dedent(
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                NAME: str = "envdrift"
            """
        ).lstrip()
    )

    loader = SchemaLoader()
    settings_cls = loader.load("mysettings:Settings", service_dir=tmp_path)

    assert settings_cls.__name__ == "Settings"


def test_load_invalid_dotted_path():
    """Invalid schema paths should raise SchemaLoadError."""
    loader = SchemaLoader()

    with pytest.raises(SchemaLoadError):
        loader.load("invalidpath")


def test_load_missing_class(tmp_path, monkeypatch):
    """Missing class names should raise SchemaLoadError."""
    module_path = tmp_path / "missing_class.py"
    module_path.write_text("class Other: pass\n")
    monkeypatch.syspath_prepend(tmp_path)

    loader = SchemaLoader()
    with pytest.raises(SchemaLoadError):
        loader.load("missing_class:Settings")


def test_load_non_settings_class(tmp_path, monkeypatch):
    """Non-BaseSettings classes should raise SchemaLoadError."""
    module_path = tmp_path / "not_settings.py"
    module_path.write_text("class NotSettings: pass\n")
    monkeypatch.syspath_prepend(tmp_path)

    loader = SchemaLoader()
    with pytest.raises(SchemaLoadError):
        loader.load("not_settings:NotSettings")


@pytest.mark.parametrize(
    "body",
    [
        'raise RuntimeError("boom at import time")',
        "undefined_name_at_module_level",  # NameError
        "def broken(:\n    pass",  # SyntaxError
    ],
)
def test_load_non_import_error_at_import_is_clean(tmp_path, monkeypatch, body):
    """#21: a non-ImportError raised while importing the schema module
    (RuntimeError / NameError / SyntaxError) is wrapped as SchemaLoadError, not
    surfaced as a raw traceback."""
    module_path = tmp_path / "bad_schema.py"
    module_path.write_text(
        "from pydantic_settings import BaseSettings\n"
        f"{body}\n"
        "class Settings(BaseSettings):\n    API_KEY: str\n"
    )
    monkeypatch.syspath_prepend(tmp_path)

    loader = SchemaLoader()
    with pytest.raises(SchemaLoadError):
        loader.load("bad_schema:Settings")


def test_extract_metadata_with_config_object_and_typing():
    """extract_metadata should handle config objects and typing annotations."""

    class Settings(BaseSettings):
        items: list[str] = []

    loader = SchemaLoader()
    # Deliberately attach a non-ConfigDict value to exercise the loader's fallback path
    # when model_config doesn't conform to the standard mapping shape.
    Settings.model_config = cast(SettingsConfigDict, SimpleNamespace(extra="forbid"))
    schema = loader.extract_metadata(Settings)

    assert schema.extra_policy == "forbid"
    assert "items" in schema.fields
    assert schema.fields["items"].annotation


@pytest.mark.parametrize(
    "config",
    [
        SettingsConfigDict(str_min_length=1),
        SettingsConfigDict(str_max_length=20),
        SettingsConfigDict(str_max_length=0),
    ],
    ids=["minimum", "maximum", "zero-maximum"],
)
def test_model_string_limits_require_constraint_validation(config: SettingsConfigDict):
    """#952: plain string fields still need the model's configured length checks."""

    class Settings(BaseSettings):
        model_config = config
        NAME: str

    schema = SchemaLoader().extract_metadata(Settings)

    assert schema.has_constraints is True


def test_plain_strings_without_model_limits_keep_the_type_only_path():
    """A schema with no configured string limits still needs only its type check."""

    class Settings(BaseSettings):
        NAME: str

    assert SchemaLoader().extract_metadata(Settings).has_constraints is False


def _made_token() -> str:
    return "made"


@pytest.mark.parametrize(
    ("field", "config", "builds"),
    [
        (Field(default_factory=_made_token), SettingsConfigDict(), True),
        (Field(default=None), SettingsConfigDict(), True),
        (Field(default=None), SettingsConfigDict(validate_default=False), False),
        (
            Field(default=None, validate_default=True),
            SettingsConfigDict(validate_default=False),
            True,
        ),
        (Field(default="dflt"), SettingsConfigDict(), False),
    ],
    ids=[
        "factory",
        "default-its-type-rejects",
        "default-not-validated",
        "field-validates-its-default",
        "default-of-its-type",
    ],
)
def test_a_default_the_app_makes_or_checks_at_startup_needs_the_model_built(
    field: object, config: SettingsConfigDict, builds: bool
):
    """#1098 review: the app makes a ``default_factory``'s default, and checks defaults.

    A factory runs when the file leaves its field unset, and under ``validate_default`` (on
    in ``BaseSettings``) a default is validated. For a plain ``str`` field neither made the
    model get built, so a factory that raised, or a ``None`` default, passed a file the app
    cannot load. A default of exactly its field's type still needs only the type check.
    """

    class Settings(BaseSettings):
        model_config = config
        TOKEN: str = field  # type: ignore[assignment]

    assert SchemaLoader().extract_metadata(Settings).has_constraints is builds


def _settings_with(check: str) -> type[BaseSettings]:
    """A Settings class whose only model-level check is ``check``."""
    if check == "after":

        class After(BaseSettings):
            NAME: str = ""

            @model_validator(mode="after")
            def check(self):
                return self

        return After
    if check == "wrap":

        class Wrap(BaseSettings):
            NAME: str = ""

            @model_validator(mode="wrap")
            @classmethod
            def check(cls, data, handler):
                return handler(data)

        return Wrap
    if check == "post-init":

        class PostInit(BaseSettings):
            NAME: str = ""

            def model_post_init(self, context, /):
                pass

        return PostInit
    if check == "before":

        class Before(BaseSettings):
            NAME: str = ""

            @model_validator(mode="before")
            @classmethod
            def check(cls, data):
                return data

        return Before
    if check == "root":
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", PydanticDeprecatedSince20)

            class Root(BaseSettings):
                NAME: str = ""

                @root_validator(skip_on_failure=True)
                @classmethod
                def check_root(cls, values):
                    return values

        return Root
    if check == "root-pre":
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", PydanticDeprecatedSince20)

            class RootPre(BaseSettings):
                NAME: str = ""

                @root_validator(pre=True)
                @classmethod
                def check_root(cls, values):
                    return values

        return RootPre

    class Plain(BaseSettings):
        NAME: str = ""

    return Plain


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("after", True),
        ("wrap", True),
        ("post-init", True),
        ("root", True),
        ("before", False),
        ("root-pre", False),
        ("none", False),
    ],
)
def test_checks_after_fields_names_the_checks_a_failed_field_stops(check: str, expected: bool):
    """Pydantic runs after model validators, model_post_init and the part of a wrap one after
    its handler only once every field is valid; a before validator runs first, so a failed
    field does not stop it."""
    schema = SchemaLoader().extract_metadata(_settings_with(check))

    assert schema.checks_after_fields is expected


def test_checks_after_fields_without_a_model_class():
    assert SchemaMetadata(class_name="S", module_path="m").checks_after_fields is False


def test_none_sources_name_the_fields_the_app_can_find_none():
    """A validator of the field's own can make a decrypted value None, and so can
    env_parse_none_str, for any field. pydantic's own validators (SecretStr's) cannot.
    """

    class Settings(BaseSettings):
        PLAIN: str | None = None
        SECRET: SecretStr | None = None
        VALIDATED: str | None = None
        ANNOTATED: Annotated[str, AfterValidator(lambda value: value)] | None = None

        @field_validator("VALIDATED")
        @classmethod
        def off(cls, value):
            return None if value == "disabled" else value

    class NoneText(BaseSettings):
        model_config = SettingsConfigDict(env_parse_none_str="null")

        NULLABLE: str | None = None
        TEXT: str = ""

    schema = SchemaLoader().extract_metadata(Settings)
    can = [name for name in schema.fields if schema.none_from_validators(name)]
    assert can == ["VALIDATED", "ANNOTATED"]
    assert schema.parses_none_text is False
    assert schema.has_field_checks is True
    none_text = SchemaLoader().extract_metadata(NoneText)
    assert none_text.parses_none_text is True
    assert none_text.none_from_validators("NULLABLE") is False
    assert none_text.has_field_checks is False


def test_a_field_whose_own_validator_takes_info_reads_other_fields():
    """A validator that takes ``info`` can read the fields declared before its own (#1127)."""

    class Settings(BaseSettings):
        PORT: int = 8080
        WITH_INFO: str = ""
        NO_INFO: str = ""
        ANNOTATED: Annotated[str, AfterValidator(lambda value, info: value)] = ""
        PLAIN: str = ""

        @field_validator("WITH_INFO")
        @classmethod
        def with_info(cls, value, info):
            return value

        @field_validator("NO_INFO")
        @classmethod
        def no_info(cls, value):
            return value

    schema = SchemaLoader().extract_metadata(Settings)

    assert [name for name in schema.fields if schema.reads_other_fields(name)] == [
        "WITH_INFO",
        "ANNOTATED",
    ]
    assert SchemaMetadata(class_name="S", module_path="m").reads_other_fields("X") is True


def test_none_sources_without_a_readable_schema():
    """What cannot be read is taken as possible: the checks then run with the value None too."""
    schema = SchemaMetadata(class_name="S", module_path="m")

    assert schema.none_from_validators("API_KEY") is True
    assert schema.parses_none_text is False
    assert schema.has_field_checks is True


@pytest.mark.parametrize(
    ("module", "apps"),
    [
        ("pydantic", False),
        ("pydantic.types", False),
        ("pydantic_core._pydantic_core", False),
        ("pydantic_settings.main", False),
        ("pydantic_app", True),
        ("myapp.validators", True),
    ],
)
def test_a_validator_of_a_module_named_like_pydantic_is_the_apps(module: str, apps: bool):
    """``pydantic_app`` is a module of the app's, not pydantic's: its validators can return None."""

    def check(value):
        return value

    check.__module__ = module
    node = {"type": "function-after", "function": {"type": "no-info", "function": check}}

    assert _runs_a_user_function(node) is apps


def test_extract_metadata_alias_path_uses_first_component_without_prefix():
    """AliasPath's environment key bypasses env_prefix like pydantic-settings."""

    class Settings(BaseSettings):
        model_config = SettingsConfigDict(env_prefix="MYAPP_")

        api_key: str = Field(validation_alias=AliasPath("TOKENS", 0))

    schema = SchemaLoader().extract_metadata(Settings)

    assert schema.fields["api_key"].alias == "TOKENS"
    assert schema.fields["api_key"].env_name == "TOKENS"


def test_extract_metadata_records_ordered_environment_binding_names():
    """Plain, aliased, and multi-alias fields expose their real env candidates."""

    class Settings(BaseSettings):
        model_config = SettingsConfigDict(env_prefix="MYAPP_")

        plain: str
        token: str = Field(validation_alias="AUTH_TOKEN")
        api_key: str = Field(validation_alias=AliasChoices("API_KEY", "LEGACY_API_KEY"))

    schema = SchemaLoader().extract_metadata(Settings)

    assert schema.fields["plain"].binding_names == ("MYAPP_plain",)
    assert schema.fields["token"].binding_names == ("AUTH_TOKEN",)
    assert schema.fields["api_key"].binding_names == ("API_KEY", "LEGACY_API_KEY")
    assert schema.fields["api_key"].alias == "API_KEY"
    assert schema.fields["api_key"].env_name == "API_KEY"


def test_get_schema_metadata_func_missing_module():
    """get_schema_metadata_func should return None for missing modules."""
    loader = SchemaLoader()

    assert loader.get_schema_metadata_func("missing.module") is None


def test_get_schema_metadata_func_non_callable(tmp_path, monkeypatch):
    """
    Check that get_schema_metadata_func returns None when a module-level `get_schema_metadata` attribute is not callable.

    Creates a temporary module defining `get_schema_metadata` as a non-callable value, adds its directory to sys.path, and asserts the loader returns `None`.
    """
    loader = SchemaLoader()

    module_path = tmp_path / "meta_module.py"
    module_path.write_text("get_schema_metadata = 'nope'\n")
    monkeypatch.syspath_prepend(tmp_path)
    assert loader.get_schema_metadata_func("meta_module") is None


def test_get_schema_metadata_func_callable(tmp_path, monkeypatch):
    """get_schema_metadata_func should return result when callable is present."""
    loader = SchemaLoader()

    callable_module = tmp_path / "meta_callable.py"
    callable_module.write_text(
        dedent(
            """
            def get_schema_metadata():
                return {"ok": True}
            """
        ).lstrip()
    )
    monkeypatch.syspath_prepend(tmp_path)
    assert loader.get_schema_metadata_func("meta_callable") == {"ok": True}


def test_load_and_extract(tmp_path):
    """load_and_extract should return schema metadata."""
    module_path = tmp_path / "combined.py"
    module_path.write_text(
        dedent(
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                NAME: str
            """
        ).lstrip()
    )

    loader = SchemaLoader()
    schema = loader.load_and_extract("combined:Settings", service_dir=tmp_path)

    assert schema.class_name == "Settings"

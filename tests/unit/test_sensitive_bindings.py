"""encrypt --check, diff and validate --fix find a field by the name that binds it (#951).

pydantic-settings matches a variable to a field case-insensitively by default, by the
field's name after ``env_prefix``, or by its alias. ``encrypt --check`` compared the
variable with the field's Python name, so the commit gate exited 0 on a plaintext value
the schema marks sensitive, and ``validate --fix`` wrote a template under names that bind
nothing. ``diff`` and ``encrypt --check`` also imported a schema in the current directory
only with ``-d .``, and on a schema that failed to load they went on without it: diff
printed every value and both exited 0.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Literal

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.diff import DiffEngine
from envdrift.core.encryption import EncryptionDetector
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import Validator
from tests.validator_helpers import _dotenvx_ciphertext, _without_env

runner = CliRunner()

_SETTINGS = """\
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    api_key: str = Field(json_schema_extra={"sensitive": True})
    db_pw: str = Field(json_schema_extra={"sensitive": True})


class Prefixed(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MYAPP_")

    DATABASE_URL: str
    db_pw: str = Field(json_schema_extra={"sensitive": True})
    token_value: str = Field(alias="X_TOK", json_schema_extra={"sensitive": True})
    legacy: str = Field(
        validation_alias=AliasChoices("NEW_PW", "OLD_PW"), json_schema_extra={"sensitive": True}
    )
    OPT: str = "hi"


class CaseSensitive(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True)

    db_pw: str = Field(json_schema_extra={"sensitive": True})
"""
# Built by concatenation so push protection never sees a whole secret literal.
_DEV_KEY = "dev-" + "key-111"
_PROD_KEY = "prod-" + "key-999"
_PROD_PW = "hun" + "ter2"


def _flat(text: str) -> str:
    """Whitespace collapsed, so Rich's soft wrap cannot split a phrase."""
    return " ".join(text.split())


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project directory holding the schema module, as the current directory."""
    (tmp_path / "appsettings_951.py").write_text(_SETTINGS, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _report(project: Path, text: str, settings: str):
    env_file = project / ".env"
    env_file.write_text(text, encoding="utf-8")
    schema = SchemaLoader().load_and_extract(f"appsettings_951:{settings}", project)
    detector = EncryptionDetector()
    report = detector.analyze(EnvParser().parse(env_file, lenient=True), schema)
    detector.add_colon_assignments(report, text, schema)
    return report


class TestEncryptCheckBindings:
    """The commit gate flags a sensitive field's value under every name that binds it."""

    @pytest.mark.parametrize("with_service_dir", [True, False], ids=["-d", "cwd"])
    def test_check_fails_on_a_plaintext_value_of_a_field_bound_case_insensitively(
        self, project: Path, with_service_dir: bool
    ) -> None:
        (project / ".env.pw").write_text(f"DB_PW={_PROD_PW}\n", encoding="utf-8")
        args = ["encrypt", ".env.pw", "--check", "--schema", "appsettings_951:Settings"]

        result = runner.invoke(app, [*args, "-d", "."] if with_service_dir else args)

        assert result.exit_code == 1, result.output
        assert "'DB_PW' is marked sensitive in schema but has plaintext value" in _flat(
            result.output
        )

    def test_a_prefixed_name_an_alias_and_each_alias_choice_are_sensitive(
        self, project: Path
    ) -> None:
        names = ["MYAPP_DB_PW", "X_TOK", "NEW_PW", "OLD_PW"]
        report = _report(project, "".join(f"{n}=plainvalue\n" for n in names), "Prefixed")

        assert report.plaintext_secrets == set(names)
        for name in names:
            assert f"'{name}' is marked sensitive in schema but has plaintext value" in (
                report.warnings
            )

    def test_a_sensitive_fields_own_name_stays_sensitive_under_a_prefix(
        self, project: Path
    ) -> None:
        """The app reads ``MYAPP_DB_PW``, not ``db_pw``, but by its name ``db_pw`` holds that secret.

        Before #951 the check matched only a field's own name, so it is kept: a name the
        check flagged is never let through in plaintext.
        """
        report = _report(project, "db_pw=plainvalue\n", "Prefixed")

        assert report.plaintext_secrets == {"db_pw"}

    def test_a_colon_assignment_of_a_bound_name_is_sensitive(self, project: Path) -> None:
        """dotenvx loads ``DB_PW: value`` and never encrypts it (#1050)."""
        report = _report(project, f"DB_PW: {_PROD_PW}\n", "Settings")

        assert report.plaintext_secrets == {"DB_PW"}

    def test_a_case_sensitive_schema_binds_only_the_exact_name(self, project: Path) -> None:
        report = _report(project, "DB_PW=plainvalue\ndb_pw=plainvalue\n", "CaseSensitive")

        assert report.plaintext_secrets == {"db_pw"}

    def test_check_fails_when_the_schema_cannot_be_loaded(self, project: Path) -> None:
        """Without the schema the gate cannot know which values are sensitive."""
        (project / ".env.pw").write_text(f"DB_PW={_PROD_PW}\n", encoding="utf-8")

        result = runner.invoke(
            app, ["encrypt", ".env.pw", "--check", "--schema", "missing_951:Settings"]
        )

        assert result.exit_code == 1, result.output
        assert "[ERROR] Could not load schema" in _flat(result.output)


class TestDiffSchemaLoading:
    """diff imports a schema from the current directory, and fails on one it cannot load."""

    def _write(self, project: Path) -> None:
        (project / ".env.dev").write_text(f"API_KEY={_DEV_KEY}\nDB_PW=dev-pw\n", encoding="utf-8")
        (project / ".env.prod").write_text(
            f"API_KEY={_PROD_KEY}\nDB_PW={_PROD_PW}\n", encoding="utf-8"
        )

    def test_diff_masks_a_schema_in_the_current_directory_without_service_dir(
        self, project: Path
    ) -> None:
        self._write(project)

        result = runner.invoke(
            app,
            ["diff", ".env.dev", ".env.prod", "--schema", "appsettings_951:Settings", "-f", "json"],
        )

        assert result.exit_code == 0, result.output
        for value in (_DEV_KEY, _PROD_KEY, _PROD_PW):
            assert value not in result.output
        differences = json.loads(result.stdout)["differences"]
        assert {d["name"]: d["sensitive"] for d in differences} == {"API_KEY": True, "DB_PW": True}

    @pytest.mark.parametrize("format_", ["table", "json"])
    def test_diff_fails_and_prints_no_value_when_the_schema_cannot_be_loaded(
        self, project: Path, format_: str
    ) -> None:
        self._write(project)

        result = runner.invoke(
            app,
            ["diff", ".env.dev", ".env.prod", "--schema", "missing_951:Settings", "-f", format_],
        )

        assert result.exit_code == 1, result.output
        for value in (_DEV_KEY, _PROD_KEY, _PROD_PW):
            assert value not in result.output
        if format_ == "json":
            assert json.loads(result.stdout)["error"].startswith("Could not load schema: ")
        else:
            assert "[ERROR] Could not load schema" in _flat(result.stderr)


class TestFixTemplateBindings:
    """``validate --fix`` writes each missing variable under the name that binds it."""

    def test_the_template_uses_the_prefixed_name_and_the_alias(self, project: Path) -> None:
        env_file = project / ".env"
        env_file.write_text("", encoding="utf-8")
        schema = SchemaLoader().load_and_extract("appsettings_951:Prefixed", project)
        validator = Validator()
        result = validator.validate(EnvParser().parse(env_file), schema, check_encryption=False)

        template = validator.generate_fix_template(result, schema).splitlines()

        assert "MYAPP_DATABASE_URL=" in template
        assert 'MYAPP_db_pw="encrypted:YOUR_VALUE_HERE"' in template
        assert 'X_TOK="encrypted:YOUR_VALUE_HERE"' in template
        assert 'NEW_PW="encrypted:YOUR_VALUE_HERE"' in template
        assert "# MYAPP_OPT=hi" in template

    def test_the_filled_template_satisfies_every_required_field(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pasted into the file, the template's names bind, so nothing is missing.

        validate and the template share envdrift's binding rules, so pydantic-settings loads
        the file too: each value reaches its field through the name the template wrote.
        """
        env_file = project / ".env"
        env_file.write_text("", encoding="utf-8")
        schema = SchemaLoader().load_and_extract("appsettings_951:Prefixed", project)
        validator = Validator()
        missing = validator.validate(EnvParser().parse(env_file), schema, check_encryption=False)

        env_file.write_text(validator.generate_fix_template(missing, schema), encoding="utf-8")
        result = validator.validate(EnvParser().parse(env_file), schema, check_encryption=False)

        assert result.missing_required == set(), result.missing_required
        assert result.valid, (result.type_errors, result.extra_vars)
        bound = {"MYAPP_DATABASE_URL", "MYAPP_DB_PW", "MYAPP_OPT", "X_TOK", "NEW_PW", "OLD_PW"}
        for key in [key for key in os.environ if key.upper() in bound]:
            monkeypatch.delenv(key)  # pydantic-settings reads the environment before the file
        assert schema.model_class is not None
        loaded = schema.model_class(_env_file=env_file).model_dump()
        assert loaded == {
            "DATABASE_URL": "",
            "db_pw": "encrypted:YOUR_VALUE_HERE",
            "token_value": "encrypted:YOUR_VALUE_HERE",
            "legacy": "encrypted:YOUR_VALUE_HERE",
            "OPT": "hi",
        }


@pytest.mark.parametrize("target", ["alias", "all"])
def test_an_alias_takes_the_prefix_that_env_prefix_target_gives_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: Literal["alias", "all"]
) -> None:
    """With ``env_prefix_target`` "alias" or "all", the app reads ``UPSTREAM`` as ``APP_UPSTREAM``.

    envdrift bound the alias bare, so validate failed the file the app accepts (``upstream``
    missing, ``APP_UPSTREAM`` extra), and ``encrypt --check`` let the sensitive value through.
    """
    from pydantic import Field
    from pydantic_settings import BaseSettings, SettingsConfigDict

    class Settings(BaseSettings):
        model_config = SettingsConfigDict(
            env_prefix="APP_", env_prefix_target=target, extra="forbid"
        )

        upstream: str = Field(alias="UPSTREAM", json_schema_extra={"sensitive": True})

    _without_env(monkeypatch, "APP_UPSTREAM", "UPSTREAM")
    env_file = tmp_path / ".env"
    env_file.write_text("APP_UPSTREAM=plainvalue\n", encoding="utf-8")
    loaded = Settings(_env_file=env_file).model_dump()
    if loaded != {"upstream": "plainvalue"}:  # the app must read it, or the test proves nothing
        pytest.fail(f"the app did not read APP_UPSTREAM: {loaded}")
    env = EnvParser().parse(env_file)
    schema = SchemaLoader().extract_metadata(Settings)

    result = Validator().validate(env, schema, check_encryption=False)
    report = EncryptionDetector().analyze(env, schema)

    assert (result.missing_required, result.extra_vars) == (set(), set())
    assert report.plaintext_secrets == {"APP_UPSTREAM"}


class TestEnvPrefixTarget:
    """``env_prefix_target`` governs whether aliases, variables, or both take ``env_prefix``."""

    def test_diff_masks_and_types_a_prefixed_alias_under_env_prefix_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "pts_1097.py").write_text(
            "from pydantic import Field\n"
            "from pydantic_settings import BaseSettings, SettingsConfigDict\n\n"
            "class Settings(BaseSettings):\n"
            '    model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target="all")\n'
            '    token: str = Field(alias="TOK", json_schema_extra={"sensitive": True})\n'
            '    port: int = Field(alias="PORT")\n',
            encoding="utf-8",
        )
        (tmp_path / ".env.dev").write_text(f"APP_TOK={_DEV_KEY}\nAPP_PORT=1\n", encoding="utf-8")
        (tmp_path / ".env.prod").write_text(f"APP_TOK={_PROD_KEY}\nAPP_PORT=01\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        result = runner.invoke(
            app,
            ["diff", ".env.dev", ".env.prod", "--schema", "pts_1097:Settings", "-f", "json"],
        )

        assert result.exit_code == 0, result.output
        assert _DEV_KEY not in result.output
        assert _PROD_KEY not in result.output
        differences = json.loads(result.stdout)["differences"]
        assert differences == [
            {
                "name": "APP_TOK",
                "type": "changed",
                "value_env1": "********",
                "value_env2": "********",
                "sensitive": True,
            }
        ]

    def test_alias_target_leaves_unaliased_fields_unprefixed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pydantic import Field
        from pydantic_settings import BaseSettings, SettingsConfigDict

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(
                env_prefix="APP_", env_prefix_target="alias", extra="forbid"
            )

            upstream: str = Field(alias="UPSTREAM", min_length=4)
            port: int

        _without_env(monkeypatch, "APP_UPSTREAM", "UPSTREAM", "APP_PORT", "PORT")
        env_file = tmp_path / ".env"
        env_file.write_text("APP_UPSTREAM=good\nPORT=8080\n", encoding="utf-8")
        assert Settings(_env_file=env_file).model_dump() == {
            "upstream": "good",
            "port": 8080,
        }

        schema = SchemaLoader().extract_metadata(Settings)
        valid_result = Validator().validate(
            EnvParser().parse(env_file), schema, check_encryption=False
        )
        assert valid_result.valid, (
            valid_result.missing_required,
            valid_result.extra_vars,
            valid_result.type_errors,
        )

        bad_file = tmp_path / ".env.bad"
        bad_file.write_text("APP_UPSTREAM=no\nAPP_PORT=8080\n", encoding="utf-8")
        bad_result = Validator().validate(
            EnvParser().parse(bad_file), schema, check_encryption=False
        )
        assert bad_result.missing_required == {"port"}
        assert bad_result.extra_vars == {"APP_PORT"}
        assert "upstream" in bad_result.type_errors

    def test_fix_template_and_nested_alias_path_honor_env_prefix_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pydantic import AliasChoices, AliasPath, Field, model_validator
        from pydantic_settings import BaseSettings, SettingsConfigDict

        class Settings(BaseSettings):
            model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target="all")

            upstream: str = Field(alias="UPSTREAM", json_schema_extra={"sensitive": True})
            fallback_token: str = Field(
                validation_alias=AliasChoices(AliasPath("PAYLOAD", "token"), "TOK")
            )
            nested_only: str = Field(validation_alias=AliasPath("BUNDLE", "secret"))

            @model_validator(mode="after")
            def keep_model_checks(self) -> Settings:
                return self

        _without_env(
            monkeypatch,
            "APP_UPSTREAM",
            "APP_PAYLOAD",
            "APP_TOK",
            "APP_BUNDLE",
            "UPSTREAM",
            "PAYLOAD",
            "TOK",
            "BUNDLE",
        )
        empty_env = tmp_path / ".env.empty"
        empty_env.write_text("", encoding="utf-8")
        schema = SchemaLoader().extract_metadata(Settings)
        validator = Validator()
        missing = validator.validate(EnvParser().parse(empty_env), schema, check_encryption=False)
        template = validator.generate_fix_template(missing, schema).splitlines()

        assert 'APP_UPSTREAM="encrypted:YOUR_VALUE_HERE"' in template
        assert "APP_TOK=" in template
        assert (
            "# nested_only is not in this template: pydantic-settings reads it only from "
            "inside a JSON value of 'APP_BUNDLE'"
        ) in template

        enc_env = tmp_path / ".env.enc"
        enc_env.write_text(
            "APP_UPSTREAM=ok\nAPP_TOK=ok\n"
            "APP_BUNDLE=encrypted:BDa3x2+8mN0pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK=\n",
            encoding="utf-8",
        )
        enc_result = validator.validate(EnvParser().parse(enc_env), schema, check_encryption=False)
        assert "APP_BUNDLE" in enc_result.type_errors.get("nested_only", "")


_PATH_SETTINGS = """\
from pydantic import AliasChoices, AliasPath, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")

    api_key: str = Field(
        validation_alias=AliasPath("CONFIG", "value"), json_schema_extra={"sensitive": True}
    )
    region: str = Field(validation_alias=AliasPath("PLACE", "region"))


class NoDelimiter(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    api_key: str = Field(
        default="unset",
        validation_alias=AliasPath("CONFIG", "value"),
        json_schema_extra={"sensitive": True},
    )


class Shared(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")

    password: str = Field(
        validation_alias=AliasPath("DB", "password"), json_schema_extra={"sensitive": True}
    )
    host: str = Field(validation_alias=AliasPath("DB", "host"))
    port: int = Field(default=5432, validation_alias=AliasPath("DB", "port"))


class Deep(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")

    api_key: str = Field(
        default="unset",
        validation_alias=AliasPath("CONFIG", "auth", "value"),
        json_schema_extra={"sensitive": True},
    )


class OneUnderscore(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="_", extra="ignore")

    api_key: str = Field(
        default="unset",
        validation_alias=AliasPath("DB", "password"),
        json_schema_extra={"sensitive": True},
    )
    db_host: str = "localhost"


class EitherName(BaseSettings):
    model_config = SettingsConfigDict(env_nested_delimiter="__", extra="ignore")

    api_key: str = Field(
        default="unset",
        validation_alias=AliasChoices("API_KEY", AliasPath("CONFIG", "value")),
        json_schema_extra={"sensitive": True},
    )
"""


class TestNestedVariablesOfAnAliasPath:
    """A sensitive field read by a multi-part ``AliasPath`` owns its nested variables (#1180).

    pydantic-settings merges ``CONFIG__VALUE`` into the value ``AliasPath("CONFIG", "value")``
    reads, so the variable holds the field's secret. Only a complex field's nested variables
    counted: ``diff`` printed the value, and ``encrypt --check`` and ``validate`` passed it.
    The real CLI runs here; ``test_validator_dotenv_source_parity.py`` has the app's reading.
    """

    @pytest.fixture
    def path_project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        (tmp_path / "pathsettings_1180.py").write_text(_PATH_SETTINGS, encoding="utf-8")
        (tmp_path / ".env.dev").write_text(
            f"CONFIG__VALUE={_DEV_KEY}\nPLACE__REGION=eu\n", encoding="utf-8"
        )
        (tmp_path / ".env.prod").write_text(
            f"CONFIG__VALUE={_PROD_KEY}\nPLACE__REGION=us\n", encoding="utf-8"
        )
        _without_env(monkeypatch, "CONFIG", "PLACE")
        monkeypatch.chdir(tmp_path)
        return tmp_path

    @pytest.mark.parametrize("format_", ["table", "json"])
    def test_diff_masks_the_nested_variable(self, path_project: Path, format_: str) -> None:
        args = ["diff", ".env.dev", ".env.prod", "--schema", "pathsettings_1180:Settings"]

        result = runner.invoke(app, [*args, "-f", format_])

        assert result.exit_code == 0, result.output
        assert _DEV_KEY not in result.output
        assert _PROD_KEY not in result.output
        if format_ == "json":
            differences = json.loads(result.stdout)["differences"]
            # A field that is not sensitive keeps its nested variable's values.
            assert {d["name"]: (d["sensitive"], d["value_env2"]) for d in differences} == {
                "CONFIG__VALUE": (True, "********"),
                "PLACE__REGION": (False, "us"),
            }

    def test_encrypt_check_fails_on_the_plaintext_nested_variable(self, path_project: Path) -> None:
        result = runner.invoke(
            app, ["encrypt", ".env.prod", "--check", "--schema", "pathsettings_1180:Settings"]
        )

        out = _flat(result.output)
        assert result.exit_code == 1, result.output
        assert "'CONFIG__VALUE' is marked sensitive in schema but has plaintext value" in out
        assert "'PLACE__REGION' is marked sensitive" not in out

    def test_validate_lists_the_field_as_an_unencrypted_secret(self, path_project: Path) -> None:
        result = runner.invoke(
            app, ["validate", ".env.prod", "--schema", "pathsettings_1180:Settings"]
        )

        assert result.exit_code == 0, result.output
        assert "api_key (marked sensitive but not encrypted)" in _flat(result.output)

    def test_without_a_nested_delimiter_the_variable_is_not_the_fields(
        self, path_project: Path
    ) -> None:
        """The app reads no ``CONFIG__VALUE`` then, so the schema does not make it sensitive."""
        schema = SchemaLoader().load_and_extract("pathsettings_1180:NoDelimiter", path_project)
        env = EnvParser().parse(path_project / ".env.prod")
        assert schema.model_class is not None
        assert schema.model_class(_env_file=path_project / ".env.prod").model_dump() == {
            "api_key": "unset"
        }

        report = EncryptionDetector().analyze(env, schema)
        result = Validator().validate(env, schema)

        assert report.plaintext_secrets == set()
        assert result.unencrypted_secrets == set()


class TestOtherVariablesBesideASensitivePathField:
    """Only the variables along a sensitive field's ``AliasPath`` hold its secret (#1180).

    Several fields read out of one container is what ``AliasPath`` is for. Every ``DB__…``
    variable counted as the secret of ``AliasPath("DB", "password")``: ``diff`` masked the
    host and port, ``encrypt --check`` failed on them beside an encrypted password, and
    ``validate`` called that encrypted password unencrypted.
    """

    @pytest.fixture
    def shared_project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        (tmp_path / "pathsettings_1180.py").write_text(_PATH_SETTINGS, encoding="utf-8")
        (tmp_path / ".env.dev").write_text(
            f"DB__PASSWORD={_DEV_KEY}\nDB__HOST=db-dev\nDB__PORT=5432\n", encoding="utf-8"
        )
        (tmp_path / ".env.prod").write_text(
            f"DB__PASSWORD={_PROD_KEY}\nDB__HOST=db-prod\nDB__PORT=5433\n", encoding="utf-8"
        )
        (tmp_path / ".env.sealed").write_text(
            f"DB__PASSWORD={_dotenvx_ciphertext(8)}\nDB__HOST=db-prod\nDB__PORT=5433\n",
            encoding="utf-8",
        )
        _without_env(monkeypatch, "DB", "CONFIG", "API_KEY")
        monkeypatch.chdir(tmp_path)
        return tmp_path

    @pytest.mark.parametrize("format_", ["table", "json"])
    def test_diff_masks_the_secret_and_prints_the_rest(
        self, shared_project: Path, format_: str
    ) -> None:
        args = ["diff", ".env.dev", ".env.prod", "--schema", "pathsettings_1180:Shared"]

        result = runner.invoke(app, [*args, "-f", format_])

        assert result.exit_code == 0, result.output
        assert _DEV_KEY not in result.output
        assert _PROD_KEY not in result.output
        assert "db-prod" in result.output
        if format_ == "json":
            differences = json.loads(result.stdout)["differences"]
            assert {d["name"]: (d["sensitive"], d["value_env2"]) for d in differences} == {
                "DB__PASSWORD": (True, "********"),
                "DB__HOST": (False, "db-prod"),
                "DB__PORT": (False, "5433"),
            }

    def test_encrypt_check_passes_plaintext_beside_the_encrypted_secret(
        self, shared_project: Path
    ) -> None:
        args = ["encrypt", "--check", "--schema", "pathsettings_1180:Shared"]

        sealed = runner.invoke(app, [*args, ".env.sealed"])
        plain = runner.invoke(app, [*args, ".env.prod"])

        assert sealed.exit_code == 0, sealed.output
        assert "marked sensitive" not in _flat(sealed.output)
        # The secret itself still fails the check, and it alone is named.
        assert plain.exit_code == 1, plain.output
        assert "'DB__PASSWORD' is marked sensitive in schema" in _flat(plain.output)
        assert "'DB__HOST' is marked sensitive" not in _flat(plain.output)

    def test_validate_takes_the_encrypted_secret_as_encrypted(self, shared_project: Path) -> None:
        args = ["validate", "--schema", "pathsettings_1180:Shared"]

        sealed = runner.invoke(app, [*args, ".env.sealed"])
        plain = runner.invoke(app, [*args, ".env.prod"])

        assert sealed.exit_code == 0, sealed.output
        assert "marked sensitive but not encrypted" not in _flat(sealed.output)
        assert plain.exit_code == 0, plain.output
        assert "password (marked sensitive but not encrypted)" in _flat(plain.output)

    @pytest.mark.parametrize(
        ("settings", "line", "holds_the_secret"),
        [
            ("Deep", "CONFIG__AUTH__VALUE=x", True),
            ("Deep", 'CONFIG__AUTH={"value": "x"}', True),  # the container the path goes into
            ("Deep", 'CONFIG={"auth": {"value": "x"}}', True),
            ("Deep", "CONFIG__AUTH__VALUE__MORE=x", True),  # below what the path reads
            ("Deep", "CONFIG__AUTH__USER=x", False),
            ("Deep", "CONFIG__AUTH__VALUE_HINT=x", False),
            ("Deep", "CONFIG__REGION=x", False),
            ("OneUnderscore", "DB_PASSWORD=x", True),
            ("OneUnderscore", "DB_HOST=x", False),
            # Merged into the value the path reads, under either of the field's names.
            ("EitherName", "API_KEY__VALUE=x", True),
            ("EitherName", "API_KEY__REGION=x", False),
        ],
    )
    def test_which_variables_hold_the_secret(
        self, shared_project: Path, settings: str, line: str, holds_the_secret: bool
    ) -> None:
        schema = SchemaLoader().load_and_extract(f"pathsettings_1180:{settings}", shared_project)
        env = EnvParser().parse_string(f"{line}\n")

        diff = DiffEngine().diff(env, EnvParser().parse_string(""), schema)

        assert [d.is_sensitive for d in diff.differences] == [holds_the_secret]

    def test_without_the_model_class_every_variable_under_the_name_counts(
        self, shared_project: Path
    ) -> None:
        """No path is known then, so no variable is ruled out: a secret is never the one left."""
        schema = SchemaLoader().load_and_extract("pathsettings_1180:Deep", shared_project)
        env = EnvParser().parse_string("CONFIG__REGION=x\n")

        diff = DiffEngine().diff(
            env, EnvParser().parse_string(""), replace(schema, model_class=None)
        )

        assert [d.is_sensitive for d in diff.differences] == [True]

    @pytest.mark.parametrize(
        ("settings", "line", "read"),
        [
            ("Deep", "CONFIG__AUTH__VALUE=x", "x"),
            ("Deep", "CONFIG__REGION=x", "unset"),
            ("OneUnderscore", "DB_PASSWORD=x", "x"),
            ("OneUnderscore", "DB_HOST=x", "unset"),
            ("EitherName", "API_KEY__VALUE=x", "x"),
            ("EitherName", "API_KEY__REGION=x", "unset"),
        ],
    )
    def test_the_app_reads_the_secret_from_the_variables_counted(
        self, shared_project: Path, settings: str, line: str, read: str
    ) -> None:
        """The control: what pydantic-settings itself reads into ``api_key`` from each line."""
        env_file = shared_project / ".env.line"
        env_file.write_text(f"{line}\n", encoding="utf-8")
        settings_cls = SchemaLoader().load(f"pathsettings_1180:{settings}", shared_project)

        assert settings_cls(_env_file=env_file).model_dump()["api_key"] == read

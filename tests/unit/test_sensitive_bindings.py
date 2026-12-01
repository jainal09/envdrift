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
from pathlib import Path
from typing import Literal

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.encryption import EncryptionDetector
from envdrift.core.parser import EnvParser
from envdrift.core.schema import SchemaLoader
from envdrift.core.validator import Validator
from tests.validator_helpers import _without_env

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


@pytest.mark.xfail(
    raises=AssertionError,
    strict=False,
    reason="env_prefix_target is not read, so an alias is bound without the prefix (see #1128)",
)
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
        model_config = SettingsConfigDict(env_prefix="APP_", env_prefix_target=target)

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

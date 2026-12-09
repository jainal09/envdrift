"""CLI regression tests for #472: validate/diff parity with pydantic-settings.

Drives the real ``envdrift`` CLI as a subprocess against scratch .env files and
generated schema modules, asserting exit codes (``--ci``) and machine-readable
diff output. Includes the quickstart's own init -> encrypt -> validate loop
(skip-gated on the dotenvx binary).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

pytestmark = [pytest.mark.integration]

DOTENVX_AVAILABLE = shutil.which("dotenvx") is not None


def _run_cli(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run the envdrift CLI in-tree with deterministic output."""
    return subprocess.run(
        [sys.executable, "-m", "envdrift.cli", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def _write_schema(tmp_path: Path, body: str, name: str = "sc.py") -> None:
    (tmp_path / name).write_text(textwrap.dedent(body), encoding="utf-8")


def _validate_ci(tmp_path: Path, integration_env: dict[str, str], env_name: str = ".env"):
    return _run_cli(
        [
            "validate",
            env_name,
            "--schema",
            "sc:Settings",
            "--service-dir",
            str(tmp_path),
            "--no-check-encryption",
            "--ci",
        ],
        cwd=tmp_path,
        env=integration_env,
    )


def _start_app(tmp_path: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Build the schema's settings from ``.env`` as the app does when it starts."""
    return subprocess.run(
        [sys.executable, "-c", "from sc import Settings; Settings(_env_file='.env')"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )


class TestValidateCiParity:
    """validate --ci exit codes must match whether the real app starts."""

    @pytest.mark.parametrize(
        "case",
        [
            ("str_min_length=1", "", 1),
            ("str_min_length=1", "x", 0),
            ("str_max_length=3", "long", 1),
            ("str_max_length=3", "abc", 0),
            ("str_max_length=0", "x", 1),
            ("str_max_length=0", "", 0),
        ],
        ids=["too-short", "minimum", "too-long", "maximum", "zero-maximum-invalid", "empty"],
    )
    def test_model_string_limits_match_app_startup(self, tmp_path, integration_env, case):
        """#952: model-config limits must run even without per-field constraints."""
        config, value, expected_exit = case
        _write_schema(
            tmp_path,
            f"""
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict({config})
                ENVDRIFT_TEST_952_NAME: str
            """,
        )
        (tmp_path / ".env").write_text(f"ENVDRIFT_TEST_952_NAME={value}\n", encoding="utf-8")
        child_env = integration_env.copy()
        child_env.pop("ENVDRIFT_TEST_952_NAME", None)
        application = subprocess.run(
            [sys.executable, "-c", "from sc import Settings; Settings(_env_file='.env')"],
            cwd=tmp_path,
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert application.returncode == expected_exit, application.stdout + application.stderr

        result = _validate_ci(tmp_path, child_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == expected_exit, out
        assert ("Validation PASSED" in out) is (expected_exit == 0)

    @pytest.mark.parametrize(
        ("workers", "expected_exit"), [("0", 1), ("8", 0)], ids=["crashes", "loads"]
    )
    def test_a_model_validator_crash_fails_like_app_startup(
        self, tmp_path, integration_env, workers, expected_exit
    ):
        """#1098: a model validator that raises no validation error stops the app.

        validate recorded only a warning, so ``--ci`` exited 0 for a file the app cannot
        load. The error names the exception's type alone: its message may hold values.
        """
        _write_schema(
            tmp_path,
            """
            from pydantic import model_validator
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                ENVDRIFT_TEST_1098_WORKERS: int = 4

                @model_validator(mode="after")
                def per_core(self):
                    if 64 % self.ENVDRIFT_TEST_1098_WORKERS:
                        raise RuntimeError("WORKERS must divide 64")
                    return self
            """,
        )
        (tmp_path / ".env").write_text(f"ENVDRIFT_TEST_1098_WORKERS={workers}\n", encoding="utf-8")
        # Every case variant: pydantic-settings would read an inherited lowercase one.
        child_env = {
            k: v for k, v in integration_env.items() if k.upper() != "ENVDRIFT_TEST_1098_WORKERS"
        }
        application = _start_app(tmp_path, child_env)
        assert application.returncode == expected_exit, application.stdout + application.stderr
        assert ("ZeroDivisionError" in application.stderr) is (expected_exit == 1)

        result = _validate_ci(tmp_path, child_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == expected_exit, out
        assert ("Validation PASSED" in out) is (expected_exit == 0), out
        assert (
            "Model validation: building the model from this file raised ZeroDivisionError and "
            "did not finish (re-run the model directly for details)" in out
        ) is (expected_exit == 1), out
        assert "by zero" not in out, out

    @pytest.mark.parametrize(
        "case",
        [
            ("TOKEN: str = Field(default_factory=make_token)", {}, 1),
            ("TOKEN: str = Field(default_factory=lambda: os.environ['ED1098_SOURCE'])", {}, 1),
            (
                "TOKEN: str = Field(default_factory=lambda: os.environ['ED1098_SOURCE'])",
                {"ED1098_SOURCE": "set"},
                0,
            ),
            ("PORT: int = Field(default_factory=lambda: 'eighty')", {}, 1),
            ("API_URL: str = None", {}, 1),
            ("TOKEN: str = Field(default_factory=lambda: 'made')", {}, 0),
        ],
        ids=[
            "factory-raises",
            "factory-reads-an-unset-variable",
            "factory-reads-a-set-variable",
            "factory-makes-a-value-its-type-rejects",
            "default-its-type-rejects",
            "factory-makes-a-valid-value",
        ],
    )
    def test_a_default_made_or_checked_at_startup_fails_like_app_startup(
        self, tmp_path, integration_env, case
    ):
        """#1098 review: the app makes a factory's default, and checks each default, at startup.

        A plain scalar field with no other check left the model unbuilt, so a factory that
        raised, read an unset variable or made a value its type rejects passed a file the app
        cannot load, as did a default its type rejects (``validate_default`` is on in
        ``BaseSettings``). Each runs in the same environment as the app.
        """
        field, exported, expected_exit = case
        _write_schema(
            tmp_path,
            f"""
            import os

            from pydantic import Field
            from pydantic_settings import BaseSettings


            def make_token():
                raise RuntimeError("no token source")


            class Settings(BaseSettings):
                {field}
            """,
        )
        (tmp_path / ".env").write_text("", encoding="utf-8")
        names = ("ED1098_", "TOKEN", "PORT", "API_URL")
        child_env = {k: v for k, v in integration_env.items() if not k.upper().startswith(names)}
        child_env.update(exported)
        application = _start_app(tmp_path, child_env)
        assert application.returncode == expected_exit, application.stdout + application.stderr

        result = _validate_ci(tmp_path, child_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == expected_exit, out
        assert ("Validation PASSED" in out) is (expected_exit == 0), out
        assert "no token source" not in out, out

    @pytest.mark.parametrize(
        ("field", "expected_exit"), [("port", 0), ("PORT", 1)], ids=["field-name", "other-name"]
    )
    def test_an_unprefixed_field_name_is_no_extra_like_app_startup(
        self, tmp_path, integration_env, field, expected_exit
    ):
        """#1134: under env_prefix and extra="forbid", ``PORT=5`` for ``port`` is no extra.

        With an env_prefix, the app's dotenv source skips a name that is a field's name, and
        loads the file: validate failed it, reporting ``PORT`` as an extra. Folded, ``PORT``
        is ``port``, which is not the name of a field declared ``PORT``: the app rejects it.
        """
        _write_schema(
            tmp_path,
            f"""
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict(env_prefix="ED1134_", extra="forbid")
                {field}: int = 1
            """,
        )
        (tmp_path / ".env").write_text("PORT=5\n", encoding="utf-8")
        child_env = {
            k: v for k, v in integration_env.items() if not k.upper().startswith("ED1134_")
        }
        application = _start_app(tmp_path, child_env)
        assert application.returncode == expected_exit, application.stdout + application.stderr

        result = _validate_ci(tmp_path, child_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == expected_exit, out
        assert ("Validation PASSED" in out) is (expected_exit == 0), out
        assert ("EXTRA VARIABLES (not in schema): * PORT" in out) is (expected_exit == 1), out

    @pytest.mark.parametrize(
        ("config", "field"),
        [
            ("", 'ENVDRIFT_TEST_952_KEY: str = Field("", min_length=1)'),
            ("str_min_length=1", 'ENVDRIFT_TEST_952_KEY: str = ""'),
        ],
        ids=["field-min-length", "model-str-min-length"],
    )
    def test_encrypted_value_is_not_judged_by_its_default(
        self, tmp_path, integration_env, config, field
    ):
        """An encrypted value cannot be checked, so neither may its default be.

        Left out of the constraint pass, the value fell back to its empty default,
        which fails min_length=1, and validate --ci exited 1 for a file whose real
        value it never saw.
        """
        _write_schema(
            tmp_path,
            f"""
            from pydantic import Field
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict({config})
                {field}
            """,
        )
        (tmp_path / ".env").write_text(
            "ENVDRIFT_TEST_952_KEY=encrypted:BAAAexample\n", encoding="utf-8"
        )

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 0, out
        assert "Validation PASSED" in out, out

    def test_an_encrypted_default_does_not_pass_a_model_check_that_never_ran(
        self, tmp_path, integration_env
    ):
        """The default fails its field, which kept the model's after-validator from running.

        Dropping that error passed a PORT of 0, which the validator refuses whatever
        the secret is: validate --ci must still fail the file, and say why. The
        ciphertext stands in for the encrypted value now, instead of its default, so
        the validator runs and its own error says why (#1032).
        """
        _write_schema(
            tmp_path,
            """
            from pydantic import Field, model_validator
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                ENVDRIFT_TEST_952_KEY: str = Field("", min_length=1)
                ENVDRIFT_TEST_952_PORT: int = 8080

                @model_validator(mode="after")
                def port_positive(self):
                    if self.ENVDRIFT_TEST_952_PORT <= 0:
                        raise ValueError("PORT must be positive")
                    return self
            """,
        )
        (tmp_path / ".env").write_text(
            "ENVDRIFT_TEST_952_KEY=encrypted:BAAAexample\nENVDRIFT_TEST_952_PORT=0\n",
            encoding="utf-8",
        )

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 1, out
        assert "Validation FAILED" in out, out
        assert "Model validation: Value error, PORT must be positive" in out, out

    def test_bool_spelling_on_exits_zero(self, tmp_path, integration_env):
        """#472: DEBUG=on loads in pydantic-settings; --ci must exit 0."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                DEBUG: bool
            """,
        )
        (tmp_path / ".env").write_text("DEBUG=on\n", encoding="utf-8")

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 0, out
        assert "Validation PASSED" in out

    def test_empty_int_exits_one(self, tmp_path, integration_env):
        """#472: PORT= crashes the real app; --ci must exit 1."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                PORT: int
            """,
        )
        (tmp_path / ".env").write_text("PORT=\n", encoding="utf-8")

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 1, out
        assert "PORT" in out

    def test_non_json_list_exits_one(self, tmp_path, integration_env):
        """#472: TAGS=a,b,c raises SettingsError in the real app; --ci exits 1."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                TAGS: list[str]
            """,
        )
        (tmp_path / ".env").write_text("TAGS=a,b,c\n", encoding="utf-8")

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 1, out
        assert "TAGS" in out

    def test_valid_json_list_exits_zero(self, tmp_path, integration_env):
        """Control: a JSON list value loads in the real app; --ci exits 0."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                TAGS: list[str]
            """,
        )
        (tmp_path / ".env").write_text('TAGS=["a","b","c"]\n', encoding="utf-8")

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 0, out

    def test_fullwidth_unicode_int_exits_one(self, tmp_path, integration_env):
        """#472: pydantic rejects non-ASCII digits; --ci must exit 1."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                PORT: int
            """,
        )
        # "\uff14\uff12" is fullwidth "42": int() accepts it, pydantic does not.
        (tmp_path / ".env").write_text("PORT=\uff14\uff12\n", encoding="utf-8")

        result = _validate_ci(tmp_path, integration_env)

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 1, out


class TestDiffSchemaParityCli:
    """Schema-typed diff verdicts through the real CLI (--format json)."""

    @staticmethod
    def _diff_json(tmp_path, integration_env, content1, content2):
        (tmp_path / "a.env").write_text(content1, encoding="utf-8")
        (tmp_path / "b.env").write_text(content2, encoding="utf-8")
        result = _run_cli(
            [
                "diff",
                "a.env",
                "b.env",
                "--schema",
                "sc:Settings",
                "--service-dir",
                str(tmp_path),
                "--format",
                "json",
            ],
            cwd=tmp_path,
            env=integration_env,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return json.loads(result.stdout)

    def test_int_field_1_vs_true_reports_drift(self, tmp_path, integration_env):
        """#472: under PORT: int, '1' vs 'true' is drift ('true' crashes)."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict(extra="ignore")
                PORT: int
            """,
        )
        payload = self._diff_json(tmp_path, integration_env, "PORT=1\n", "PORT=true\n")

        assert payload["summary"]["has_drift"] is True
        assert payload["summary"]["changed"] == 1

    def test_int_field_1_vs_01_no_drift(self, tmp_path, integration_env):
        """Control: both sides coerce to the same int."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict(extra="ignore")
                PORT: int
            """,
        )
        payload = self._diff_json(tmp_path, integration_env, "PORT=1\n", "PORT=01\n")

        assert payload["summary"]["has_drift"] is False

    def test_bool_field_on_vs_true_no_drift_and_validate_agrees(self, tmp_path, integration_env):
        """#472: diff says on==true for a bool field AND validate accepts 'on'."""
        _write_schema(
            tmp_path,
            """
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict(extra="ignore")
                DEBUG: bool
            """,
        )
        payload = self._diff_json(tmp_path, integration_env, "DEBUG=on\n", "DEBUG=true\n")
        assert payload["summary"]["has_drift"] is False

        (tmp_path / ".env").write_text("DEBUG=on\n", encoding="utf-8")
        result = _validate_ci(tmp_path, integration_env)
        assert result.returncode == 0, result.stdout + result.stderr


class TestDotenvxArtifactCli:
    """#472: the quickstart's init -> encrypt -> validate --ci loop stays green."""

    def test_handwritten_encrypted_artifact_validates(self, tmp_path, integration_env):
        """A dotenvx-encrypted file's DOTENV_PUBLIC_KEY_<ENV> artifact passes an
        extra='forbid' schema (no dotenvx binary required)."""
        _write_schema(
            tmp_path,
            """
            from pydantic import Field
            from pydantic_settings import BaseSettings, SettingsConfigDict

            class Settings(BaseSettings):
                model_config = SettingsConfigDict(extra="forbid")
                API_KEY: str = Field(json_schema_extra={"sensitive": True})
                DEBUG: bool = False
            """,
        )
        # Built via concatenation so the fixture never looks like a real secret.
        public_key = "03" + "a1b2c3" * 10
        ciphertext = "encrypted:" + "BDqDBmh4Y2x0" + "BJ9ZAJzL"
        (tmp_path / ".env.prod").write_text(
            "#/---BEGIN DOTENV ENCRYPTED---/\n"
            f'DOTENV_PUBLIC_KEY_PROD="{public_key}"\n'
            f'API_KEY="{ciphertext}"\n'
            "DEBUG=false\n",
            encoding="utf-8",
        )

        result = _validate_ci(tmp_path, integration_env, env_name=".env.prod")

        out = " ".join((result.stdout + result.stderr).split())
        assert result.returncode == 0, out
        assert "EXTRA VARIABLES" not in out
        assert "DOTENV_PUBLIC_KEY" not in out

    @pytest.mark.skipif(not DOTENVX_AVAILABLE, reason="dotenvx binary not installed")
    def test_quickstart_init_encrypt_validate_flow(self, tmp_path, integration_env):
        """#472: the documented init -> encrypt -> validate --ci flow exits 0."""
        secret_value = "sk_live_" + "x" * 8
        (tmp_path / ".env.prod").write_text(
            f"API_KEY={secret_value}\nDEBUG=false\n", encoding="utf-8"
        )

        init = _run_cli(["init", ".env.prod", "-o", "config.py"], cwd=tmp_path, env=integration_env)
        assert init.returncode == 0, init.stdout + init.stderr

        encrypt = _run_cli(["encrypt", ".env.prod"], cwd=tmp_path, env=integration_env)
        assert encrypt.returncode == 0, encrypt.stdout + encrypt.stderr
        encrypted_content = (tmp_path / ".env.prod").read_text(encoding="utf-8")
        assert "DOTENV_PUBLIC_KEY" in encrypted_content, encrypted_content

        validate = _run_cli(
            [
                "validate",
                ".env.prod",
                "--schema",
                "config:Settings",
                "--service-dir",
                str(tmp_path),
                "--ci",
            ],
            cwd=tmp_path,
            env=integration_env,
        )
        out = " ".join((validate.stdout + validate.stderr).split())
        assert validate.returncode == 0, out
        assert "Validation PASSED" in out
        assert "EXTRA VARIABLES" not in out

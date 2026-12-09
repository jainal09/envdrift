"""``validate --ci`` runs a schema's model checks on a file whose secret dotenvx encrypted.

The constraint pass leaves an encrypted value out, since its plaintext is unknown. For a
required field pydantic then reported the value missing, and that stopped the model's
``mode="after"`` validators: ``PORT=0`` passed ``validate --ci`` although the app refuses it
at startup (#1034). An optional field was judged by its default instead, so a validator
that requires the value failed a file whose value is only encrypted, saying the key it sets
is required (#1032). A check of the encrypted value itself cannot be judged without its
plaintext: it fails the file, saying so. Every test encrypts with the real, pinned dotenvx
and runs the real CLI.
"""

from __future__ import annotations

import shutil
import sys
import textwrap
from pathlib import Path

import pytest
from tests.integration.dotenvx_cli import Cli

from envdrift.core.parser import EnvParser

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
]

# Built by concatenation so push protection never sees a whole secret literal.
_API_KEY = "sk_" + "live_" + "a1b2c3d4e5f6g7h8"

_REQUIRED_KEY_SCHEMA = """\
from pydantic import model_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    API_KEY: str
    PORT: int = 8080

    @model_validator(mode="after")
    def port_positive(self):
        if self.PORT <= 0:
            raise ValueError("PORT must be positive")
        return self
"""


@pytest.fixture
def cli(tmp_path: Path, envdrift_cmd: list[str], integration_pythonpath: str) -> Cli:
    work = tmp_path / "work"
    work.mkdir()
    return Cli(work, envdrift_cmd, integration_pythonpath)


_OPTIONAL_KEY_SCHEMA = """\
from pydantic import model_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    API_KEY: str = ""
    MIN: int = 0
    MAX: int = 10

    @model_validator(mode="after")
    def checks(self):
        if self.MIN > self.MAX:
            raise ValueError("MIN must not exceed MAX")
        if not self.API_KEY:
            raise ValueError("API_KEY is required")
        return self
"""


def _encrypt_only_the_key(
    cli: Cli, schema: str, plaintext: dict[str, str], key: str = _API_KEY
) -> None:
    """Write the schema and a .env, then encrypt API_KEY alone with dotenvx."""
    (cli.cwd / "settings_e2e.py").write_text(textwrap.dedent(schema), encoding="utf-8")
    lines = [f"API_KEY={key}", *(f"{name}={value}" for name, value in plaintext.items())]
    (cli.cwd / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    encrypted = cli.dotenvx("encrypt", "-f", ".env", "-k", "API_KEY")
    assert encrypted.returncode == 0, encrypted.stdout + encrypted.stderr
    text = (cli.cwd / ".env").read_text(encoding="utf-8")
    variables = EnvParser().parse_string(text).variables
    assert variables["API_KEY"].is_encrypted and (not key or key not in text), text
    for name, value in plaintext.items():
        assert variables[name].value == value and not variables[name].is_encrypted, text


@pytest.mark.parametrize(("port", "exit_code"), [("0", 1), ("8080", 0)])
def test_validate_ci_runs_the_model_validator_beside_an_encrypted_required_key(
    cli: Cli, port: str, exit_code: int
) -> None:
    _encrypt_only_the_key(cli, _REQUIRED_KEY_SCHEMA, {"PORT": port})

    code, output = cli.run(
        "validate", ".env", "--schema", "settings_e2e:Settings", "--no-check-encryption", "--ci"
    )

    assert code == exit_code, output
    if exit_code:
        assert "Model validation: Value error, PORT must be positive" in output, output
    else:
        assert "Validation PASSED" in output, output


_FACTORY_SCHEMA = """\
from pydantic import Field
from pydantic_settings import BaseSettings


def no_source():
    raise RuntimeError("no default source")


class Settings(BaseSettings):
    ED1098_VALUE: {annotation} = Field(default_factory=no_source)
"""


@pytest.mark.parametrize(
    "value", [("str", "set-by-hand"), ("list[str]", '["set-by-hand"]')], ids=["plain", "complex"]
)
@pytest.mark.parametrize("outcome", [(True, 0), (False, 1)], ids=["encrypted", "unset"])
def test_validate_ci_fails_on_a_default_factory_only_where_the_app_calls_it(
    cli: Cli, value: tuple[str, str], outcome: tuple[bool, int]
) -> None:
    """A raising ``default_factory`` fails the file the app calls it for, and no other.

    The app calls it for a file that leaves its field unset, and does not start: validate
    built no model for a plain ``str`` field, and passed the file. For an encrypted value
    the app reads the plaintext and never calls the factory, but validate left the value
    out of the model it built, so the factory ran there and failed a file the app loads
    (#1098 review). The app runs under ``dotenvx run``, which gives it the plaintext.
    """
    annotation, plaintext = value
    encrypted, exit_code = outcome
    schema = _FACTORY_SCHEMA.format(annotation=annotation)
    (cli.cwd / "settings_e2e.py").write_text(schema, encoding="utf-8")
    env_file = cli.cwd / ".env"
    env_file.write_text(f"ED1098_VALUE={plaintext}\n" if encrypted else "", encoding="utf-8")
    if encrypted:
        encrypting = cli.dotenvx("encrypt", "-f", ".env", "-k", "ED1098_VALUE")
        assert encrypting.returncode == 0, encrypting.stdout + encrypting.stderr
        assert EnvParser().parse(env_file).variables["ED1098_VALUE"].is_encrypted
    # pydantic-settings matches names case-insensitively: an inherited ed1098_value would
    # give the field a value on any OS, so every case variant goes.
    for name in [name for name in cli.env if name.upper() == "ED1098_VALUE"]:
        del cli.env[name]
    start = "from settings_e2e import Settings; Settings()"
    app = cli.dotenvx("run", "-f", ".env", "--", sys.executable, "-c", start)
    assert app.returncode == exit_code, app.stdout + app.stderr

    code, output = cli.run(
        "validate", ".env", "--schema", "settings_e2e:Settings", "--no-check-encryption", "--ci"
    )

    assert code == exit_code, output
    assert ("Validation PASSED" in output) is (exit_code == 0), output
    assert "no default source" not in output, output


@pytest.mark.parametrize(
    ("bounds", "error"),
    [(("1", "5"), "read the encrypted API_KEY"), (("5", "1"), "MIN must not exceed MAX")],
)
def test_validate_ci_does_not_judge_an_encrypted_key_by_its_default(
    cli: Cli, bounds: tuple[str, str], error: str
) -> None:
    """The validator required API_KEY and saw its default ``""`` (#1032).

    validate failed the file, saying the key it sets is required. Whether the encrypted key
    is set is a read of a value envdrift cannot decrypt, so the error says that instead. A
    real error about the plaintext MIN and MAX, checked first, is still the one reported.
    """
    _encrypt_only_the_key(cli, _OPTIONAL_KEY_SCHEMA, {"MIN": bounds[0], "MAX": bounds[1]})

    code, output = cli.run(
        "validate", ".env", "--schema", "settings_e2e:Settings", "--no-check-encryption", "--ci"
    )

    assert code == 1, output
    assert "API_KEY is required" not in output, output
    assert error in " ".join(output.split()), output


def test_validate_ci_does_not_count_an_encrypted_empty_key_as_set(cli: Cli) -> None:
    """dotenvx encrypts an empty ``API_KEY=`` too, and the app then reads ``""``.

    A check that the key is set must not pass it: whether an encrypted value is set is a
    read of it, and the file fails, saying so.
    """
    _encrypt_only_the_key(cli, _OPTIONAL_KEY_SCHEMA, {"MIN": "1", "MAX": "5"}, key="")

    code, output = cli.run(
        "validate", ".env", "--schema", "settings_e2e:Settings", "--no-check-encryption", "--ci"
    )

    assert code == 1, output
    assert "read the encrypted API_KEY" in " ".join(output.split()), output

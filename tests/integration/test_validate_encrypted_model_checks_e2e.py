"""``validate --ci`` runs a schema's model checks on a file whose secret dotenvx encrypted.

The constraint pass leaves an encrypted value out, since its plaintext is unknown. For a
required field pydantic then reported the value missing, and that stopped the model's
``mode="after"`` validators: ``PORT=0`` passed ``validate --ci`` although the app refuses it
at startup (#1034). Every test encrypts with the real, pinned dotenvx and runs the real CLI.
"""

from __future__ import annotations

import shutil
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


def _encrypt_only_the_key(cli: Cli, schema: str, port: str) -> None:
    (cli.cwd / "settings_e2e.py").write_text(textwrap.dedent(schema), encoding="utf-8")
    (cli.cwd / ".env").write_text(f"API_KEY={_API_KEY}\nPORT={port}\n", encoding="utf-8")
    encrypted = cli.dotenvx("encrypt", "-f", ".env", "-k", "API_KEY")
    assert encrypted.returncode == 0, encrypted.stdout + encrypted.stderr
    text = (cli.cwd / ".env").read_text(encoding="utf-8")
    variables = EnvParser().parse_string(text).variables
    assert _API_KEY not in text and variables["API_KEY"].is_encrypted, text
    assert variables["PORT"].value == port and not variables["PORT"].is_encrypted, text


@pytest.mark.parametrize(("port", "exit_code"), [("0", 1), ("8080", 0)])
def test_validate_ci_runs_the_model_validator_beside_an_encrypted_required_key(
    cli: Cli, port: str, exit_code: int
) -> None:
    _encrypt_only_the_key(cli, _REQUIRED_KEY_SCHEMA, port)

    code, output = cli.run(
        "validate", ".env", "--schema", "settings_e2e:Settings", "--no-check-encryption", "--ci"
    )

    assert code == exit_code, output
    if exit_code:
        assert "Model validation: Value error, PORT must be positive" in output, output
    else:
        assert "Validation PASSED" in output, output

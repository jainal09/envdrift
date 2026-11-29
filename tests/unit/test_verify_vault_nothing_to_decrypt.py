"""``decrypt --verify-vault`` passes only when the vault key decrypted a real ciphertext (#1023).

A file with no encrypted value gave dotenvx nothing to decrypt, and the check printed
"keys are in sync" for any vault value at all. The CLI and envdrift's dotenvx wrapper
run for real; the vault and the dotenvx binary are stand-ins. The integration twin is
``tests/integration/test_verify_nothing_to_decrypt.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.vault.base import SecretValue
from tests.helpers import DOTENVX_KEY_PAIRS, DotenvxStandIn

runner = CliRunner()

PRODUCTION = "DOTENV_PRIVATE_KEY_PRODUCTION"


class _Vault:
    def __init__(self, value: str) -> None:
        self.value = value

    def ensure_authenticated(self) -> None:
        return None

    def get_secret(self, name: str) -> SecretValue:
        return SecretValue(name=name, value=self.value)


def _verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, vault_value: str):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env.production").write_text(content, encoding="utf-8")
    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_a, **_k: _Vault(vault_value))
    dotenvx = DotenvxStandIn().install(monkeypatch)
    result = runner.invoke(
        app,
        ["decrypt", ".env.production", "--verify-vault", "-p", "aws", "--secret", "app-key"],
        env={"COLUMNS": "250"},
    )
    return result, " ".join(result.output.split()), dotenvx


@pytest.mark.parametrize(
    "header",
    [False, True],
    ids=["plaintext", "decrypted-dotenvx-file"],
)
@pytest.mark.parametrize(
    "vault_value", [f"{PRODUCTION}=not-a-real-key", "b" * 64], ids=["not-a-key", "another-key"]
)
def test_verify_vault_fails_a_file_with_no_encrypted_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: bool, vault_value: str
) -> None:
    """Nothing was decrypted, so no key was tested: exit 1, and say why."""
    _, public = DOTENVX_KEY_PAIRS[0]
    lines = [f'DOTENV_PUBLIC_KEY_PRODUCTION="{public}"'] if header else []
    content = "\n".join([*lines, "API_TOKEN=value", ""])

    result, out, dotenvx = _verify(tmp_path, monkeypatch, content, vault_value)

    assert result.exit_code == 1, result.output
    assert "keys are in sync" not in out
    assert ".env.production holds no encrypted value" in out
    assert "the vault key could not be verified" in out
    assert dotenvx.runs == []
    assert (tmp_path / ".env.production").read_text(encoding="utf-8") == content


def test_verify_vault_still_passes_a_file_the_vault_key_decrypts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: a real ciphertext is handed to dotenvx with the vault key, and passes."""
    _, public = DOTENVX_KEY_PAIRS[0]
    content = f'DOTENV_PUBLIC_KEY_PRODUCTION="{public}"\nAPI_TOKEN="encrypted:QUJD"\n'

    result, out, dotenvx = _verify(tmp_path, monkeypatch, content, f"{PRODUCTION}={'b' * 64}")

    assert result.exit_code == 0, result.output
    assert "keys are in sync" in out
    (run,) = dotenvx.runs
    assert run.env[PRODUCTION] == "b" * 64
    assert run.keys is None

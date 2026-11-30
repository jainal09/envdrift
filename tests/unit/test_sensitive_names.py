"""A name that is, or ends in, a sensitive word is sensitive in every check (#970).

The name patterns needed an underscore before the word, so ``PASSWORD``, ``SECRET`` and
``TOKEN`` passed while ``DB_PASSWORD`` did not, and there was no pattern for a PIN, a
passcode or a passphrase. ``encrypt --check`` then let such a plaintext value through,
``init`` wrote its value into the generated module as a default, and ``validate`` never
warned about it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.encryption import EncryptionDetector
from envdrift.core.validator import Validator

runner = CliRunner()

# Bare words, and the words at the end of a longer name, in any case. Every word is here,
# bare and after an underscore: the words share one pattern.
SENSITIVE_NAMES = [
    "PASSWORD",
    "SECRET",
    "TOKEN",
    "PIN",
    "PASSCODE",
    "PASSPHRASE",
    "KEY",
    "PASS",
    "DSN",
    "CREDENTIAL",
    "ATM_PIN",
    "DOOR_PASSCODE",
    "WIFI_PASSPHRASE",
    "API_KEY",
    "DB_PASS",
    "STRIPE_SECRET",
    "GITHUB_TOKEN",
    "SENTRY_DSN",
    "GCP_CREDENTIALS_FILE",
    "password",
    "Db_Password",
]
# The word inside a longer word is not the word.
PLAIN_NAMES = [
    "PASSWORDLESS",
    "SECRETARY",
    "TOKENIZER",
    "SPIN",
    "PINNED",
    "MONKEY",
    "PASSPORT",
    "DSNS",
    "TOKEN_COUNT",
    "HOST",
    "PORT",
]


def _flat(text: str) -> str:
    """Whitespace collapsed, so Rich's soft wrap cannot split a phrase."""
    return " ".join(text.split())


@pytest.mark.parametrize("name", SENSITIVE_NAMES)
def test_a_sensitive_word_or_name_ending_in_one_is_sensitive(name: str) -> None:
    assert EncryptionDetector().is_name_sensitive(name) is True
    assert Validator().is_name_suspicious(name) is True


@pytest.mark.parametrize("name", PLAIN_NAMES)
def test_a_sensitive_word_inside_another_word_is_not_sensitive(name: str) -> None:
    assert EncryptionDetector().is_name_sensitive(name) is False
    assert Validator().is_name_suspicious(name) is False


def test_encrypt_check_and_validate_share_one_list() -> None:
    """Two lists drifted apart: validate's had no ``PRIVATE_*`` pattern."""
    assert Validator.SENSITIVE_VAR_PATTERNS is EncryptionDetector.SENSITIVE_NAME_PATTERNS
    assert Validator().is_name_suspicious("PRIVATE_SIGNING_MATERIAL") is True


@pytest.mark.parametrize("name", ["PASSWORD", "ATM_PIN", "PASSCODE", "PASSPHRASE"])
def test_encrypt_check_blocks_a_plaintext_value_under_a_bare_sensitive_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """The value looks like no secret, so only the name can flag it: the gate exited 0."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"{name}=84721956\n", encoding="utf-8")

    result = runner.invoke(app, ["encrypt", ".env", "--check"])

    assert result.exit_code == 1, result.output
    assert f"'{name}' has a name suggesting sensitive data" in _flat(result.output)


def test_validate_warns_about_a_bare_sensitive_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "names_970.py").write_text(
        "from pydantic_settings import BaseSettings\n\n\n"
        "class Settings(BaseSettings):\n"
        "    PASSWORD: str\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("PASSWORD=plainvalue\n", encoding="utf-8")

    result = runner.invoke(app, ["validate", ".env", "--schema", "names_970:Settings"])

    assert result.exit_code == 0, result.output
    assert "'PASSWORD' has a name suggesting sensitive data" in _flat(result.output)


@pytest.mark.parametrize("name", ["PASSWORD", "ATM_PIN", "PASSCODE", "PASSPHRASE", "TOKEN"])
def test_init_marks_a_bare_sensitive_name_and_writes_no_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """``PASSWORD=84721956`` gave ``PASSWORD: int = 84721956`` in settings.py."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(f"{name}=84721956\n", encoding="utf-8")

    result = runner.invoke(app, ["init", ".env", "--output", "settings.py"])

    assert result.exit_code == 0, result.output
    source = (tmp_path / "settings.py").read_text(encoding="utf-8")
    assert "84721956" not in source
    assert f'{name}: int = Field(json_schema_extra={{"sensitive": True}})' in source

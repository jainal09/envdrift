"""Values the real dotenvx leaves plaintext are refused up front and named (#1050, #1051).

dotenvx 2.38.2 skips a line whose name it cannot read, such as ``CAFÉ=x`` or ``MY KEY=x``,
and leaves a ``KEY: value`` line as written. ``envdrift encrypt`` failed after dotenvx ran,
with a message that blamed the key, and ``encrypt --check`` passed a file holding a
plaintext ``KEY: value`` secret. The colon form's encrypt, push and lock paths are in
tests/integration/test_dotenvx_plain_keys_e2e.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        shutil.which("dotenvx") is None,
        reason="dotenvx binary not installed (required to see which values it encrypts)",
    ),
]

# Built by concatenation so push protection never sees a whole secret literal.
_API_KEY = "abc" + "123"
_STRIPE_LIVE = "sk_" + "live_" + "0" * 24
_UNREADABLE = ["CAFÉ", "MY KEY"]

_PARTIAL_CONFIG = """\
[partial_encryption]
enabled = true

[[partial_encryption.environments]]
name = "production"
clear_file = ".env.production.clear"
secret_file = ".env.production.secret"
combined_file = ".env.production"
"""


def _run_envdrift(
    args: list[str], *, cwd: Path, integration_pythonpath: str, envdrift_cmd: list[str]
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = integration_pythonpath
    return subprocess.run(
        [*envdrift_cmd, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=120
    )


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    """stdout+stderr with whitespace collapsed, so wrapping cannot split a phrase."""
    return " ".join((result.stdout + result.stderr).split())


def _dotenvx(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["dotenvx", *args], cwd=cwd, capture_output=True, text=True, check=True, timeout=120
    )


@pytest.mark.parametrize("name", _UNREADABLE)
def test_dotenvx_skips_a_name_it_cannot_read(tmp_path: Path, name: str) -> None:
    """The premise: dotenvx neither encrypts nor loads such a line."""
    env_file = tmp_path / ".env"
    env_file.write_text(f"API_KEY={_API_KEY}\n{name}=secretvalue1\n", encoding="utf-8")

    _dotenvx("encrypt", "-f", ".env", "-fk", ".env.keys", cwd=tmp_path)
    loaded = _dotenvx("get", "-f", ".env", "-fk", ".env.keys", cwd=tmp_path)

    text = env_file.read_text(encoding="utf-8")
    assert "API_KEY=encrypted:" in text and f"{name}=secretvalue1\n" in text
    assert name not in loaded.stdout


@pytest.mark.parametrize("name", _UNREADABLE)
def test_encrypt_refuses_it_and_names_it(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], name: str
) -> None:
    env_file = git_repo / ".env"
    content = f"API_KEY={_API_KEY}\n{name}=secretvalue1\n"
    env_file.write_text(content, encoding="utf-8")

    result = _run_envdrift(
        ["encrypt", ".env"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    output = _flat(result)
    assert result.returncode == 1, output
    assert f"dotenvx cannot read the name '{name}', so it skips that line" in output
    assert "Rename it with ASCII letters, digits and underscores" in output
    assert "the encryption key was missing" not in output
    assert env_file.read_text(encoding="utf-8") == content
    assert not (git_repo / ".env.keys").exists()


def test_push_refuses_it(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str]
) -> None:
    (git_repo / "envdrift.toml").write_text(_PARTIAL_CONFIG, encoding="utf-8")
    (git_repo / ".env.production.clear").write_text("APP=shop\n", encoding="utf-8")
    secret = git_repo / ".env.production.secret"
    content = f"API_KEY={_API_KEY}\nCAFÉ=secretvalue1\n"
    secret.write_text(content, encoding="utf-8")

    push = _run_envdrift(
        ["push"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    output = _flat(push)
    assert push.returncode == 1, output
    assert "dotenvx cannot read the name 'CAFÉ'" in output
    assert "Push complete" not in output
    assert secret.read_text(encoding="utf-8") == content


def test_encrypt_check_fails_on_a_colon_assignment_beside_ciphertext(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str]
) -> None:
    """A file dotenvx encrypted, with a secret it left as ``KEY: value``, is not encrypted."""
    env_file = git_repo / ".env"
    env_file.write_text(f"API_KEY={_API_KEY}\nSTRIPE_KEY: {_STRIPE_LIVE}\n", encoding="utf-8")
    _dotenvx("encrypt", "-f", ".env", "-fk", ".env.keys", cwd=git_repo)
    assert f"STRIPE_KEY: {_STRIPE_LIVE}\n" in env_file.read_text(encoding="utf-8")

    check = _run_envdrift(
        ["encrypt", "--check", ".env"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    output = _flat(check)
    assert check.returncode == 1, output
    assert "PLAINTEXT SECRETS DETECTED" in output
    assert "'STRIPE_KEY' is written as `STRIPE_KEY: value`" in output
    assert "File is fully encrypted" not in output


# dotenvx reads past a UTF-8 byte order mark, and skips a colon line under a name it cannot read.
_MORE_LEFT_PLAINTEXT = [
    ("\ufeffDB_PASSWORD: secretvalue1\nAPI_KEY=" + _API_KEY + "\n", "DB_PASSWORD"),
    ("API_KEY=" + _API_KEY + "\nCAFÉ: secretvalue1\n", "CAFÉ"),
]


@pytest.mark.parametrize(
    ("content", "name"), _MORE_LEFT_PLAINTEXT, ids=["bom-colon", "unreadable-colon"]
)
def test_dotenvx_leaves_these_values_plaintext(tmp_path: Path, content: str, name: str) -> None:
    """The premise: dotenvx encrypts API_KEY and leaves the other value as written."""
    env_file = tmp_path / ".env"
    env_file.write_text(content, encoding="utf-8")

    _dotenvx("encrypt", "-f", ".env", "-fk", ".env.keys", cwd=tmp_path)

    text = env_file.read_text(encoding="utf-8")
    assert "API_KEY=encrypted:" in text
    assert f"{name}: secretvalue1" in text


@pytest.mark.parametrize(
    ("content", "name"), _MORE_LEFT_PLAINTEXT, ids=["bom-colon", "unreadable-colon"]
)
def test_encrypt_refuses_these_before_dotenvx_runs(
    git_repo: Path,
    integration_pythonpath: str,
    envdrift_cmd: list[str],
    content: str,
    name: str,
) -> None:
    """encrypt printed [OK] Encrypted with the value left plaintext (exit 0)."""
    env_file = git_repo / ".env"
    env_file.write_text(content, encoding="utf-8")

    result = _run_envdrift(
        ["encrypt", ".env"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    output = _flat(result)
    assert result.returncode == 1, output
    assert "Refusing to encrypt .env: dotenvx" in output
    assert name in output
    assert env_file.read_text(encoding="utf-8") == content
    assert not (git_repo / ".env.keys").exists()

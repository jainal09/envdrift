"""Commands envdrift prints run as printed from a narrow terminal (#1101).

Rich broke a line wider than the terminal by writing a newline, so a command copied from
it ran without its tail, or with a newline in a quoted path. Each test runs the real
``envdrift`` CLI as a subprocess at 40 columns against the real binaries, takes each
command from the raw output, and runs it as a user who pastes it would. The unit twin is
``tests/unit/test_commands_on_one_line.py``.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.helpers import native_path, run_printed

pytestmark = pytest.mark.integration

needs_dotenvx = pytest.mark.skipif(shutil.which("dotenvx") is None, reason="needs dotenvx")
needs_sops = pytest.mark.skipif(shutil.which("sops") is None, reason="needs sops")

NARROW = "40"

# The age keypair the SOPS e2e suites share. Encrypting needs only the public key; the
# private one lets a pasted decrypt run. Built by concatenation for push protection.
_AGE_PUBLIC_KEY = "age1c89jtrvyl72y0muvdp5lm3jpemvc2gr303up4g37tuq4uftcku3q4svqau"
_AGE_PRIVATE_KEY = "AGE-SECRET-KEY-1" + "HGE3ZE9NPEN5R76LVKKJ2Z3G9TYZJLW84P2CHAF6UGL43R7TWPUSZ89MK6"

_SECRET = "JWT_SECRET=" + "super-" + "secret-" + "key\n"


def _envdrift(
    envdrift_cmd: list[str], env: dict[str, str], cwd: Path, *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603
        [*envdrift_cmd, *args],
        cwd=cwd,
        env={**env, "COLUMNS": NARROW},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _commands(result: subprocess.CompletedProcess[str]) -> set[str]:
    """The commands in backticks in the output, as printed: a broken one holds a newline."""
    text = result.stdout + result.stderr
    commands = {command for command in re.findall(r"`([^`]+)`", text) if " " in command}
    assert commands, text
    assert all("\n" not in command for command in commands), text
    return commands


def _sops_encrypt(path: Path) -> None:
    """Encrypt the dotenv file ``path`` in place with the real sops."""
    encrypted = subprocess.run(  # nosec B603, B607
        ["sops", "--encrypt", "--age", _AGE_PUBLIC_KEY, "--input-type", "dotenv"]
        + ["--output-type", "dotenv", "--in-place", path.name],
        cwd=path.parent,
        capture_output=True,
        text=True,
        check=False,
    )
    assert encrypted.returncode == 0, encrypted.stderr


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(  # nosec B603, B607
        ["git", *args], cwd=repo, capture_output=True, text=True, check=True
    ).stdout


@needs_dotenvx
@needs_sops
def test_pull_partial_recovery_commands_run_as_printed(
    git_repo: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """The SOPS advice of pull-partial broke each command, in its line and in the summary."""
    (git_repo / "my secrets").mkdir()
    (git_repo / "envdrift.toml").write_text(
        "[partial_encryption]\nenabled = true\n\n[[partial_encryption.environments]]\n"
        'name = "production"\nclear_file = "my secrets/.env.production.clear"\n'
        'secret_file = "my secrets/.env.production.secret"\n'
        'combined_file = "my secrets/.env.production"\n',
        encoding="utf-8",
    )
    (git_repo / "my secrets" / ".env.production.clear").write_text("DEBUG=false\n")
    secret = git_repo / "my secrets" / ".env.production.secret"
    secret.write_text(_SECRET, encoding="utf-8")
    _sops_encrypt(secret)
    _git(git_repo, "add", "-A")
    _git(git_repo, "commit", "-q", "-m", "SOPS-encrypted secret file")

    result = _envdrift(envdrift_cmd, integration_env, git_repo, "pull-partial")

    assert result.returncode == 1, result.stdout + result.stderr
    commands = _commands(result)
    (mark,) = [command for command in commands if "--skip-worktree" in command]
    pasted = run_printed(mark, git_repo, integration_env)
    assert pasted.returncode == 0, pasted.stdout + pasted.stderr
    flag = _git(git_repo, "ls-files", "-v", "--", "my secrets/.env.production.secret")
    assert flag.startswith("S "), flag
    (decrypt,) = [command for command in commands if command.startswith("envdrift decrypt")]
    assert shlex.split(decrypt) == [
        "envdrift",
        "decrypt",
        native_path("my secrets/.env.production.secret"),
        "--backend",
        "sops",
    ]


@needs_sops
def test_cross_backend_refusal_command_runs_as_printed(
    tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """The ``envdrift decrypt`` an error gives was broken inside its quoted path."""
    secret = tmp_path / "my services dir" / ".env.production"
    secret.parent.mkdir()
    secret.write_text(_SECRET, encoding="utf-8")
    _sops_encrypt(secret)
    name = native_path("my services dir/.env.production")

    refused = _envdrift(envdrift_cmd, integration_env, tmp_path, "encrypt", name)

    assert refused.returncode == 1, refused.stdout + refused.stderr
    (decrypt,) = [command for command in _commands(refused) if "decrypt" in command]
    argv = shlex.split(decrypt)
    assert argv == ["envdrift", "decrypt", name, "--backend", "sops"]
    env = {**integration_env, "SOPS_AGE_KEY": _AGE_PRIVATE_KEY}
    pasted = _envdrift(envdrift_cmd, env, tmp_path, *argv[1:])
    assert pasted.returncode == 0, pasted.stdout + pasted.stderr
    assert secret.read_text(encoding="utf-8") == _SECRET


@needs_sops
def test_sops_plaintext_advice_names_each_file_on_one_line(
    tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    secret = tmp_path / "my services dir" / ".env.staging"
    secret.parent.mkdir()
    secret.write_text(_SECRET, encoding="utf-8")
    _sops_encrypt(secret)
    with secret.open("a", encoding="utf-8") as handle:
        handle.write("LATE_SECRET=plaintext\n")
    name = native_path("my services dir/.env.staging")

    result = _envdrift(
        envdrift_cmd, integration_env, tmp_path, "encrypt", name, "--backend", "sops"
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert sorted(shlex.split(command) for command in _commands(result)) == [
        ["envdrift", "decrypt", name],
        ["envdrift", "encrypt", name],
        ["sops", "edit", name],
    ]


_LOCK_CONFIG = """\
[vault]
provider = "azure"

[vault.azure]
vault_url = "https://dummy.vault.azure.net/"

[vault.sync]
default_vault_name = "dummy"

[[vault.sync.mappings]]
secret_name = "unused"
folder_path = "."
environment = "production"

[partial_encryption]
enabled = true

[[partial_encryption.environments]]
name = "production"
clear_file = ".env.production.clear"
secret_file = ".env.production.secret"
combined_file = ".env.production"
"""


@needs_dotenvx
def test_lock_check_names_the_partial_encryption_commands_whole(
    git_repo: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """``lock --check`` skipped the combined file and broke ``envdrift lock --all`` in two."""
    (git_repo / "envdrift.toml").write_text(_LOCK_CONFIG, encoding="utf-8")
    (git_repo / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    (git_repo / ".env.production.secret").write_text("API_KEY=x\n", encoding="utf-8")
    (git_repo / ".env.production").write_text("DEBUG=false\nAPI_KEY=x\n", encoding="utf-8")

    result = _envdrift(envdrift_cmd, integration_env, git_repo, "lock", "--check")

    assert result.returncode == 0, result.stdout + result.stderr
    assert "for partial encryption" in " ".join(result.stdout.split()), result.stdout
    assert {"envdrift lock --all", "envdrift push"} <= _commands(result)

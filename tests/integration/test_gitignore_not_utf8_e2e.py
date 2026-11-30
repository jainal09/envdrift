"""``encrypt`` gitignores the key file even when ``.gitignore`` is not UTF-8 (#1030).

git reads a ``.gitignore`` with a Latin-1 comment without complaint. envdrift read it
as UTF-8, so after dotenvx had written the private key to ``.env.keys``, ``encrypt``
crashed with a ``UnicodeDecodeError`` and left the key file stageable. ``push``,
``pull-partial`` and ``pull --merge`` crashed the same way. The tests run the real
``envdrift`` CLI, the real dotenvx binary and real git, and ask git whether it ignores
the key.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
]

_LATIN1_GITIGNORE = b"# caf\xe9\n*.log\n"


def _run(
    args: list[str], cwd: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*envdrift_cmd, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=120
    )


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


def _ignored(repo: Path, path: str) -> bool:
    return (
        subprocess.run(["git", "check-ignore", "-q", path], cwd=repo, check=False).returncode == 0
    )


def test_encrypt_ignores_the_key_file_when_gitignore_is_not_utf8(
    git_repo: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    (git_repo / ".gitignore").write_bytes(_LATIN1_GITIGNORE)
    (git_repo / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")

    result = _run(["encrypt", ".env.production"], git_repo, integration_env, envdrift_cmd)

    output = _flat(result)
    assert result.returncode == 0, output
    assert "UnicodeDecodeError" not in output, output
    assert (git_repo / ".env.keys").is_file(), output
    assert _ignored(git_repo, ".env.keys"), (git_repo / ".gitignore").read_bytes()
    # The user's bytes are kept as they were; the entry follows them.
    assert (git_repo / ".gitignore").read_bytes() == _LATIN1_GITIGNORE + b".env.keys\n"


# pull needs a [vault.sync] section; --skip-sync never contacts this dummy vault.
_VAULT_SYNC = (
    '[vault]\nprovider = "azure"\n\n'
    '[vault.azure]\nvault_url = "https://dummy.vault.azure.net/"\n\n'
    '[vault.sync]\ndefault_vault_name = "dummy"\n\n'
    "[[vault.sync.mappings]]\n"
    'secret_name = "unused"\nfolder_path = "."\nenvironment = "production"\n\n'
)


@pytest.mark.parametrize(
    "args",
    [["push"], ["pull-partial"], ["pull", "--skip-sync", "--merge"]],
    ids=["push", "pull-partial", "pull-merge"],
)
def test_partial_commands_ignore_their_files_when_gitignore_is_not_utf8(
    git_repo: Path, integration_env: dict[str, str], envdrift_cmd: list[str], args: list[str]
) -> None:
    """The same .gitignore crashed push, pull-partial and pull --merge before any work."""
    (git_repo / ".gitignore").write_bytes(_LATIN1_GITIGNORE)
    (git_repo / "config").mkdir()
    (git_repo / "config" / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    (git_repo / "config" / ".env.production.secret").write_text(
        "JWT_SECRET=" + "super-" + "secret\n", encoding="utf-8"
    )
    (git_repo / "envdrift.toml").write_text(
        (_VAULT_SYNC if args[0] == "pull" else "") + "[partial_encryption]\nenabled = true\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\n'
        'clear_file = "config/.env.production.clear"\n'
        'secret_file = "config/.env.production.secret"\n'
        'combined_file = "config/.env.production"\n',
        encoding="utf-8",
    )
    if args[0] == "pull":
        (git_repo / ".env.production").write_text("DEBUG=false\n", encoding="utf-8")

    result = _run(args, git_repo, integration_env, envdrift_cmd)

    output = _flat(result)
    assert result.returncode == 0, output
    assert "UnicodeDecodeError" not in output, output
    assert _ignored(git_repo, "config/.env.keys")
    assert _ignored(git_repo, "config/.env.production")
    assert (git_repo / ".gitignore").read_bytes().startswith(_LATIN1_GITIGNORE)


def test_encrypt_fails_closed_naming_the_key_when_gitignore_cannot_be_written(
    git_repo: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """The key is on disk by then: a traceback named neither it nor the risk."""
    (git_repo / ".gitignore").mkdir()
    (git_repo / ".env.production").write_text("API_TOKEN=value\n", encoding="utf-8")

    result = _run(["encrypt", ".env.production"], git_repo, integration_env, envdrift_cmd)

    output = _flat(result)
    assert result.returncode == 1, output
    assert "Traceback" not in output, output
    assert "Could not add .env.keys to .gitignore (" in output, output
    assert "so `git add .` would stage the private key it holds" in output, output

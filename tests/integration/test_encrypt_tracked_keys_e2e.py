"""``encrypt`` does not leave a private key that git would stage without a word (#1057).

After an encryption, envdrift adds ``.env.keys`` to ``.gitignore``. That entry has no
effect on a file git already tracks, nor on one that a later ``!`` rule re-includes.
When ``.env.keys`` had been committed, encrypt wrote the new private key into it, said
``[OK]`` with exit 0, and ``git add .`` or ``git commit -a`` staged the key. Now it exits
1 and names the file, with the ``git rm --cached`` that untracks it.

The tests run the real ``envdrift`` CLI, the real dotenvx binary and real git.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
]


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


def _git(repo: Path, env: dict[str, str], *args: str) -> str:
    result = _run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        + list(args),
        repo,
        env,
    )
    assert result.returncode == 0, _flat(result)
    return result.stdout


@pytest.fixture
def env(integration_env: dict[str, str]) -> dict[str, str]:
    return {**integration_env, "COLUMNS": "1000"}  # no command is folded mid-word


def test_encrypt_fails_closed_on_a_tracked_keys_file(
    git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """The issue's case: the advice it prints untracks the key, and git then ignores it."""
    (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")
    (git_repo / ".env.keys").write_text("DOTENV_PRIVATE_KEY_T=" + "old\n", encoding="utf-8")
    _git(git_repo, env, "add", ".env.keys")
    _git(git_repo, env, "commit", "-q", "-m", "keys")

    result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    assert "git tracks .env.keys, which holds the private key" in out, out
    assert "encrypted:" in (git_repo / "t.env").read_text(encoding="utf-8")
    untrack = re.search(r"Run `(git rm --cached -- [^`]+)`, commit that", out)
    assert untrack, out
    _git(git_repo, env, *shlex.split(untrack.group(1))[1:])
    assert ".env.keys" not in _git(git_repo, env, "add", "--dry-run", "-A")
    ignored = _run(["git", "check-ignore", "-q", ".env.keys"], git_repo, env)
    assert ignored.returncode == 0, _flat(ignored)


def test_encrypt_fails_closed_when_a_rule_re_includes_the_keys_file(
    git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """A deeper ``!.env.keys`` beats the entry envdrift writes at the root."""
    (git_repo / "config").mkdir()
    (git_repo / "config" / ".env.production").write_text(
        "API_KEY=" + "abc-" + "123\n", encoding="utf-8"
    )
    (git_repo / "config" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

    result = _run([*envdrift_cmd, "encrypt", "config/.env.production"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    assert (
        "git does not ignore config/.env.keys, which holds the private key: a rule in your "
        "git ignore files re-includes it" in out
    ), out
    assert "config/.env.keys" in _git(git_repo, env, "add", "--dry-run", "-A")


def test_encrypt_still_succeeds_when_git_ignores_the_new_keys_file(
    git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")

    result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

    assert result.returncode == 0, _flat(result)
    assert ".env.keys" not in _git(git_repo, env, "add", "--dry-run", "-A")

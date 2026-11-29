"""``pull-partial`` in a partial commit's hook does not call the secret file protected (#1031).

After a decrypt, envdrift marks the plaintext secret file skip-worktree. Run from a
``pre-commit`` hook of ``git commit <path>``, git exports the index of that commit, a
temporary ``next-index-<pid>.lock`` it deletes afterwards, and the mark went there. The
pull said the file was marked while ``.git/index`` had no mark, so ``git add .`` staged
the plaintext. It now names the file in its DANGER warning, with the reason.

The test runs the real ``envdrift`` CLI from a real git hook, with the real dotenvx binary.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    # git runs the hook's `envdrift` from PATH.
    pytest.mark.skipif(shutil.which("envdrift") is None, reason="envdrift not on PATH"),
]

# Built by concatenation so push protection never sees a whole secret literal.
_JWT_VALUE = "super-" + "secret-" + "key"
_SECRET = "config/.env.production.secret"


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)


def _git(repo: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    result = _run(["git", "-c", "commit.gpgsign=false", *args], repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    return result


def test_pull_partial_in_a_partial_commits_hook_names_the_file_unprotected(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    env = {**integration_env, "COLUMNS": "1000"}  # no path in the panel is folded
    (git_repo / "config").mkdir()
    (git_repo / "config" / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    (git_repo / _SECRET).write_text(f"JWT_SECRET={_JWT_VALUE}\n", encoding="utf-8")
    (git_repo / "envdrift.toml").write_text(
        "[partial_encryption]\nenabled = true\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\n'
        'clear_file = "config/.env.production.clear"\n'
        f'secret_file = "{_SECRET}"\n'
        'combined_file = "config/.env.production"\n',
        encoding="utf-8",
    )
    push = _run(["envdrift", "push"], git_repo, env)
    assert push.returncode == 0, push.stdout + push.stderr
    (git_repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(git_repo, env, "add", "envdrift.toml", ".gitignore", "a.txt", "config")
    _git(git_repo, env, "commit", "-q", "-m", "encrypted secret")
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\nexec envdrift pull-partial\n", encoding="utf-8")
    hook.chmod(0o755)
    (git_repo / "a.txt").write_text("a\nb\n", encoding="utf-8")

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = " ".join((commit.stdout + commit.stderr).replace("│", " ").split())
    assert commit.returncode == 0, out
    assert f"JWT_SECRET={_JWT_VALUE}" in (git_repo / _SECRET).read_text(encoding="utf-8")
    assert "Decrypted config/.env.production.secret" in out, out
    assert "They are marked skip-worktree" not in out, out
    assert "No Git Protection Applied" in out, out
    assert f"{_SECRET} (marked only in the index of the commit in progress (next-index-" in out, out
    # The mark went with that index: .git/index has none, and git add . stages the file.
    assert _git(git_repo, env, "ls-files", "-v", "--", _SECRET).stdout.split()[0] == "H"
    assert _SECRET in _git(git_repo, env, "add", "--dry-run", "-A").stdout

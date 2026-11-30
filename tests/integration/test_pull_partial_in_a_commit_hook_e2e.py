"""``pull-partial`` in a partial commit's hook does not call the secret file protected (#1031).

After a decrypt, envdrift marks the plaintext secret file skip-worktree. Run from a
``pre-commit`` hook of ``git commit <path>``, git exports the index of that commit, a
temporary ``next-index-<pid>.lock`` it deletes afterwards, and the mark went there. The
pull said the file was marked while ``.git/index`` had no mark, so ``git add .`` staged
the plaintext. It now names the file in its DANGER warning, with the reason. A file that
``.git/index`` marked before the commit is protected all the same: git keeps that mark
whatever becomes of the commit.

The tests run the real ``envdrift`` CLI from a real git hook, with the real dotenvx binary.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from tests.helpers import native_path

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


def _commit_the_encrypted_secret(git_repo: Path, env: dict[str, str]) -> None:
    """Encrypt the secret file with ``envdrift push`` and commit it, then set up a commit.

    Its ``pre-commit`` hook runs ``envdrift pull-partial``, and ``a.txt`` has a change.
    """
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


def test_pull_partial_in_a_partial_commits_hook_names_the_file_unprotected(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    env = {**integration_env, "COLUMNS": "1000"}  # no path in the panel is folded
    _commit_the_encrypted_secret(git_repo, env)

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = " ".join((commit.stdout + commit.stderr).replace("│", " ").split())
    assert commit.returncode == 0, out
    assert f"JWT_SECRET={_JWT_VALUE}" in (git_repo / _SECRET).read_text(encoding="utf-8")
    assert "Decrypted config/.env.production.secret" in out, out
    assert "They are marked skip-worktree" not in out, out
    assert "No Git Protection Applied" in out, out
    # "Decrypted" echoes the configured name; the warning names the path, as this OS writes it.
    shown = native_path(_SECRET)
    assert f"{shown} (marked only in the index of the commit in progress (next-index-" in out, out
    # The mark went with that index: .git/index has none, and git add . stages the file.
    assert _git(git_repo, env, "ls-files", "-v", "--", _SECRET).stdout.split()[0] == "H"
    assert _SECRET in _git(git_repo, env, "add", "--dry-run", "-A").stdout


def test_pull_partial_in_a_commit_a_hook_calls_a_file_marked_before_protected(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """The secret file is marked skip-worktree in ``.git/index`` before ``git commit -a``.

    The index git gives the hook inherits that mark, and the pull took it for one it had
    made there, which git may discard: it named the file in its DANGER warning. git keeps
    the mark of ``.git/index`` whatever becomes of the commit.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in the panel is folded
    _commit_the_encrypted_secret(git_repo, env)
    _git(git_repo, env, "update-index", "--skip-worktree", "--", _SECRET)

    commit = _run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "-a"], git_repo, env)

    out = " ".join((commit.stdout + commit.stderr).replace("│", " ").split())
    assert commit.returncode == 0, out
    assert f"JWT_SECRET={_JWT_VALUE}" in (git_repo / _SECRET).read_text(encoding="utf-8")
    assert "Decrypted config/.env.production.secret" in out, out
    assert "No Git Protection Applied" not in out, out
    assert "They are marked skip-worktree" in out, out
    assert _git(git_repo, env, "ls-files", "-v", "--", _SECRET).stdout.split()[0] == "S"
    assert _SECRET not in _git(git_repo, env, "add", "--dry-run", "-A").stdout


def test_pull_partial_in_a_partial_commits_hook_calls_no_file_protected(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """The secret file is marked skip-worktree in ``.git/index`` before ``git commit <path>``.

    git keeps that mark here, but it tells the hook nothing of the index it keeps, which
    is ``staging`` when ``GIT_INDEX_FILE`` names one, and a ``.git/index.lock`` there may be
    another git's (CodeRabbit, PR #1107). So the pull names the file in its DANGER warning
    rather than call it protected on a mark it cannot check.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in the panel is folded
    _commit_the_encrypted_secret(git_repo, env)
    _git(git_repo, env, "update-index", "--skip-worktree", "--", _SECRET)

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = " ".join((commit.stdout + commit.stderr).replace("│", " ").split())
    assert commit.returncode == 0, out
    assert "Decrypted config/.env.production.secret" in out, out
    assert "No Git Protection Applied" in out, out
    assert "git does not tell a hook which index it keeps, so envdrift cannot check it" in out, out
    assert _git(git_repo, env, "ls-files", "-v", "--", _SECRET).stdout.split()[0] == "S"


@pytest.mark.parametrize("marked_in", [".git/index", "staging"])
def test_pull_partial_in_a_partial_commits_hook_with_an_index_of_the_users_own(
    git_repo: Path,
    integration_env: dict[str, str],
    tmp_path_factory: pytest.TempPathFactory,
    marked_in: str,
) -> None:
    """``git commit <path>`` made with GIT_INDEX_FILE ``staging``, an index of the user's own.

    git gives the hook next-index-<pid>.lock and keeps ``staging``, which the hook is not
    told. The pull took ``.git/index`` for the index git keeps: with a mark there it said
    the file was marked, while ``staging`` had none, and ``git add .`` with it staged the
    plaintext. It cannot tell which index git keeps, so it names the file in its DANGER
    warning, even when ``staging`` has the mark.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in the panel is folded
    _commit_the_encrypted_secret(git_repo, env)
    own = {**env, "GIT_INDEX_FILE": str(tmp_path_factory.mktemp("index") / "staging")}
    _git(git_repo, own, "read-tree", "HEAD")
    marking = own if marked_in == "staging" else env
    _git(git_repo, marking, "update-index", "--skip-worktree", "--", _SECRET)

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, own
    )

    out = " ".join((commit.stdout + commit.stderr).replace("│", " ").split())
    assert commit.returncode == 0, out
    assert f"JWT_SECRET={_JWT_VALUE}" in (git_repo / _SECRET).read_text(encoding="utf-8")
    assert "Decrypted config/.env.production.secret" in out, out
    assert "They are marked skip-worktree" not in out, out
    assert "No Git Protection Applied" in out, out
    shown = native_path(_SECRET)
    assert f"{shown} (marked only in the index of the commit in progress (next-index-" in out, out
    assert (
        "which git may discard: git does not tell a hook which index it keeps, so envdrift "
        "cannot check it)"
    ) in out, out
    flag = _git(git_repo, own, "ls-files", "-v", "--", _SECRET).stdout.split()[0]
    assert flag == ("S" if marked_in == "staging" else "H")
    staged = _git(git_repo, own, "add", "--dry-run", "-A").stdout
    assert (_SECRET in staged) is (flag == "H"), staged

    # The way out the docs give: pull-partial outside the commit, with the GIT_INDEX_FILE
    # the commit used, marks the file in that index, so `git add` with it leaves the file.
    pulled = _run(["envdrift", "pull-partial"], git_repo, own)
    assert pulled.returncode == 0, pulled.stdout + pulled.stderr
    assert _git(git_repo, own, "ls-files", "-t", "--", _SECRET).stdout.split()[0] == "S"
    assert _SECRET not in _git(git_repo, own, "add", "--dry-run", "-A").stdout

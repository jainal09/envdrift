"""pull-partial and push mark a secret file in the repository that tracks it, even in a git hook.

After a decrypt, envdrift marks the plaintext secret file ``git update-index --skip-worktree``,
so that a plain ``git add .`` does not stage it, and runs git in the file's folder (``git -C``),
so that a file in a submodule is marked in the submodule. In a git hook, though, git exports
GIT_INDEX_FILE, GIT_DIR and the like (githooks(5)), and they beat ``-C``. Run from a
superproject's hook, git marked the superproject's file at the same path and exited 0: the pull
called the submodule's plaintext protected while ``git add .`` in the submodule staged it.
Without such a file the mark failed, and the warning called a tracked file untracked, or outside
a git repository. And in a linked worktree's hook, whose GIT_DIR makes git take the folder it
runs in for the top of the work tree, a tracked file in a subdirectory could not be marked.

Everything here runs real git in real repositories, with the variables git exports to a hook
set as git sets them. Only dotenvx's decrypt is a stand-in, in the ``pull-partial`` test.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

import envdrift
from envdrift.cli import app
from envdrift.config import PartialEncryptionEnvironmentConfig
from envdrift.core.partial_encryption import (
    SkipWorktreeKeptError,
    _git_skip_worktree,
    _index_marks,
    push_partial_encryption,
    push_secrets_only,
    unprotected_reason,
)
from tests.helpers import write_hook

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

# The variables the tests export as a git hook gets them. The helper git below never sees them.
_HOOK_VARIABLES = ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")

# How git runs a hook of the superproject, by the variables it exports to it.
_HOOKS = [
    # git commit -a: the index it is about to commit, which it renames over .git/index after.
    "commit -a",
    # A plain git commit: the index, as a path relative to the top of the work tree.
    "commit",
    # GIT_DIR, as git gives a linked worktree's hooks, here with its index.
    "GIT_DIR",
    # GIT_DIR with GIT_WORK_TREE, as ``git --git-dir=... --work-tree=...`` exports them.
    "GIT_WORK_TREE",
]

_ENCRYPTED = 'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nJWT_SECRET="encrypted:BAAA"\n'


def _outside_the_hook() -> dict[str, str]:
    """This process's environment without the variables the tests export as a hook gets them."""
    return {key: value for key, value in os.environ.items() if key not in _HOOK_VARIABLES}


def _git(cwd: Path, *args: str, env: Mapping[str, str] | None = None) -> str:
    """Run git in ``cwd``, outside the hook unless ``env`` is given."""
    if env is None:
        env = _outside_the_hook()
    config = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    return subprocess.run(
        ["git", *config, *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    ).stdout


def _flag(repo: Path, path: str, *, in_the_hook: bool = False, index: Path | None = None) -> str:
    """``git ls-files -v``'s tag for ``path`` in ``repo``: ``S`` skip-worktree, ``H`` tracked.

    Asked outside the hook, or ``in_the_hook``: of the index the hook's git uses; or of the
    index file ``index``.
    """
    env = dict(os.environ) if in_the_hook else None
    if index is not None:
        env = {**_outside_the_hook(), "GIT_INDEX_FILE": str(index)}
    return _git(repo, "ls-files", "-v", "--", path, env=env).split(" ", 1)[0]


@pytest.fixture
def superproject(tmp_path: Path) -> Path:
    """A superproject with a real submodule at ``sub``; both track ``config/.env.secret``.

    The submodule tracks ``config/.env.other`` too, which the superproject does not.
    """
    upstream = tmp_path / "upstream"
    (upstream / "config").mkdir(parents=True)
    _git(upstream, "init", "-q")
    for name in (".env.secret", ".env.other"):
        (upstream / "config" / name).write_text("JWT_SECRET=" + "sub-plain\n", encoding="utf-8")
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-q", "-m", "upstream")
    superproject = tmp_path / "super"
    (superproject / "config").mkdir(parents=True)
    _git(superproject, "init", "-q")
    (superproject / "config" / ".env.secret").write_text(
        "JWT_SECRET=" + "super-plain\n", encoding="utf-8"
    )
    _git(superproject, "add", ".")
    _git(superproject, "commit", "-q", "-m", "superproject")
    allow_local = ("-c", "protocol.file.allow=always")  # git refuses a local one otherwise
    _git(superproject, *allow_local, "submodule", "add", "-q", "../upstream", "sub")
    _git(superproject, "commit", "-q", "-m", "submodule")
    return superproject.resolve()  # as git spells it (macOS: /private/var)


def _in_a_hook_of(superproject: Path, hook: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Export the variables git gives ``hook`` (see ``_HOOKS``), and run where git runs it."""
    git_dir = superproject / ".git"
    if hook == "commit -a":
        shutil.copyfile(git_dir / "index", git_dir / "index.lock")
        monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "index.lock"))
    elif hook == "commit":
        monkeypatch.setenv("GIT_INDEX_FILE", ".git/index")
    elif hook == "GIT_DIR":
        monkeypatch.setenv("GIT_DIR", str(git_dir))
        monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "index"))
    else:
        monkeypatch.setenv("GIT_DIR", str(git_dir))
        monkeypatch.setenv("GIT_WORK_TREE", str(superproject))
    monkeypatch.chdir(superproject)  # git runs a hook at the top of the work tree


def _environment(folder: Path) -> PartialEncryptionEnvironmentConfig:
    """A combine-mode environment whose files are in ``folder``."""
    (folder / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    return PartialEncryptionEnvironmentConfig(
        name="production",
        clear_file=str(folder / ".env.production.clear"),
        secret_file=str(folder / ".env.secret"),
        combined_file=str(folder / ".env.production"),
    )


@pytest.mark.parametrize("hook", _HOOKS)
class TestInASuperprojectsHook:
    def test_a_submodule_file_is_marked_in_the_submodule(
        self, superproject: Path, monkeypatch: pytest.MonkeyPatch, hook: str
    ) -> None:
        """The superproject's file at the same path got the mark, or the mark failed."""
        _in_a_hook_of(superproject, hook, monkeypatch)

        assert _git_skip_worktree(superproject / "sub" / "config" / ".env.secret") is True

        assert _flag(superproject / "sub", "config/.env.secret") == "S"
        assert _flag(superproject, "config/.env.secret", in_the_hook=True) == "H"

    def test_push_lifts_the_mark_in_the_submodule(
        self, superproject: Path, monkeypatch: pytest.MonkeyPatch, hook: str
    ) -> None:
        """push lifts the mark from a submodule file it encrypted: git sees the ciphertext."""
        submodule = superproject / "sub"
        environment = _environment(submodule / "config")
        (submodule / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
        _git(submodule, "update-index", "--skip-worktree", "--", "config/.env.secret")
        _in_a_hook_of(superproject, hook, monkeypatch)

        push_partial_encryption(environment)

        assert _flag(submodule, "config/.env.secret") == "H"
        assert _flag(superproject, "config/.env.secret", in_the_hook=True) == "H"

    def test_the_reason_is_the_submodules(
        self, superproject: Path, monkeypatch: pytest.MonkeyPatch, hook: str
    ) -> None:
        """A tracked submodule file git cannot mark, while another git holds the submodule's
        index, was called untracked or outside a git repository: git asked the hook's index."""
        submodule = superproject / "sub"
        git_dir = Path(_git(submodule, "rev-parse", "--absolute-git-dir").strip())
        (git_dir / "index.lock").write_text("", encoding="utf-8")
        other = submodule / "config" / ".env.other"
        _in_a_hook_of(superproject, hook, monkeypatch)

        assert _git_skip_worktree(other) is False
        assert unprotected_reason(other) == "skip-worktree failed"

    def test_a_file_outside_every_repository_is_named_so(
        self,
        superproject: Path,
        tmp_path_factory: pytest.TempPathFactory,
        monkeypatch: pytest.MonkeyPatch,
        hook: str,
    ) -> None:
        """With GIT_DIR, git asked the superproject's index, and called the file untracked."""
        outside = tmp_path_factory.mktemp("outside") / ".env.secret"
        outside.write_text("JWT_SECRET=" + "plain\n", encoding="utf-8")
        _in_a_hook_of(superproject, hook, monkeypatch)

        assert _git_skip_worktree(outside) is False
        assert unprotected_reason(outside) == "outside a git repository"

    def test_a_file_of_the_hooks_own_repository_is_marked_in_the_index_it_commits(
        self, superproject: Path, monkeypatch: pytest.MonkeyPatch, hook: str
    ) -> None:
        """The hook's variables name the file's own repository: git keeps them, and marks the
        index the hook commits. With GIT_DIR, git took the file's folder for the top of the work
        tree, and could not mark it.

        ``git commit -a`` commits index.lock, which it renames over .git/index only when the
        commit completes: the mark is made there, but not called applied (#1031)."""
        _in_a_hook_of(superproject, hook, monkeypatch)
        secret = superproject / "config" / ".env.secret"

        assert _git_skip_worktree(secret) is (hook != "commit -a")

        assert _flag(superproject, "config/.env.secret", in_the_hook=True) == "S"
        if hook == "commit -a":  # git commits that index: it becomes .git/index
            assert unprotected_reason(secret) == (
                "marked only in the index of the commit in progress (index.lock), "
                "which git may discard"
            )
            (superproject / ".git" / "index.lock").replace(superproject / ".git" / "index")
        assert _flag(superproject, "config/.env.secret") == "S"


def test_a_linked_worktrees_hook_marks_a_file_in_a_subdirectory(
    superproject: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """git gives a linked worktree's hooks (post-checkout, pre-commit) its GIT_DIR, which made git
    take the secret file's folder for the top of the work tree: the file read as untracked."""
    worktree = tmp_path / "worktree"
    _git(superproject, "worktree", "add", "-q", str(worktree))
    worktree = worktree.resolve()
    monkeypatch.setenv("GIT_DIR", _git(worktree, "rev-parse", "--absolute-git-dir").strip())
    monkeypatch.chdir(worktree)

    assert _git_skip_worktree(worktree / "config" / ".env.secret") is True

    assert _flag(worktree, "config/.env.secret") == "S"


def _decrypt(path: Path) -> None:
    """Stand-in for a dotenvx decrypt that succeeds: each value in plaintext."""
    path.write_text(path.read_text(encoding="utf-8").replace("encrypted:BAAA", "decrypted"))


def test_pull_partial_in_a_superprojects_hook_protects_the_submodules_secret(
    superproject: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real pull-partial, from the superproject's ``git commit -a`` hook.

    It said a submodule's decrypted secret file was marked skip-worktree, while the mark had
    gone on the superproject's file at the same path, and ``git add .`` in the submodule staged
    the plaintext.
    """
    submodule = superproject / "sub"
    (submodule / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _git(submodule, "commit", "-q", "-a", "-m", "encrypted")
    (superproject / "envdrift.toml").write_text(
        "[partial_encryption]\n"
        "enabled = true\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\n'
        'clear_file = "sub/config/.env.production.clear"\n'
        'secret_file = "sub/config/.env.secret"\n'
        'combined_file = "sub/config/.env.production"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("COLUMNS", "1000")  # no path in a panel is folded mid-path
    _in_a_hook_of(superproject, "commit -a", monkeypatch)

    with patch("envdrift.core.partial_encryption.DotenvxWrapper") as wrapper:
        wrapper.return_value.decrypt.side_effect = _decrypt
        result = CliRunner().invoke(app, ["pull-partial"])

    output = " ".join(result.output.replace("│", " ").split())
    assert result.exit_code == 0, output
    assert "Decrypted: 1" in output, output
    assert "No Git Protection Applied" not in output, output
    assert "They are marked skip-worktree" in output, output
    assert _flag(submodule, "config/.env.secret") == "S"
    assert _flag(superproject, "config/.env.secret", in_the_hook=True) == "H"
    assert "config/.env.secret" not in _git(submodule, "add", "--dry-run", "-A")


# How each kind of commit runs a pre-commit hook that marks the secret file, and what the
# hook's mark is: called applied, and the flag .git/index has for the file once it is done.
_COMMITS = {
    # (A) git commit <path>: the hook's index is next-index-<pid>.lock, which git deletes.
    "partial": (["commit", "-qm", "partial", "a.txt"], False, "H"),
    # git commit <path> that a later hook (commit-msg) aborts: git deletes that index too.
    "aborted partial": (["commit", "-qm", "aborted", "a.txt"], False, "H"),
    # (B) git commit -a that a later hook (commit-msg) aborts: git deletes index.lock.
    "aborted -a": (["commit", "-qam", "aborted"], False, "H"),
    # git commit -a that completes keeps the mark, but the hook cannot know it will.
    "-a": (["commit", "-qam", "all"], False, "S"),
    # A plain git commit marks .git/index itself, which keeps it.
    "plain": (["commit", "-qm", "plain"], True, "S"),
}


def _repo_tracking_a_secret(tmp_path: Path) -> Path:
    """A repository that tracks ``config/.env.secret`` and ``a.txt``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "config").mkdir()
    (repo / "config" / ".env.secret").write_text("API_KEY=x\n", encoding="utf-8")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    return repo


def _commit_with_a_marking_hook(
    repo: Path, kind: str, index: Path | None = None
) -> subprocess.CompletedProcess[str]:
    """Make the commit ``kind`` (``_COMMITS``) of a change to ``a.txt`` in ``repo``, by real git.

    Its ``pre-commit`` hook marks the secret file, and prints what ``_git_skip_worktree``
    said and, when that is False, ``unprotected_reason``; a ``commit-msg`` hook aborts an
    ``aborted`` kind. git runs outside the hook, with GIT_INDEX_FILE ``index`` when given.
    """
    hooks = repo / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    mark = (
        "from pathlib import Path; "
        "from envdrift.core.partial_encryption import _git_skip_worktree, unprotected_reason; "
        "path = Path('config/.env.secret').resolve(); marked = _git_skip_worktree(path); "
        "print('MARKED=' + str(marked)); marked or print('REASON=' + unprotected_reason(path))"
    )
    python = Path(sys.executable).as_posix()
    write_hook(hooks / "pre-commit", f'#!/bin/sh\nexec "{python}" -c "{mark}"\n')
    if kind.startswith("aborted"):
        write_hook(hooks / "commit-msg", "#!/bin/sh\nexit 1\n")
    env = _outside_the_hook()
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    (repo / "a.txt").write_text("a\nb\n", encoding="utf-8")
    if kind == "plain":
        _git(repo, "add", "a.txt", env=env)
    env["PYTHONPATH"] = str(Path(envdrift.__file__).resolve().parents[1])
    return subprocess.run(
        ["git", "-c", f"core.hooksPath={hooks.as_posix()}", "-c", "user.name=t"]
        + ["-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *_COMMITS[kind][0]],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )


def test_the_hooks_these_tests_write_end_their_lines_with_lf(tmp_path: Path) -> None:
    """``write_text`` writes CRLF on Windows, where sh then ran ``exec ...\\r``: the hooks the
    tests write, here and in the e2e tests, keep LF line ends on every OS (``write_hook``)."""
    hook = tmp_path / "pre-commit"

    write_hook(hook, "#!/bin/sh\nexec envdrift push\n")

    assert hook.read_bytes() == b"#!/bin/sh\nexec envdrift push\n"


@pytest.mark.parametrize("kind", list(_COMMITS))
def test_a_mark_git_may_discard_with_the_hooks_index_is_not_called_applied(
    tmp_path: Path, kind: str
) -> None:
    """A real ``pre-commit`` hook marks the secret file in the index git exported to it.

    ``git commit <path>`` gives its hooks a temporary index that git discards after, and
    ``git commit -a`` one that git discards when a later hook aborts the commit. The mark
    was called applied while ``.git/index`` had none, and ``git add .`` staged the
    plaintext (#1031). envdrift calls a mark applied only when it is made in the index
    git keeps.
    """
    _, called_applied, flag = _COMMITS[kind]
    repo = _repo_tracking_a_secret(tmp_path)

    commit = _commit_with_a_marking_hook(repo, kind)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == (1 if kind.startswith("aborted") else 0), hook_output
    assert f"MARKED={called_applied}" in hook_output, hook_output
    assert _flag(repo, "config/.env.secret") == flag
    if not called_applied:
        index = "next-index-" if kind.endswith("partial") else "index.lock"
        assert (
            f"REASON=marked only in the index of the commit in progress ({index}"
        ) in hook_output, hook_output


@pytest.mark.parametrize("kind", [kind for kind in _COMMITS if not kind.endswith("partial")])
def test_a_mark_dot_git_index_had_before_the_commit_is_called_applied(
    tmp_path: Path, kind: str
) -> None:
    """The decrypted secret file is marked skip-worktree in ``.git/index`` before the commit.

    The index git gives the hooks of ``git commit -a`` inherits that mark, and envdrift took
    it for one the hook had made there, which git may discard: the file was named
    unprotected. git keeps the mark of ``.git/index`` whatever becomes of the commit, and
    ``git add .`` does not stage the plaintext. (``git commit <path>`` does not say which
    index it keeps: see the test below.)
    """
    repo = _repo_tracking_a_secret(tmp_path)
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    (repo / "config" / ".env.secret").write_text("API_KEY=" + "plain\n", encoding="utf-8")

    commit = _commit_with_a_marking_hook(repo, kind)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == (1 if kind.startswith("aborted") else 0), hook_output
    assert "MARKED=True" in hook_output, hook_output
    assert _flag(repo, "config/.env.secret") == "S"
    assert "config/.env.secret" not in _git(repo, "add", "--dry-run", "-A")


@pytest.mark.parametrize("kind", ["-a", "aborted -a"])
def test_a_mark_on_a_file_also_marked_assume_unchanged_is_called_applied(
    tmp_path: Path, kind: str
) -> None:
    """``.git/index`` marks the secret file skip-worktree and assume-unchanged before the commit.

    ``git ls-files -v`` tags such a file ``s``, not ``S``, so a check of the mark with it
    finds none. The docs and envdrift check it with ``git ls-files -t``, which tags it ``S``
    whatever that bit is (CodeRabbit, PR #1107).
    """
    repo = _repo_tracking_a_secret(tmp_path)
    secret = "config/.env.secret"
    # One update-index sets one of the two marks, so each gets its own.
    _git(repo, "update-index", "--skip-worktree", "--", secret)
    _git(repo, "update-index", "--assume-unchanged", "--", secret)
    (repo / "config" / ".env.secret").write_text("API_KEY=" + "plain\n", encoding="utf-8")
    tags = {
        option: _git(repo, "ls-files", option, "--", secret).split()[0] for option in ["-v", "-t"]
    }
    assert tags == {"-v": "s", "-t": "S"}

    commit = _commit_with_a_marking_hook(repo, kind)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == (1 if kind.startswith("aborted") else 0), hook_output
    assert "MARKED=True" in hook_output, hook_output
    assert _git(repo, "ls-files", "-t", "--", secret).split()[0] == "S"
    assert secret not in _git(repo, "add", "--dry-run", "-A")


@pytest.mark.parametrize("kind", ["-a", "aborted -a"])
def test_a_mark_an_index_of_the_users_own_had_before_git_commit_a_is_called_applied(
    tmp_path: Path, kind: str
) -> None:
    """``git commit -a`` made with GIT_INDEX_FILE ``staging``, which marks the secret file.

    git gives the hooks its lock on that index, ``staging.lock``, and keeps ``staging``,
    whose mark lasts whatever becomes of the commit, as ``.git/index``'s does above. The
    docs named only ``.git/index`` for it (CodeRabbit, PR #1107).
    """
    repo = _repo_tracking_a_secret(tmp_path)
    index = tmp_path / "staging"
    own = {**_outside_the_hook(), "GIT_INDEX_FILE": str(index)}
    _git(repo, "read-tree", "HEAD", env=own)
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret", env=own)
    (repo / "config" / ".env.secret").write_text("API_KEY=" + "plain\n", encoding="utf-8")

    commit = _commit_with_a_marking_hook(repo, kind, index)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == (1 if kind.startswith("aborted") else 0), hook_output
    assert "MARKED=True" in hook_output, hook_output
    assert _flag(repo, "config/.env.secret", index=index) == "S"
    assert "config/.env.secret" not in _git(repo, "add", "--dry-run", "-A", env=own)


@pytest.mark.parametrize("kind", [kind for kind in _COMMITS if kind.endswith("partial")])
def test_a_partial_commits_hook_calls_no_mark_applied_even_one_dot_git_index_has(
    tmp_path: Path, kind: str
) -> None:
    """``git commit <path>`` keeps ``.git/index`` here, but tells its hooks nothing of it.

    A ``.git/index.lock`` there did not tell either: another git, or one that crashed, can
    leave one during a commit of an index of the user's own (CodeRabbit, PR #1107). So no
    mark is called applied from such a hook, even one ``.git/index`` has, which git keeps.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    (repo / "config" / ".env.secret").write_text("API_KEY=" + "plain\n", encoding="utf-8")

    commit = _commit_with_a_marking_hook(repo, kind)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == (1 if kind.startswith("aborted") else 0), hook_output
    assert "MARKED=False" in hook_output, hook_output
    assert "git does not tell a hook which index it keeps" in hook_output, hook_output
    assert _flag(repo, "config/.env.secret") == "S"


# The index each kind of commit gives its hooks while git commits from it, a copy of
# .git/index: git commit -a's lock on .git/index. (git commit <path>'s temporary index,
# next-index-<pid>.lock, names no index git keeps: see the tests above and below.)
_COMMIT_INDEXES = ["index.lock"]


@pytest.mark.parametrize("name", _COMMIT_INDEXES)
def test_a_failed_mark_of_a_file_dot_git_index_marks_is_not_one_git_may_discard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """In a commit's hook whose index another git holds locked, the mark fails.

    That index inherits the mark ``.git/index`` had before the commit, and the reason
    said the mark was made only in the index of the commit in progress, which git may
    discard: git keeps the mark of ``.git/index`` whatever becomes of the commit.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    git_dir = repo / ".git"
    shutil.copyfile(git_dir / "index", git_dir / name)
    (git_dir / f"{name}.lock").write_text("", encoding="utf-8")  # another git holds it
    monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / name))
    monkeypatch.chdir(repo)  # git runs a hook at the top of the work tree
    secret = repo / "config" / ".env.secret"

    assert _git_skip_worktree(secret) is False

    assert unprotected_reason(secret) == "skip-worktree failed"


def test_a_partial_commits_mark_is_not_called_applied_when_git_keeps_another_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hook of ``git commit <path>`` made with an index of the user's own (GIT_INDEX_FILE).

    git gives the hook next-index-<pid>.lock, and holds the index it keeps locked: that one,
    not .git/index, so no .git/index.lock is next to the hook's index. envdrift took
    .git/index for the index git keeps, and called the mark applied for the mark it had.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    git_dir = repo / ".git"
    shutil.copyfile(git_dir / "index", git_dir / "next-index-4242.lock")
    monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "next-index-4242.lock"))
    monkeypatch.chdir(repo)  # git runs a hook at the top of the work tree
    secret = repo / "config" / ".env.secret"

    assert _git_skip_worktree(secret) is False

    assert unprotected_reason(secret) == (
        "marked only in the index of the commit in progress (next-index-4242.lock), which git "
        "may discard: git does not tell a hook which index it keeps, so envdrift cannot check it"
    )


def test_a_mark_git_cannot_be_asked_about_is_not_called_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When git cannot run to read the index git keeps, its mark is not counted: the check
    neither crashes nor calls the file protected on a mark it did not see."""
    repo = _repo_tracking_a_secret(tmp_path)
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))

    secret = repo / "config" / ".env.secret"
    assert _index_marks(repo / ".git" / "index", repo, secret, None) is False


def test_an_index_of_the_users_own_named_dot_lock_keeps_the_mark_it_gets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GIT_INDEX_FILE names an index the user keeps, whose name ends in ``.lock``.

    envdrift took every index named so for the index of a commit in progress, which git
    may discard: it marked the file there, and called it unprotected. Only git's lock on
    an index, ``<name>.lock`` next to ``<name>``, is one.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    index = tmp_path / "staging.lock"
    _git(repo, "read-tree", "HEAD", env={**_outside_the_hook(), "GIT_INDEX_FILE": str(index)})
    monkeypatch.setenv("GIT_INDEX_FILE", str(index))
    monkeypatch.chdir(repo)

    assert _git_skip_worktree(repo / "config" / ".env.secret") is True

    assert _flag(repo, "config/.env.secret", index=index) == "S"


# A commit made with an index of the user's own named staging.lock (GIT_INDEX_FILE): whether
# the hook's mark is called applied, and the flag that index has once the commit is done.
_OWN_INDEX_COMMITS = {
    # A plain git commit gives its hooks that index itself, which keeps the mark.
    "plain": (True, "S"),
    # git commit -a gives them git's lock on it, staging.lock.lock, which git deletes when a
    # later hook aborts the commit.
    "aborted -a": (False, "H"),
}


@pytest.mark.parametrize("kind", list(_OWN_INDEX_COMMITS))
def test_a_hooks_mark_in_an_index_named_dot_lock_is_called_applied_when_git_keeps_it(
    tmp_path: Path, kind: str
) -> None:
    """A real ``pre-commit`` hook of a commit made with an index named ``staging.lock``.

    In a plain commit the hook's index is that one, and the mark it got was called one
    git may discard. In ``git commit -a`` it is git's lock on that index, which git
    deletes when the commit is aborted: that mark is not called applied.
    """
    called_applied, flag = _OWN_INDEX_COMMITS[kind]
    repo = _repo_tracking_a_secret(tmp_path)
    index = tmp_path / "staging.lock"
    _git(repo, "read-tree", "HEAD", env={**_outside_the_hook(), "GIT_INDEX_FILE": str(index)})

    commit = _commit_with_a_marking_hook(repo, kind, index)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == (1 if kind.startswith("aborted") else 0), hook_output
    assert f"MARKED={called_applied}" in hook_output, hook_output
    assert _flag(repo, "config/.env.secret", index=index) == flag
    if not called_applied:
        assert (
            "REASON=marked only in the index of the commit in progress (staging.lock.lock)"
        ) in hook_output, hook_output


# git commit <path> made with an index of the user's own, staging (GIT_INDEX_FILE): the index
# that marks the secret file before the commit, and the flag staging has once git is done.
_OWN_INDEX_PARTIAL_COMMITS = {
    # .git/index, which git does not keep here: the hook's mark goes with next-index-<pid>.lock.
    ".git/index": "H",
    # .git/index, with a .git/index.lock another git or a crashed one left there: it is not
    # git's lock for this commit, which holds staging.lock.
    ".git/index, and a .git/index.lock": "H",
    # staging, which git keeps, with its mark.
    "staging": "S",
}


@pytest.mark.parametrize("marked_in", list(_OWN_INDEX_PARTIAL_COMMITS))
def test_a_partial_commits_hook_calls_no_mark_applied_with_an_index_of_the_users_own(
    tmp_path: Path, marked_in: str
) -> None:
    """A real ``pre-commit`` hook of ``git commit <path>`` made with an index named ``staging``.

    git gives the hook next-index-<pid>.lock, and keeps ``staging``, which it names nowhere
    in the hook's environment. envdrift took ``.git/index`` for the index git keeps: a mark
    only that one had was called applied, while ``staging`` had none, and ``git add .`` with
    it staged the plaintext. envdrift cannot tell which index git keeps, so it calls no mark
    applied there, not even one ``staging`` has.
    """
    flag = _OWN_INDEX_PARTIAL_COMMITS[marked_in]
    repo = _repo_tracking_a_secret(tmp_path)
    index = tmp_path / "staging"
    own = {**_outside_the_hook(), "GIT_INDEX_FILE": str(index)}
    _git(repo, "read-tree", "HEAD", env=own)
    marking = own if marked_in == "staging" else None
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret", env=marking)
    if marked_in.endswith(".git/index.lock"):
        shutil.copyfile(repo / ".git" / "index", repo / ".git" / "index.lock")
    (repo / "config" / ".env.secret").write_text("API_KEY=" + "plain\n", encoding="utf-8")

    commit = _commit_with_a_marking_hook(repo, "partial", index)

    hook_output = commit.stdout + commit.stderr  # git sends a hook's stdout to stderr
    assert commit.returncode == 0, hook_output
    assert "MARKED=False" in hook_output, hook_output
    assert (
        "REASON=marked only in the index of the commit in progress (next-index-"
    ) in hook_output, hook_output
    assert (
        "which git may discard: git does not tell a hook which index it keeps, so envdrift "
        "cannot check it"
    ) in hook_output, hook_output
    assert _flag(repo, "config/.env.secret", index=index) == flag
    staged = _git(repo, "add", "--dry-run", "-A", env=own)
    assert ("config/.env.secret" in staged) is (flag == "H"), staged


# --- push in a commit's hook: the mark the index git keeps has (#1092) ----------------------


def _in_a_commits_hook(repo: Path, name: str, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Export GIT_INDEX_FILE as a commit gives it to its hooks, and run where git runs them.

    The index is ``name`` in the git directory, a copy of ``.git/index``: git builds it from
    the index it keeps, marks included.
    """
    git_dir = repo / ".git"
    shutil.copyfile(git_dir / "index", git_dir / name)
    monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / name))
    monkeypatch.chdir(repo)  # git runs a hook at the top of the work tree
    return git_dir / name


# The index git gives the hooks of git commit <path>, which it deletes after, and of git
# commit -a, which it deletes when a later hook aborts the commit.
_HOOK_INDEXES = ["next-index-4242.lock", "index.lock"]


@pytest.mark.parametrize("name", _HOOK_INDEXES)
def test_push_in_a_commits_hook_names_the_mark_the_index_git_keeps_has(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """``.git/index`` marks the encrypted secret file skip-worktree before the commit.

    push lifted the mark only in the hook's index, and called the file ready to commit,
    while ``.git/index`` kept the mark: git never saw the new ciphertext (#1092).
    """
    repo = _repo_tracking_a_secret(tmp_path)
    secret = repo / "config" / ".env.secret"
    secret.write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    _in_a_commits_hook(repo, name, monkeypatch)

    with pytest.raises(SkipWorktreeKeptError) as raised:
        push_partial_encryption(_environment(repo / "config"))

    message = str(raised.value)
    assert message.startswith(f"{secret} is encrypted, but git may not see its new ciphertext")
    assert f"the index of the commit in progress ({name}), which git may discard" in message
    assert "Run `envdrift push` outside the commit" in message
    assert "`git -C config update-index --no-skip-worktree .env.secret`" in message
    assert _flag(repo, "config/.env.secret") == "S"
    assert "config/.env.secret" not in _git(repo, "status", "--porcelain")


@pytest.mark.parametrize("name", _HOOK_INDEXES)
def test_push_in_a_commits_hook_with_no_mark_to_lift_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """No index marks the file: git keeps no mark, and push passes."""
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _in_a_commits_hook(repo, name, monkeypatch)

    push_partial_encryption(_environment(repo / "config"))

    assert _flag(repo, "config/.env.secret") == "H"


@pytest.mark.parametrize("name", _HOOK_INDEXES)
def test_push_run_again_in_the_same_commits_hook_names_the_mark_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A hook that runs push again when it fails (``envdrift push || envdrift push``).

    push lifted the mark in the hook's index before it raised. For next-index-<pid>.lock,
    which names no index git keeps, the second push then found no mark there and passed,
    while the index git keeps still hid the file. A mark git keeps is now left in every
    index, and each push names it.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    index = _in_a_commits_hook(repo, name, monkeypatch)

    for _ in range(2):
        with pytest.raises(SkipWorktreeKeptError):
            push_partial_encryption(_environment(repo / "config"))

    assert _flag(repo, "config/.env.secret", index=index) == "S"
    assert _flag(repo, "config/.env.secret") == "S"


def test_push_lifts_a_mark_only_the_hooks_index_lock_has(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``git commit -a``'s hook marked the file in index.lock (a pull-partial in the hook),
    and ``.git/index`` has no mark: git keeps none whatever becomes of the commit."""
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    index = _in_a_commits_hook(repo, "index.lock", monkeypatch)
    own = {**_outside_the_hook(), "GIT_INDEX_FILE": str(index)}
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret", env=own)

    push_partial_encryption(_environment(repo / "config"))

    assert _flag(repo, "config/.env.secret", index=index) == "H"
    assert _flag(repo, "config/.env.secret") == "H"


def test_push_in_a_commits_hook_takes_an_index_git_cannot_read_for_a_marked_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When git cannot read the index it keeps, envdrift cannot tell that it has no mark."""
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _in_a_commits_hook(repo, "index.lock", monkeypatch)
    (repo / ".git" / "index").write_bytes(b"not an index")

    with pytest.raises(SkipWorktreeKeptError, match=r"\(index\.lock\), which git may discard"):
        push_partial_encryption(_environment(repo / "config"))


def test_secrets_only_push_in_a_commits_hook_names_every_mark_git_keeps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each file is handled, and then every file whose mark git keeps is named, not the first
    alone."""
    repo = tmp_path / "repo"
    (repo / "secrets").mkdir(parents=True)
    _git(repo, "init", "-q")
    for name in (".env.a", ".env.b"):
        (repo / "secrets" / name).write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    _git(repo, "update-index", "--skip-worktree", "--", "secrets/.env.a", "secrets/.env.b")
    _in_a_commits_hook(repo, "next-index-4242.lock", monkeypatch)
    environment = PartialEncryptionEnvironmentConfig(
        name="api", secrets_only=True, secrets_dir=str(repo / "secrets"), pattern=".env*"
    )

    with pytest.raises(SkipWorktreeKeptError) as raised:
        push_secrets_only(environment)

    message = str(raised.value)
    for name in (".env.a", ".env.b"):
        assert f"{repo / 'secrets' / name} is encrypted, but git may not see" in message
        assert _flag(repo, f"secrets/{name}") == "S"


def _lock_partial_context(check_only: bool = False) -> Any:
    """What lock hands its partial-encryption step, with its own seams."""
    from threading import Lock

    from envdrift.cli_commands import sync as sync_cmd
    from envdrift.cli_commands.sync_lock_helpers import LockRequest, LockRuntime, _LockState
    from envdrift.cli_commands.sync_lock_partial import _LockPartialContext, _LockPartialState
    from envdrift.cli_commands.sync_lock_relabel import relabel_dotenvx_key

    runtime = LockRuntime(
        load_sync=sync_cmd.load_sync_config_and_client,
        run_tasks=sync_cmd._run_tasks,
        normalize_metadata=sync_cmd._normalize_mapped_dotenvx_metadata,
        load_partial_paths=sync_cmd._load_partial_encryption_paths,
        find_config_path=sync_cmd._find_config_path,
        relabel_key=relabel_dotenvx_key,
        verify_summary=sync_cmd._verify_issue_summary,
        sops_missing_recipients=sync_cmd._sops_missing_recipients,
        lock_factory=Lock,
    )
    request = LockRequest(
        config_file=None,
        provider=None,
        vault_url=None,
        region=None,
        project_id=None,
        force=True,
        profile=None,
        verify_vault=False,
        sync_keys=False,
        check_only=check_only,
        all_files=True,
    )
    return _LockPartialContext(
        request=request, state=_LockState(), partial=_LockPartialState(), runtime=runtime
    )


def test_lock_in_a_commits_hook_names_the_mark_git_keeps_on_an_encrypted_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``lock --all`` lifts the mark of a secret file that is encrypted already, as push does.

    The error escaped lock's partial-encryption step, and lock crashed with a traceback. This
    checks the step in-process; ``test_lock_in_a_partial_commits_hook_names_the_file_git_keeps_
    marked`` (tests/integration/test_push_in_a_commit_hook_e2e.py) runs ``envdrift lock --all``
    from a real hook, and checks that it exits 1 with the error.
    """
    from envdrift.cli_commands.sync_lock_partial import _lock_partial_secret

    repo = _repo_tracking_a_secret(tmp_path)
    secret = repo / "config" / ".env.secret"
    secret.write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    _in_a_commits_hook(repo, "next-index-4242.lock", monkeypatch)
    context = _lock_partial_context()

    state = _lock_partial_secret(_environment(repo / "config"), secret, context)

    assert state == "already"  # the file is encrypted: only its mark is left
    assert context.state.error_count == 1
    assert context.state.errors[0].startswith(
        f"{secret}: {secret} is encrypted, but git may not see its new ciphertext"
    )
    assert _flag(repo, "config/.env.secret") == "S"

"""push and lock in a commit's hook: a skip-worktree mark that the index git keeps (#1092).

git runs a commit's ``pre-commit`` hook in the index of the commit in progress, and a mark
lifted there only is lost with it, while the index git keeps still hides the file. These run
real git in real repositories, with GIT_INDEX_FILE set as git sets it for the hook. They share
the repositories and helpers of test_partial_hook_environment.py.
"""

from __future__ import annotations

import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

import pytest

from envdrift.config import PartialEncryptionEnvironmentConfig
from envdrift.core.partial_encryption import (
    SkipWorktreeKeptError,
    push_partial_encryption,
    push_secrets_only,
)
from tests.helpers import native_path, write_hook
from tests.unit.test_partial_hook_environment import (
    _ENCRYPTED,
    _environment,
    _flag,
    _git,
    _outside_the_hook,
    _repo_tracking_a_secret,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def test_the_hooks_these_tests_write_end_their_lines_with_lf(tmp_path: Path) -> None:
    """``write_text`` writes CRLF on Windows, where sh then ran ``exec ...\\r``: the hooks the
    tests write, in test_partial_hook_environment.py and in the e2e tests, keep LF line ends on
    every OS (``write_hook``)."""
    hook = tmp_path / "pre-commit"

    write_hook(hook, "#!/bin/sh\nexec envdrift push\n")

    assert hook.read_bytes() == b"#!/bin/sh\nexec envdrift push\n"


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


def _repo_staging_a_secret(tmp_path: Path, *, index: Path | None, marked: bool) -> Path:
    """A repository whose HEAD has ``a.txt`` only, with ``config/.env.secret`` encrypted.

    The file is staged in ``index`` (a GIT_INDEX_FILE of the user's own; ``.git/index`` when
    None), and marked skip-worktree there when ``marked``.
    """
    repo = tmp_path / "repo"
    (repo / "config").mkdir(parents=True)
    _git(repo, "init", "-q")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-qm", "init")
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    own = None if index is None else {**_outside_the_hook(), "GIT_INDEX_FILE": str(index)}
    if own is not None:
        _git(repo, "read-tree", "HEAD", env=own)
    _git(repo, "add", "config/.env.secret", env=own)
    if marked:
        _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret", env=own)
    return repo


def _in_a_partial_commits_hook(
    repo: Path, monkeypatch: pytest.MonkeyPatch, *, kept: Path | None = None
) -> None:
    """Run as a hook of ``git commit <path>`` runs: in next-index-4242.lock, built from HEAD.

    git holds the index it keeps locked meanwhile: ``.git/index.lock``, a copy of
    ``.git/index`` here, or, for a GIT_INDEX_FILE ``kept`` of the user's own, ``<kept>.lock``,
    a path the hook cannot learn.
    """
    git_dir = repo / ".git"
    hook_index = git_dir / "next-index-4242.lock"
    _git(repo, "read-tree", "HEAD", env={**_outside_the_hook(), "GIT_INDEX_FILE": str(hook_index)})
    if kept is None:
        shutil.copyfile(git_dir / "index", git_dir / "index.lock")
    else:
        shutil.copyfile(kept, kept.with_name(f"{kept.name}.lock"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(hook_index))
    monkeypatch.chdir(repo)  # git runs a hook at the top of the work tree


def _named_in_the_commit(repo: Path, monkeypatch: pytest.MonkeyPatch, relative: str) -> None:
    """Run as a hook of ``git commit -- <relative> ...`` runs, the file staged outside first.

    The commit before ended: git dropped its locks. git builds the new hook's index from
    HEAD and the paths the commit names, and holds ``.git/index.lock`` again.
    """
    git_dir = repo / ".git"
    monkeypatch.delenv("GIT_INDEX_FILE")  # outside the commit
    (git_dir / "index.lock").unlink()
    _git(repo, "add", "--", relative)
    hook_index = git_dir / "next-index-4242.lock"
    hook = {**_outside_the_hook(), "GIT_INDEX_FILE": str(hook_index)}
    _git(repo, "read-tree", "HEAD", env=hook)
    _git(repo, "add", "--", relative, env=hook)
    shutil.copyfile(git_dir / "index", git_dir / "index.lock")
    monkeypatch.setenv("GIT_INDEX_FILE", str(hook_index))


def test_push_in_a_partial_commits_hook_names_a_staged_files_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The secret file is staged but was never committed, and ``.git/index`` marks it.

    git builds the hook's index of ``git commit <path>`` from HEAD, so that index has no
    entry for the file. push took the missing entry for a missing mark, its lift failed
    there, and push passed, while ``.git/index`` went on hiding the new ciphertext.
    """
    repo = _repo_staging_a_secret(tmp_path, index=None, marked=True)
    _in_a_partial_commits_hook(repo, monkeypatch)

    with pytest.raises(SkipWorktreeKeptError, match=r"\(next-index-4242\.lock\) has no entry"):
        push_partial_encryption(_environment(repo / "config"))

    assert _flag(repo, "config/.env.secret") == "S"


@pytest.mark.parametrize("staged", [True, False], ids=["staged-with-no-mark", "untracked"])
def test_push_in_a_partial_commits_hook_cannot_check_a_file_until_the_commit_names_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, staged: bool
) -> None:
    """A secret file git has never committed, staged with no mark, or untracked, in a commit
    of ``.git/index`` that does not name it.

    The hook's index has no entry for it, and git does not tell the hook which index it
    keeps: a stale ``.git/index.lock`` looks the same as its own. So push cannot check the
    mark, even where there is none, and stops. Named in the commit, the file is in the
    hook's index, and push passes.
    """
    if staged:
        repo = _repo_staging_a_secret(tmp_path, index=None, marked=False)
        folder = repo / "config"
    else:
        repo = _repo_tracking_a_secret(tmp_path)
        folder = repo / "new"
        folder.mkdir()
        (folder / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    environment = _environment(folder)
    _in_a_partial_commits_hook(repo, monkeypatch)

    with pytest.raises(SkipWorktreeKeptError, match="envdrift cannot check"):
        push_partial_encryption(environment)

    _named_in_the_commit(repo, monkeypatch, f"{folder.name}/.env.secret")
    push_partial_encryption(environment)


def test_push_in_a_commit_a_hook_passes_for_an_untracked_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``git commit -a`` gives its hooks ``index.lock``, git's lock on the index it keeps, so
    push checks that index itself. An untracked file has no mark there, and push passes:
    only a hook of ``git commit <path>`` cannot check a file its index does not list."""
    repo = _repo_tracking_a_secret(tmp_path)
    folder = repo / "new"
    folder.mkdir()
    (folder / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    environment = _environment(folder)
    _in_a_commits_hook(repo, "index.lock", monkeypatch)

    push_partial_encryption(environment)

    assert _git(repo, "ls-files", "--", "new/.env.secret").strip() == ""


def test_push_in_a_partial_commits_hook_cannot_check_an_index_of_the_users_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``GIT_INDEX_FILE=staging git commit -- a.txt``, where ``staging`` stages the secret
    file and marks it skip-worktree.

    git gives the hook next-index-<pid>.lock, which has no entry for the file, and holds
    ``staging.lock``, which the hook cannot see. ``.git/index`` does not list the file, so
    push passed while ``staging`` kept the mark. It now says that it cannot check the index
    git keeps.
    """
    staging = tmp_path / "staging"
    repo = _repo_staging_a_secret(tmp_path, index=staging, marked=True)
    _in_a_partial_commits_hook(repo, monkeypatch, kept=staging)

    with pytest.raises(SkipWorktreeKeptError, match="envdrift cannot check"):
        push_partial_encryption(_environment(repo / "config"))

    assert _flag(repo, "config/.env.secret", index=staging) == "S"


def _symlink(link: Path, target: Path) -> None:
    """``link``, a symlink to ``target``; the test is skipped where none can be made."""
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")


def test_push_names_the_file_a_symlinked_secret_writes_in_its_way_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The secret file is a symlink to ``shared/real.secret``, which git has never committed.

    The way out named the link, and ``git commit -- <link>`` commits the link, or fails,
    never the ciphertext. It names the file the link leads to, from the top of the work tree,
    where git runs the hook, and that is a file ``git add`` stages. The path is written as
    this OS writes it, like every path envdrift's printed git commands name.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "shared").mkdir()
    (repo / "shared" / "real.secret").write_text(_ENCRYPTED, encoding="utf-8")
    (repo / "linked").mkdir()
    _symlink(repo / "linked" / ".env.secret", Path("..") / "shared" / "real.secret")
    staging = tmp_path / "staging"  # a commit of an index of the user's own
    _git(repo, "read-tree", "HEAD", env={**_outside_the_hook(), "GIT_INDEX_FILE": str(staging)})
    _in_a_partial_commits_hook(repo, monkeypatch, kept=staging)

    with pytest.raises(SkipWorktreeKeptError) as raised:
        push_partial_encryption(_environment(repo / "linked"))

    message = str(raised.value)
    target = native_path("shared/real.secret")
    assert f"`git add {target}`" in message, message
    assert f"`git commit -- {target} <your paths>`" in message, message
    assert f"{native_path('linked/.env.secret')} <your paths>" not in message, message
    monkeypatch.delenv("GIT_INDEX_FILE")
    _git(repo, "add", "--", "shared/real.secret")
    assert _git(repo, "ls-files", "--", "shared/real.secret").strip() == "shared/real.secret"


@pytest.mark.parametrize("marked", [False, True], ids=["untracked-there", "marked-there"])
def test_push_in_a_superprojects_partial_commit_hook_checks_a_submodule_file_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, marked: bool
) -> None:
    """The secret file is a symlink into a submodule, whose repository has never committed
    the file the link leads to: untracked there, or staged there and marked.

    The hook's variables name the superproject, so git runs for that file in the
    submodule's own repository, without them (``git_location_for``). No commit of the
    submodule is in progress, so push checks and lifts the mark in the submodule's index,
    and never names the file in the unverified error, whose commands run in the repository
    whose commit is in progress.
    """
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    _git(upstream, "init", "-q")
    _git(upstream, "commit", "-q", "--allow-empty", "-m", "init")
    repo = _repo_tracking_a_secret(tmp_path)
    allow_local = ("-c", "protocol.file.allow=always")  # git refuses a local one otherwise
    _git(repo, *allow_local, "submodule", "add", "-q", "../upstream", "sub")
    _git(repo, "commit", "-qm", "submodule")
    repo = repo.resolve()  # as git spells it (macOS: /private/var)
    submodule = repo / "sub"
    (submodule / "real.secret").write_text(_ENCRYPTED, encoding="utf-8")
    if marked:
        _git(submodule, "add", "real.secret")
        _git(submodule, "update-index", "--skip-worktree", "--", "real.secret")
    (repo / "linked").mkdir()
    _symlink(repo / "linked" / ".env.secret", Path("..") / "sub" / "real.secret")
    _in_a_partial_commits_hook(repo, monkeypatch)

    push_partial_encryption(_environment(repo / "linked"))

    if marked:
        assert _flag(submodule, "real.secret") == "H"


def test_push_names_a_mark_in_an_index_git_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """git cannot read the index, so the lift fails, and git cannot say whether the file is
    still marked. push took that for no mark and passed. In a repository, it now fails."""
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    (repo / ".git" / "index").write_bytes(b"not an index")
    monkeypatch.chdir(repo)

    with pytest.raises(SkipWorktreeKeptError, match="git could not lift the mark"):
        push_partial_encryption(_environment(repo / "config"))


def test_push_fails_when_git_times_out_on_the_lift_and_on_every_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """git hangs: the lift times out, and so do reading the index and asking for the
    repository's root. get_git_root returns None on a timeout as it does outside every
    repository, and push took that for no repository and passed, while git may still hide
    the file. A timeout says nothing, so push now fails closed."""
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    environment = _environment(repo / "config")
    monkeypatch.chdir(repo)

    def hangs(args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(args, kwargs.get("timeout", 10))

    monkeypatch.setattr(subprocess, "run", hangs)  # every git envdrift runs here hangs
    monkeypatch.setattr("envdrift.utils.git.run_tool", hangs)

    with pytest.raises(SkipWorktreeKeptError, match="git could not lift the mark"):
        push_partial_encryption(environment)


def test_push_outside_every_repository_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No repository: git cannot lift or read a mark, and none hides the file."""
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))  # no repository above
    folder = tmp_path / "plain"
    folder.mkdir()
    (folder / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    push_partial_encryption(_environment(folder))


def test_push_with_no_git_to_run_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """git is not installed: it cannot lift the mark, and no git hides the file from push."""
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))
    monkeypatch.chdir(repo)

    push_partial_encryption(_environment(repo / "config"))


def test_push_names_a_mark_git_could_not_lift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Outside any hook, another git holds the index lock, so git cannot lift the mark.

    push ignored the failed lift and passed, while the mark stayed and git did not see the
    new ciphertext. It now names the file whenever the index git uses still marks it.
    """
    repo = _repo_tracking_a_secret(tmp_path)
    (repo / "config" / ".env.secret").write_text(_ENCRYPTED, encoding="utf-8")
    _git(repo, "update-index", "--skip-worktree", "--", "config/.env.secret")
    (repo / ".git" / "index.lock").write_text("", encoding="utf-8")  # another git holds it
    monkeypatch.chdir(repo)

    with pytest.raises(SkipWorktreeKeptError, match="git could not lift the mark"):
        push_partial_encryption(_environment(repo / "config"))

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

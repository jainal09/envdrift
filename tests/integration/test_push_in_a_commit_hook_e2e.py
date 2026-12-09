"""``push`` in a commit's hook does not call the new ciphertext ready to commit (#1092).

``pull-partial`` marks the decrypted secret file skip-worktree, and ``push`` lifts the mark
once the file is encrypted again, so that git sees the new ciphertext. Run from a
``pre-commit`` hook of ``git commit <path>``, git exports the index of that commit, a
temporary ``next-index-<pid>.lock`` it deletes afterwards, and the mark was lifted there
only. ``.git/index`` kept it, so ``git status`` showed nothing and the new ciphertext was
never committed, while push said "Push complete!". It now names the file, says why, and
exits 1, which stops the commit. The same holds for ``git commit -a``, whose ``index.lock``
git discards when a later hook aborts the commit.

The tests run the real ``envdrift`` CLI from a real git hook, with the real dotenvx binary.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from tests.helpers import native_path, write_hook

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    # git runs the hook's `envdrift` from PATH.
    pytest.mark.skipif(shutil.which("envdrift") is None, reason="envdrift not on PATH"),
]

# Built by concatenation so push protection never sees a whole secret literal.
_JWT_VALUE = "super-" + "secret-" + "key"
_NEW_VALUE = "rotated-" + "secret-" + "value"
_SECRET = "config/.env.production.secret"
_SECRETS_DIR = "secrets"
_SECRETS_ONLY_FILE = "secrets/.env.api"

_COMBINE_CONFIG = (
    "[partial_encryption]\nenabled = true\n\n"
    "[[partial_encryption.environments]]\n"
    'name = "production"\n'
    'clear_file = "config/.env.production.clear"\n'
    f'secret_file = "{_SECRET}"\n'
    'combined_file = "config/.env.production"\n'
)
_SECRETS_ONLY_CONFIG = (
    "[partial_encryption]\nenabled = true\n\n"
    "[[partial_encryption.environments]]\n"
    'name = "api"\n'
    "secrets_only = true\n"
    f'secrets_dir = "{_SECRETS_DIR}"\n'
    'pattern = ".env*"\n'
)
# lock wants a vault provider and a mapping. With --force it asks no vault.
_LOCK_CONFIG = (
    '[vault]\nprovider = "aws"\n\n[vault.aws]\nregion = "us-east-1"\n\n'
    '[encryption]\nbackend = "dotenvx"\n\n'
    "[[vault.sync.mappings]]\n"
    'secret_name = "svc-key"\nfolder_path = "svc"\nenvironment = "production"\n\n'
) + _COMBINE_CONFIG


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)


def _git(repo: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    result = _run(["git", "-c", "commit.gpgsign=false", *args], repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    return result


def _flag(repo: Path, env: dict[str, str], path: str) -> str:
    """The tag ``git ls-files -t`` gives ``path`` in ``.git/index``: S when it is marked."""
    return _git(repo, env, "ls-files", "-t", "--", path).stdout.split()[0]


def _commit_the_encrypted_secret(
    git_repo: Path,
    env: dict[str, str],
    *,
    secrets_only: bool = False,
    hook: str = "envdrift push",
) -> str:
    """Encrypt the secret file with ``envdrift push``, commit it, and return its path.

    Then ``pull-partial`` decrypts it and marks it skip-worktree in ``.git/index``, the
    file gets a new value, the ``pre-commit`` hook runs ``hook``, and ``a.txt`` has a
    change to commit.
    """
    lock = hook.startswith("envdrift lock")
    if secrets_only:
        secret = _SECRETS_ONLY_FILE
        (git_repo / _SECRETS_DIR).mkdir()
        (git_repo / "envdrift.toml").write_text(_SECRETS_ONLY_CONFIG, encoding="utf-8")
    else:
        secret = _SECRET
        (git_repo / "config").mkdir()
        (git_repo / "config" / ".env.production.clear").write_text(
            "DEBUG=false\n", encoding="utf-8"
        )
        config = _LOCK_CONFIG if lock else _COMBINE_CONFIG
        (git_repo / "envdrift.toml").write_text(config, encoding="utf-8")
    if lock:
        (git_repo / "svc").mkdir()
        (git_repo / "svc" / ".env.production").write_text("API_KEY=s1\n", encoding="utf-8")
        encrypt = _run(["envdrift", "encrypt", "svc/.env.production"], git_repo, env)
        assert encrypt.returncode == 0, encrypt.stdout + encrypt.stderr
        _git(git_repo, env, "add", "svc/.env.production")
    (git_repo / secret).write_text(f"JWT_SECRET={_JWT_VALUE}\n", encoding="utf-8")
    push = _run(["envdrift", "push"], git_repo, env)
    assert push.returncode == 0, push.stdout + push.stderr
    (git_repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(git_repo, env, "add", "envdrift.toml", ".gitignore", "a.txt", secret)
    if not secrets_only:
        _git(git_repo, env, "add", "config/.env.production.clear")
    _git(git_repo, env, "commit", "-q", "-m", "encrypted secret")
    pull = _run(["envdrift", "pull-partial"], git_repo, env)
    assert pull.returncode == 0, pull.stdout + pull.stderr
    assert _flag(git_repo, env, secret) == "S"
    with (git_repo / secret).open("a", encoding="utf-8") as handle:
        handle.write(f"NEW_SECRET={_NEW_VALUE}\n")
    write_hook(git_repo / ".git" / "hooks" / "pre-commit", f"#!/bin/sh\nexec {hook}\n")
    (git_repo / "a.txt").write_text("a\nb\n", encoding="utf-8")
    return secret


def _out(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).replace("│", " ").split())


def _assert_names_the_kept_mark(out: str, secret: str, index: str) -> None:
    """The error names the file, the index git gave the hook, and the two ways out."""
    # envdrift names the path as this OS writes it, and runs git in the file's folder.
    assert f"{native_path(secret)} is encrypted, but git may not see its new ciphertext" in out
    assert f"the index of the commit in progress ({index}" in out, out
    assert "Run `envdrift push` outside the commit" in out, out
    folder, name = secret.rsplit("/", 1)
    assert f"git -C {folder} update-index --no-skip-worktree {name}" in out, out


def _assert_push_outside_the_commit_lifts_the_mark(
    git_repo: Path, env: dict[str, str], secret: str
) -> None:
    """The way out the error gives: push outside the commit lifts the mark in ``.git/index``."""
    pushed = _run(["envdrift", "push"], git_repo, env)
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    assert _flag(git_repo, env, secret) == "H"
    assert f" M {secret}" in _git(git_repo, env, "status", "--porcelain").stdout


@pytest.mark.parametrize("secrets_only", [False, True], ids=["combine", "secrets-only"])
def test_push_in_a_partial_commits_hook_names_the_file_git_keeps_marked(
    git_repo: Path, integration_env: dict[str, str], secrets_only: bool
) -> None:
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    secret = _commit_the_encrypted_secret(git_repo, env, secrets_only=secrets_only)
    head = _git(git_repo, env, "rev-parse", "HEAD").stdout

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = _out(commit)
    assert commit.returncode != 0, out
    assert _git(git_repo, env, "rev-parse", "HEAD").stdout == head, "the commit went through"
    assert "Push complete" not in out, out
    # The file is encrypted, but .git/index keeps the mark, so git does not see it.
    text = (git_repo / secret).read_text(encoding="utf-8")
    assert _NEW_VALUE not in text
    assert "NEW_SECRET=" in text
    assert _flag(git_repo, env, secret) == "S"
    _assert_names_the_kept_mark(out, secret, "next-index-")

    _assert_push_outside_the_commit_lifts_the_mark(git_repo, env, secret)


@pytest.mark.parametrize("encrypted", [False, True], ids=["plaintext", "encrypted"])
def test_lock_in_a_partial_commits_hook_names_the_file_git_keeps_marked(
    git_repo: Path, integration_env: dict[str, str], encrypted: bool
) -> None:
    """``lock --all`` lifts the mark the same way, and exits 1 with the error. For a secret
    file that was encrypted already, but still marked, the error escaped lock as a traceback.

    The hook says how lock exited, so the test sees lock's own exit code, not only git's.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    secret = _commit_the_encrypted_secret(git_repo, env, hook="envdrift lock --all --force")
    write_hook(
        git_repo / ".git" / "hooks" / "pre-commit",
        '#!/bin/sh\nenvdrift lock --all --force\nstatus=$?\necho "lock exited $status"\n'
        "exit $status\n",
    )
    if encrypted:
        _assert_push_outside_the_commit_lifts_the_mark(git_repo, env, secret)
        _git(git_repo, env, "update-index", "--skip-worktree", "--", secret)

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = _out(commit)
    assert commit.returncode != 0, out
    assert "lock exited 1" in out, out
    assert "Traceback" not in out, out
    assert _NEW_VALUE not in (git_repo / secret).read_text(encoding="utf-8")
    assert _flag(git_repo, env, secret) == "S"
    _assert_names_the_kept_mark(out, secret, "next-index-")
    assert "encryption failed" not in out, out


def test_push_run_again_in_a_partial_commits_hook_still_stops_the_commit(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """A hook that runs push again when it fails: ``envdrift push || envdrift push``.

    The first push lifted the mark in the hook's index before it failed. The second one read
    that index, found no mark, said "Push complete!", and the commit went through, while
    ``.git/index`` still marked the file and git never saw the new ciphertext. A mark git
    keeps is now left in the hook's index too, so the second push stops the commit as well.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    secret = _commit_the_encrypted_secret(git_repo, env)
    write_hook(
        git_repo / ".git" / "hooks" / "pre-commit", "#!/bin/sh\nenvdrift push || envdrift push\n"
    )
    head = _git(git_repo, env, "rev-parse", "HEAD").stdout

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = _out(commit)
    assert commit.returncode != 0, out
    assert "Push complete" not in out, out
    assert _git(git_repo, env, "rev-parse", "HEAD").stdout == head, "the commit went through"
    assert out.count("is encrypted, but git may not see its new ciphertext") >= 2, out
    assert _flag(git_repo, env, secret) == "S"


def test_push_in_a_commit_a_hook_names_the_file_git_keeps_marked(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """``git commit -a`` gives its hook ``index.lock``, which git renames over ``.git/index``
    only when the commit completes. A later hook that aborts the commit (``commit-msg``,
    say) leaves ``.git/index`` with the mark, so the lift there is not reported as applied
    while ``.git/index`` still has the mark."""
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    secret = _commit_the_encrypted_secret(git_repo, env)

    commit = _run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "-a"], git_repo, env)

    out = _out(commit)
    assert commit.returncode != 0, out
    _assert_names_the_kept_mark(out, secret, "index.lock)")
    assert _flag(git_repo, env, secret) == "S"

    _assert_push_outside_the_commit_lifts_the_mark(git_repo, env, secret)
    # With the mark lifted first, the hook's push has none to lift, and the commit takes
    # the new ciphertext.
    commit = _run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "-a"], git_repo, env)
    assert commit.returncode == 0, _out(commit)
    assert secret in _git(git_repo, env, "show", "--name-only", "--format=", "HEAD").stdout


def test_push_in_a_plain_commits_hook_lifts_the_mark(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """A plain ``git commit`` gives its hooks ``.git/index`` itself, whose lift lasts."""
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    secret = _commit_the_encrypted_secret(git_repo, env)
    _git(git_repo, env, "add", "a.txt")

    commit = _run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "x"], git_repo, env)

    out = _out(commit)
    assert commit.returncode == 0, out
    assert "Push complete" in out, out
    assert _flag(git_repo, env, secret) == "H"
    assert f" M {secret}" in _git(git_repo, env, "status", "--porcelain").stdout


def _commit_all_but_the_secret(git_repo: Path, env: dict[str, str]) -> None:
    """Commit the config, the clear file and ``a.txt``, but not the secret file.

    push encrypts the secret file first. Then the pre-commit hook runs ``envdrift push``,
    and ``a.txt`` has a change to commit.
    """
    (git_repo / "config").mkdir()
    (git_repo / "config" / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    (git_repo / "envdrift.toml").write_text(_COMBINE_CONFIG, encoding="utf-8")
    (git_repo / _SECRET).write_text(f"JWT_SECRET={_JWT_VALUE}\n", encoding="utf-8")
    push = _run(["envdrift", "push"], git_repo, env)
    assert push.returncode == 0, push.stdout + push.stderr
    (git_repo / "a.txt").write_text("a\n", encoding="utf-8")
    clear = "config/.env.production.clear"
    _git(git_repo, env, "add", "envdrift.toml", ".gitignore", "a.txt", clear)
    _git(git_repo, env, "commit", "-q", "-m", "no secret yet")
    write_hook(git_repo / ".git" / "hooks" / "pre-commit", "#!/bin/sh\nexec envdrift push\n")
    (git_repo / "a.txt").write_text("a\nb\n", encoding="utf-8")


def _stage_and_mark_the_secret(git_repo: Path, env: dict[str, str]) -> None:
    """Stage the secret file in the index ``env`` names, and mark it, as pull-partial does.

    The file then gets a new value, in plaintext.
    """
    _git(git_repo, env, "add", _SECRET)  # staged, never committed
    pull = _run(["envdrift", "pull-partial"], git_repo, env)
    assert pull.returncode == 0, pull.stdout + pull.stderr
    assert _flag(git_repo, env, _SECRET) == "S"
    with (git_repo / _SECRET).open("a", encoding="utf-8") as handle:
        handle.write(f"NEW_SECRET={_NEW_VALUE}\n")


def _commit_a_txt_is_stopped(git_repo: Path, env: dict[str, str]) -> str:
    """``git commit -m x -- a.txt``, with ``env``: its hook's push stops it, as it cannot check
    the index git keeps. Returns the output."""
    head = _git(git_repo, env, "rev-parse", "HEAD").stdout
    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "--", "a.txt"], git_repo, env
    )
    out = _out(commit)
    assert commit.returncode != 0, out
    assert "Push complete" not in out, out
    assert _git(git_repo, env, "rev-parse", "HEAD").stdout == head, "the commit went through"
    assert f"{native_path(_SECRET)} is encrypted, but envdrift cannot check" in out, out
    assert "(next-index-" in out, out
    return out


def _assert_head_holds_the_new_ciphertext(git_repo: Path, env: dict[str, str]) -> None:
    committed = _git(git_repo, env, "show", f"HEAD:{_SECRET}").stdout
    assert committed == (git_repo / _SECRET).read_text(encoding="utf-8")
    assert "NEW_SECRET=" in committed
    assert _NEW_VALUE not in committed


def test_push_in_a_partial_commits_hook_names_a_staged_files_mark(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """The secret file is staged but was never committed, and ``.git/index`` marks it.

    git builds the hook's index of ``git commit <path>`` from HEAD and the paths named, so
    that index has no entry for the file. push took the missing entry for a missing mark, and
    the commit went through while ``.git/index`` went on hiding the new ciphertext behind the
    staged, older one. Now push stops the commit. The first way out the error gives then
    works: push outside the commit, stage the file, and commit with no paths, whose hook gets
    the index git keeps.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    _commit_all_but_the_secret(git_repo, env)
    _stage_and_mark_the_secret(git_repo, env)

    out = _commit_a_txt_is_stopped(git_repo, env)

    assert f"`git add {native_path(_SECRET)}`, and run `git commit` with no paths" in out, out
    assert _flag(git_repo, env, _SECRET) == "S"
    pushed = _run(["envdrift", "push"], git_repo, env)
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    _git(git_repo, env, "add", _SECRET, "a.txt")
    commit = _run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "y"], git_repo, env)
    assert commit.returncode == 0, _out(commit)
    _assert_head_holds_the_new_ciphertext(git_repo, env)


def test_push_in_a_partial_commits_hook_cannot_check_an_untracked_file(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """An untracked secret file: the hook's index has no entry for it, and nor may the index
    git keeps. The hook cannot read that one, so push stops the commit. The second way out
    then works: push outside the commit, stage the file, and name it in the commit."""
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    _commit_all_but_the_secret(git_repo, env)
    with (git_repo / _SECRET).open("a", encoding="utf-8") as handle:
        handle.write(f"NEW_SECRET={_NEW_VALUE}\n")

    out = _commit_a_txt_is_stopped(git_repo, env)

    assert f"`git commit -- {native_path(_SECRET)} <your paths>`" in out, out
    pushed = _run(["envdrift", "push"], git_repo, env)
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    _git(git_repo, env, "add", _SECRET)
    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "y", "--", _SECRET, "a.txt"],
        git_repo,
        env,
    )
    assert commit.returncode == 0, _out(commit)
    _assert_head_holds_the_new_ciphertext(git_repo, env)


@pytest.mark.parametrize("stale_lock", [False, True], ids=["no-lock", "stale-index-lock"])
def test_push_in_a_partial_commits_hook_cannot_check_an_index_of_the_users_own(
    git_repo: Path,
    integration_env: dict[str, str],
    tmp_path_factory: pytest.TempPathFactory,
    stale_lock: bool,
) -> None:
    """``GIT_INDEX_FILE=<own> git commit -m x -- a.txt``, where that index stages the secret
    file, never committed, and marks it skip-worktree.

    git gives the hook next-index-<pid>.lock, which has no entry for the file, and holds
    ``<own>.lock``, which the hook cannot see. push asked ``.git/index``, which does not list
    the file, and the commit went through while ``<own>`` kept the mark. A stale
    ``.git/index.lock`` (``stale-index-lock``) is no sign of the index git keeps either, and
    with one there push asked it and passed. Now push stops the commit, and the second way
    out the error gives works with that GIT_INDEX_FILE.
    """
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    _commit_all_but_the_secret(git_repo, env)
    own = {**env, "GIT_INDEX_FILE": str(tmp_path_factory.mktemp("index") / "staging")}
    _git(git_repo, own, "read-tree", "HEAD")
    _stage_and_mark_the_secret(git_repo, own)
    lock = git_repo / ".git" / "index.lock"
    if stale_lock:  # left by a git that crashed, say: a copy of .git/index
        shutil.copyfile(git_repo / ".git" / "index", lock)

    _commit_a_txt_is_stopped(git_repo, own)

    assert _flag(git_repo, own, _SECRET) == "S"
    lock.unlink(missing_ok=True)
    pushed = _run(["envdrift", "push"], git_repo, own)
    assert pushed.returncode == 0, pushed.stdout + pushed.stderr
    assert _flag(git_repo, own, _SECRET) == "H"
    _git(git_repo, own, "add", _SECRET)
    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "y", "--", _SECRET, "a.txt"],
        git_repo,
        own,
    )
    assert commit.returncode == 0, _out(commit)
    _assert_head_holds_the_new_ciphertext(git_repo, env)


def test_push_in_a_partial_commits_hook_with_no_mark_to_lift_passes(
    git_repo: Path, integration_env: dict[str, str]
) -> None:
    """With no mark anywhere, there is nothing for git to keep: the commit goes through."""
    env = {**integration_env, "COLUMNS": "1000"}  # no path in a message is folded
    secret = _commit_the_encrypted_secret(git_repo, env)
    _assert_push_outside_the_commit_lifts_the_mark(git_repo, env, secret)
    _git(git_repo, env, "commit", "-q", "-m", "rotated", "--", secret)
    (git_repo / "a.txt").write_text("a\nb\nc\n", encoding="utf-8")

    commit = _run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "x", "a.txt"], git_repo, env
    )

    out = _out(commit)
    assert commit.returncode == 0, out
    assert "Push complete" in out, out
    assert _flag(git_repo, env, secret) == "H"

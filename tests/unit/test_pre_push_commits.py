"""The pre-push hook's check of the commits being pushed (#1168).

``envdrift lock --check`` reads the working tree, so a plaintext commit made with
``git commit --no-verify`` reached the remote once a later commit encrypted the file again.
Every test drives real git in a temporary repository.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.integrations import hook_check
from envdrift.integrations.hook_check import (
    PushRangeError,
    check_direct_hooks,
    install_direct_hooks,
    plaintext_files_in_commits,
    pushed_commits,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

_ZERO = "0" * 40
_PLAIN = "API_KEY=supersecret123\n"
_ENCRYPTED = 'DOTENV_PUBLIC_KEY="02ab"\nAPI_KEY="encrypted:BDqk3x8m"\n'
_SOPS = "API_KEY=ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops_version=3.9.0\n"
# An encrypted file a new variable was appended to: `lock --check` refuses it as "partially
# encrypted, plaintext values remain".
_PARTLY = _ENCRYPTED + "NEW_DB_PASSWORD=hunter2-plaintext\n"


def _git(*args: str) -> str:
    result = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args], capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def _commit(files: Mapping[str, str | bytes | None], message: str = "change") -> str:
    """Commit ``files`` (None deletes one) in the current repository; return the commit."""
    for name, content in files.items():
        path = Path(name)
        if content is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    _git("add", "--all", "--force")
    _git("commit", "-q", "--allow-empty", "-m", message)
    return _git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A git repository that is the current directory, as it is for a hook."""
    monkeypatch.chdir(tmp_path)
    _git("init", "-q", ".")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test User")
    return tmp_path


def _push_line(local: str, remote: str = _ZERO) -> str:
    return f"refs/heads/main {local} refs/heads/main {remote}\n"


def test_a_plaintext_commit_under_an_encrypted_head_is_found(repo: Path) -> None:
    first = _commit({"svc/.env.production": _ENCRYPTED})
    plaintext = _commit({"svc/.env.production": _PLAIN})
    head = _commit({"svc/.env.production": _ENCRYPTED})

    commits = pushed_commits(_push_line(head))

    assert commits == [head, plaintext, first]
    assert plaintext_files_in_commits(commits) == [
        f"commit {plaintext[:12]} holds the plaintext env file svc/.env.production"
    ]


def test_only_the_commits_the_remote_lacks_are_checked(repo: Path) -> None:
    pushed_before = _commit({".env.production": _PLAIN})
    head = _commit({".env.production": _ENCRYPTED})

    commits = pushed_commits(_push_line(head, pushed_before))

    assert commits == [head]
    assert plaintext_files_in_commits(commits) == []


def test_a_new_ref_sends_the_commits_on_no_tracking_ref_of_its_remote(repo: Path) -> None:
    """Another remote's refs say nothing about this one: what only it has is still sent.

    Every remote's refs were left out, so a plaintext commit already on ``origin`` went to
    a second remote unchecked: a private repository pushed to a public one.
    """
    on_origin = _commit({"README": "one\n"})
    _git("update-ref", "refs/remotes/origin/main", on_origin)
    head = _commit({"README": "two\n"})
    line = f"refs/heads/topic {head} refs/heads/topic {_ZERO}\n"

    assert pushed_commits(line, "origin") == [head]
    assert pushed_commits(line, "public") == [head, on_origin]
    # A push to a URL has no remote-tracking ref, and an older hook gives no name.
    assert pushed_commits(line, "../public.git") == [head, on_origin]
    assert pushed_commits(line) == [head, on_origin]


def test_a_remote_that_pushes_elsewhere_than_it_fetches_leaves_no_ref_out(repo: Path) -> None:
    """``remote.origin.pushurl`` sends a push to another repository than the refs are of.

    ``refs/remotes/origin/*`` say what the repository fetched from holds. With a ``pushurl``
    that names another one (a private repository mirrored to a public one), a plaintext
    commit the first already had went to the second unchecked. A ``pushurl`` that is one of
    the fetch URLs changes nothing.
    """
    on_origin = _commit({"README": "one\n"})
    _git("update-ref", "refs/remotes/origin/main", on_origin)
    head = _commit({"README": "two\n"})
    line = f"refs/heads/topic {head} refs/heads/topic {_ZERO}\n"
    _git("remote", "add", "origin", "../private.git")
    assert pushed_commits(line, "origin") == [head]

    _git("remote", "set-url", "--push", "origin", "../public.git")
    assert pushed_commits(line, "origin") == [head, on_origin]
    # The ref the push replaces is the destination's own: its commits are still left out.
    replaced = f"refs/heads/topic {head} refs/heads/topic {on_origin}\n"
    assert pushed_commits(replaced, "origin") == [head]

    _git("remote", "set-url", "--push", "origin", "../private.git")
    assert pushed_commits(line, "origin") == [head]


def test_a_commit_on_another_ref_of_the_remote_is_not_checked_again(repo: Path) -> None:
    """A teammate's commit on ``origin/main``, merged into a branch ``origin`` already has.

    Only the replaced ref's commits were left out, so the push of the branch was refused for
    a plaintext commit that was on the remote already, and not the user's to rewrite.
    """
    base = _commit({"README": "one\n"})
    _git("checkout", "-q", "-b", "feat")
    on_origin_feat = _commit({"app.py": "print()\n"})
    _git("checkout", "-q", "-B", "mate", base)
    _commit({".env.production": _PLAIN})
    on_origin_main = _commit({".env.production": _ENCRYPTED})
    _git("update-ref", "refs/remotes/origin/main", on_origin_main)
    _git("update-ref", "refs/remotes/origin/team/feat", on_origin_feat)
    _git("checkout", "-q", "feat")
    _git("merge", "-q", "--no-edit", "refs/remotes/origin/main")
    merge = _git("rev-parse", "HEAD")
    line = f"refs/heads/feat {merge} refs/heads/feat {on_origin_feat}\n"

    assert pushed_commits(line, "origin") == [merge]
    assert plaintext_files_in_commits(pushed_commits(line, "origin")) == []
    # Rebased onto origin/main and pushed with --force: the same commits are left out.
    assert pushed_commits(f"refs/heads/feat {merge} refs/heads/feat {_ZERO}\n", "origin") == [merge]
    # To another remote, the plaintext commit is one of the commits sent.
    assert len(plaintext_files_in_commits(pushed_commits(line, "public"))) == 1


def test_a_forced_push_over_a_commit_never_fetched_is_still_checked(repo: Path) -> None:
    """The remote's commit is not in this repository: the push is checked, not refused."""
    on_remote = _commit({"README": "one\n"})
    _git("update-ref", "refs/remotes/origin/main", on_remote)
    plaintext = _commit({".env.production": _PLAIN})
    never_fetched = "1234567890abcdef1234567890abcdef12345678"

    commits = pushed_commits(_push_line(plaintext, never_fetched), "origin")

    assert commits == [plaintext]
    assert len(plaintext_files_in_commits(commits)) == 1


def test_a_ref_name_with_a_no_break_space_is_read_whole(repo: Path) -> None:
    """git separates the four fields of a line with one space, and takes a no-break space in a name.

    Split at any whitespace, such a line had five fields, and the push of a clean branch
    was refused as unreadable. A line that ends in a carriage return is still read.
    """
    head = _commit({"README": "one\n"})
    ref = "refs/heads/release\u00a0candidate"

    assert pushed_commits(f"{ref} {head} {ref} {_ZERO}\n") == [head]
    assert pushed_commits(f"{ref} {head} {ref} {_ZERO}\r\n") == [head]
    with pytest.raises(PushRangeError, match="unreadable pre-push line"):
        pushed_commits(f"refs/heads/a b {head} refs/heads/a b {_ZERO}\n")


def test_a_deleted_ref_and_a_blank_line_send_nothing(repo: Path) -> None:
    head = _commit({"README": "one\n"})

    assert pushed_commits(f"\n(delete) {_ZERO} refs/heads/gone {head}\n") == []


@pytest.mark.parametrize(
    "line",
    [
        "refs/heads/main refs/heads/main",
        f"refs/heads/main --all refs/heads/main {_ZERO}",
        f"refs/heads/main {'f' * 40} refs/heads/main {_ZERO}",
    ],
    ids=["two-fields", "an-option-for-a-commit", "a-commit-git-does-not-have"],
)
def test_a_line_or_range_that_cannot_be_read_raises(repo: Path, line: str) -> None:
    _commit({"README": "one\n"})

    with pytest.raises(PushRangeError):
        pushed_commits(line)


def test_a_key_file_is_found_though_a_later_commit_deletes_it(repo: Path) -> None:
    with_key = _commit({"svc/.env.keys": "DOTENV_PRIVATE_KEY_PRODUCTION=abc\n"})
    head = _commit({"svc/.env.keys": None})

    assert plaintext_files_in_commits([head, with_key]) == [
        f"commit {with_key[:12]} holds the private key file svc/.env.keys"
    ]


def test_files_the_pre_commit_guard_lets_through_are_not_found(repo: Path) -> None:
    """Encrypted, example, clear, ignored and empty env files, with their config."""
    config = (
        '[guard]\nignore_paths = ["tests/**", "config/.env.dev"]\n\n'
        '[guard.ignore_rules]\n"unencrypted-env-file" = [".env.development"]\n\n'
        "[partial_encryption]\nenabled = true\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\nclear_file = "config/.env.public"\n'
        'secret_file = "config/.env.production.secret"\ncombined_file = "config/.env.production"\n'
    )
    head = _commit(
        {
            "envdrift.toml": config,
            ".env.production": _ENCRYPTED,
            ".env.staging": _SOPS,
            ".env.example": _PLAIN,
            ".env.staging.clear": "REGION=us-east-1\n",
            "config/.env.public": "REGION=us-east-1\n",
            "tests/fixtures/.env.test": _PLAIN,
            "deploy/config/.env.dev": _PLAIN,
            ".env.development": _PLAIN,
            ".env.local": "",
            "app/settings.py": 'API_KEY = "supersecret123"\n',
        }
    )

    assert plaintext_files_in_commits([head]) == []


@pytest.mark.parametrize("folder", ["packages/api", "vendor/app", "build", "env", "tmp/x"])
def test_an_env_file_in_a_folder_a_whole_tree_scan_skips_is_found(repo: Path, folder: str) -> None:
    """The scanner's own ignore patterns apply by file name, as they do to a staged file.

    ``guard --staged`` scans each staged file as its own scan path, so a path-shaped default
    such as ``packages/**`` or ``build/**`` never matches it, and the guard refuses the
    file. The pre-push check matched those against the repository path and let it through.
    """
    plaintext = _commit({f"{folder}/.env.production": _PLAIN, f"{folder}/.env.example": _PLAIN})

    assert plaintext_files_in_commits([plaintext]) == [
        f"commit {plaintext[:12]} holds the plaintext env file {folder}/.env.production"
    ]


def test_a_folder_the_config_ignores_is_still_let_through(repo: Path) -> None:
    """``[guard] ignore_paths`` matches the repository path, whatever the built-in ones do."""
    config = '[guard]\nignore_paths = ["vendor/**"]\n'
    head = _commit({"envdrift.toml": config, "vendor/app/.env.production": _PLAIN})

    assert plaintext_files_in_commits([head]) == []


def _partial_config(enabled: str) -> str:
    return (
        f"[partial_encryption]\nenabled = {enabled}\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\nclear_file = ".env.public"\n'
        'secret_file = ".env.production.secret"\ncombined_file = ".env.production"\n'
    )


def test_a_clear_file_is_found_when_partial_encryption_is_off(repo: Path) -> None:
    """A ``clear_file`` counts only with ``[partial_encryption] enabled``, as for the guard."""
    head = _commit({"envdrift.toml": _partial_config("false"), ".env.public": _PLAIN})

    assert plaintext_files_in_commits([head]) == [
        f"commit {head[:12]} holds the plaintext env file .env.public"
    ]


def test_pre_push_check_refuses_the_push_when_enabled_is_not_a_boolean(repo: Path) -> None:
    """The guard refuses ``enabled = "false"`` (#945): the push is refused, not let through."""
    head = _commit({"envdrift.toml": _partial_config('"false"'), ".env.public": _PLAIN})

    result = CliRunner().invoke(app, ["pre-push-check"], input=_push_line(head))

    out = " ".join(result.output.split())
    assert result.exit_code == 1, out
    assert "cannot check the commits being pushed" in out
    assert "[partial_encryption] enabled" in out


def test_a_binary_file_with_an_env_name_is_not_found(repo: Path) -> None:
    """gpg, age or openssl output under an env-like name: the guard skips a binary file.

    The check read every blob as UTF-8 text and took one with no encryption marker for
    plaintext, so a commit the pre-commit hook had passed could not be pushed.
    """
    binary = bytes(range(256)) * 3
    head = _commit({".env.production.gpg": binary, "backup.env": binary})

    assert plaintext_files_in_commits([head]) == []


def test_a_utf_16_env_file_is_read_as_the_guard_reads_it(repo: Path) -> None:
    """Notepad's "Unicode": plaintext is found, and an encrypted file is not taken for it."""
    head = _commit(
        {".env.production": _PLAIN.encode("utf-16"), ".env.staging": _ENCRYPTED.encode("utf-16")}
    )

    assert plaintext_files_in_commits([head]) == [
        f"commit {head[:12]} holds the plaintext env file .env.production"
    ]


def test_a_plaintext_value_added_to_an_encrypted_file_is_found(repo: Path) -> None:
    """One encrypted value does not make the file encrypted: `lock --check`'s test, per commit.

    A variable appended to an encrypted file passed the pre-commit hook; `lock --check`
    refused the push until the file was locked again, and then the commit that held the
    plaintext value went to the remote under the encrypted one.
    """
    first = _commit({".env.production": _ENCRYPTED})
    partly = _commit({".env.production": _PARTLY})
    head = _commit({".env.production": _ENCRYPTED + 'NEW_DB_PASSWORD="encrypted:BFx9"\n'})

    assert plaintext_files_in_commits([head, partly, first]) == [
        f"commit {partly[:12]} holds plaintext values in the partially encrypted env file "
        ".env.production"
    ]


def test_what_lock_check_accepts_in_an_encrypted_file_is_not_found(repo: Path) -> None:
    """A combined file's clear lines, a ``_PLAIN`` key, an empty value and SOPS's metadata."""
    head = _commit(
        {
            "envdrift.toml": _partial_config("true"),
            ".env.production": _PARTLY,
            ".env.staging": _ENCRYPTED + "REGION_PLAIN=us-east-1\nEMPTY=\n",
            ".env.development": "\ufeff" + _ENCRYPTED.replace("\n", "\r\n"),
            "svc/.env.production": _SOPS,
        }
    )

    assert plaintext_files_in_commits([head]) == []


def test_a_combined_file_counts_only_with_partial_encryption_on(repo: Path) -> None:
    head = _commit({"envdrift.toml": _partial_config("false"), ".env.production": _PARTLY})

    assert len(plaintext_files_in_commits([head])) == 1


def test_a_plain_key_is_found_where_dotenvx_does_not_leave_it_plain(repo: Path) -> None:
    """SOPS has no ``_PLAIN`` rule, and `lock --check` gives the key none with that backend."""
    config = '[encryption]\nbackend = "sops"\n'
    head = _commit(
        {"envdrift.toml": config, ".env.staging": _ENCRYPTED + "REGION_PLAIN=us-east-1\n"}
    )

    assert plaintext_files_in_commits([head]) == [
        f"commit {head[:12]} holds plaintext values in the partially encrypted env file .env.staging"
    ]


def test_a_plain_key_is_judged_by_the_envfile_of_its_own_commit(repo: Path) -> None:
    """dotenvx encrypts a ``_PLAIN`` key too in a project that holds an ``Envfile``.

    Today's checkout decided for every pushed commit. A ``_PLAIN`` value left plain under an
    Envfile was let through once a later commit removed the Envfile, and one that is plain
    by design was refused once a later commit added one. Each commit answers for itself.
    """
    plain = _ENCRYPTED + "TOKEN_PLAIN=hunter2\n"
    under_an_envfile = _commit({"Envfile": "*\n", ".env.staging": plain})
    envfile_removed = _commit({"Envfile": None, ".env.staging": plain + "REGION_PLAIN=eu\n"})
    envfile_added = _commit({"Envfile": "*\n", "README": "docs\n"})

    assert not (repo / "README").is_dir() and (repo / "Envfile").exists()
    assert plaintext_files_in_commits([under_an_envfile, envfile_removed, envfile_added]) == [
        f"commit {under_an_envfile[:12]} holds plaintext values in the partially encrypted "
        "env file .env.staging"
    ]


def test_the_commits_are_read_by_one_diff_tree_and_one_cat_file(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A git process for each commit, and each file, made a long first push take seconds.

    Minutes on Windows, where starting a process is slow. git's own trace names what ran.
    """
    commits = [
        _commit({f"svc{n}/.env.production": _PLAIN if n in (3, 7) else _ENCRYPTED})
        for n in range(10)
    ]
    trace = repo / ".git" / "trace2.json"
    monkeypatch.setenv("GIT_TRACE2_EVENT", str(trace))

    found = plaintext_files_in_commits(reversed(commits))

    assert found == [
        f"commit {commits[n][:12]} holds the plaintext env file svc{n}/.env.production"
        for n in (7, 3)
    ]
    events = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    # One cat-file reads the files, and one says which of the commits hold an Envfile.
    started = [e["argv"][1:3] for e in events if e["event"] == "start"]
    assert started == [
        ["diff-tree", "--stdin"],
        ["cat-file", "--batch"],
        ["cat-file", "--batch-check"],
    ]


def test_a_commit_or_a_file_git_cannot_read_refuses_the_push(repo: Path) -> None:
    """``diff-tree --stdin`` passes over a commit it does not have, and ``cat-file --batch``
    answers ``missing`` for a blob, both with exit 0: neither is taken for nothing to check."""
    head = _commit({".env.production": _PLAIN})
    blob = _git("rev-parse", f"{head}:.env.production")

    with pytest.raises(PushRangeError, match="did not list"):
        plaintext_files_in_commits([head, "f" * 40])
    blob_file = repo / ".git" / "objects" / blob[:2] / blob[2:]
    blob_file.chmod(0o600)  # git writes an object read-only, and Windows deletes no such file
    blob_file.unlink()
    with pytest.raises(PushRangeError, match=blob):
        plaintext_files_in_commits([head])


def test_no_commit_runs_no_git(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A push that only deletes refs sends no commit."""
    monkeypatch.setenv("PATH", "")

    assert plaintext_files_in_commits([]) == []


def test_a_mapped_env_file_with_its_own_name_is_found(repo: Path) -> None:
    config = (
        '[vault]\nprovider = "aws"\n\n[vault.aws]\nregion = "us-east-1"\n\n'
        "[[vault.sync.mappings]]\n"
        'secret_name = "key"\nfolder_path = "svc"\nenv_file = "settings.conf"\n'
    )
    files = {"svc/settings.conf": _PLAIN, "other.conf": _PLAIN, "svc/.env.prod.secret": _PLAIN}
    head = _commit({"envdrift.toml": config, **files})

    assert plaintext_files_in_commits([head]) == [
        f"commit {head[:12]} holds the plaintext env file svc/.env.prod.secret",
        f"commit {head[:12]} holds the plaintext env file svc/settings.conf",
    ]


def test_a_merge_is_judged_by_what_it_changes_itself(repo: Path) -> None:
    """A file a merge takes from a parent the remote already has is not found again."""
    base = _commit({"README": "one\n"})
    _git("checkout", "-q", "-b", "topic")
    _commit({"app.py": "print()\n"})
    _git("checkout", "-q", "-B", "upstream", base)
    on_remote = _commit({".env.legacy": _PLAIN})
    _git("checkout", "-q", "topic")
    _git("merge", "-q", "--no-edit", "upstream")
    merge = _git("rev-parse", "HEAD")

    commits = pushed_commits(f"refs/heads/topic {merge} refs/heads/topic {on_remote}\n")

    assert merge in commits and on_remote not in commits
    assert plaintext_files_in_commits(commits) == []


def test_pre_push_check_refuses_the_push_and_names_the_commit_and_file(repo: Path) -> None:
    plaintext = _commit({".env.production": _PLAIN})
    head = _commit({".env.production": _ENCRYPTED})

    result = CliRunner().invoke(app, ["pre-push-check"], input=_push_line(head))

    out = " ".join(result.output.split())
    assert result.exit_code == 1, out
    assert f"commit {plaintext[:12]} holds the plaintext env file .env.production" in out
    assert "rewrite those commits" in out


def test_pre_push_check_passes_a_push_of_encrypted_commits(repo: Path) -> None:
    head = _commit({".env.production": _ENCRYPTED})

    result = CliRunner().invoke(app, ["pre-push-check"], input=_push_line(head))

    assert result.exit_code == 0, result.output
    assert result.output == ""


def test_pre_push_check_refuses_a_push_it_cannot_read(repo: Path) -> None:
    _commit({".env.production": _ENCRYPTED})

    result = CliRunner().invoke(app, ["pre-push-check"], input="not a pre-push line\n")

    out = " ".join(result.output.split())
    assert result.exit_code == 1, out
    assert "cannot check the commits being pushed" in out
    assert "refusing push" in out


def test_pre_push_check_takes_the_remote_the_hook_is_given(repo: Path) -> None:
    """``envdrift pre-push-check -- "$1"``: the commits ``$1`` already has are not checked."""
    on_origin = _commit({".env.production": _PLAIN})
    _git("update-ref", "refs/remotes/origin/main", on_origin)
    head = _commit({".env.production": _ENCRYPTED})
    line = f"refs/heads/topic {head} refs/heads/topic {_ZERO}\n"

    to_origin = CliRunner().invoke(app, ["pre-push-check", "--", "origin"], input=line)
    to_public = CliRunner().invoke(app, ["pre-push-check", "--", "public"], input=line)

    assert to_origin.exit_code == 0, to_origin.output
    out = " ".join(to_public.output.split())
    assert to_public.exit_code == 1, out
    assert f"commit {on_origin[:12]} holds the plaintext env file .env.production" in out


def test_pre_push_check_without_a_remote_checks_every_commit_of_the_ref(repo: Path) -> None:
    """The hook of an envdrift that gave no remote still works, and lets nothing more through."""
    on_origin = _commit({".env.production": _PLAIN})
    _git("update-ref", "refs/remotes/origin/main", on_origin)
    head = _commit({".env.production": _ENCRYPTED})
    line = f"refs/heads/topic {head} refs/heads/topic {_ZERO}\n"

    result = CliRunner().invoke(app, ["pre-push-check"], input=line)

    out = " ".join(result.output.split())
    assert result.exit_code == 1, out
    assert f"commit {on_origin[:12]} holds the plaintext env file .env.production" in out


# The pre-push blocks older envdrifts wrote: the one that ran `lock --check` only, and the one
# that checked the pushed commits without the remote's name.
_LOCK_CHECK_ONLY_LINES = [
    "# >>> envdrift hook: pre-push",
    "if ! command -v envdrift >/dev/null 2>&1; then",
    '  echo "envdrift not found; aborting push" >&2',
    "  exit 1",
    "fi",
    "if ! envdrift lock --check; then",
    '  echo "envdrift: lock --check failed" >&2',
    "  exit 1",
    "fi",
    "# <<< envdrift hook: pre-push",
]
_NO_REMOTE_LINES = [line.replace(' -- "$1"', "") for line in hook_check._PRE_PUSH_HOOK_LINES]


@pytest.mark.parametrize("older", [_LOCK_CHECK_ONLY_LINES, _NO_REMOTE_LINES], ids=["lock", "refs"])
def test_an_older_pre_push_hook_is_out_of_date_and_replaced(
    tmp_path: Path, older: list[str]
) -> None:
    """The hook now gives the remote's name: an installed one without it is not current."""
    assert older != hook_check._PRE_PUSH_HOOK_LINES
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()
    hook = hooks_dir / "pre-push"
    hook.write_text("#!/bin/sh\n" + "\n".join(older) + '\ngit lfs pre-push "$@"\n')
    hook.chmod(0o755)

    assert check_direct_hooks(hooks_dir)["pre-push"] is False
    assert install_direct_hooks(hooks_dir)["pre-push"] is True

    assert check_direct_hooks(hooks_dir)["pre-push"] is True
    text = hook.read_text()
    assert text.count("# >>> envdrift hook: pre-push") == 1
    assert 'envdrift pre-push-check -- "$1"; then' in text
    assert text.endswith('git lfs pre-push "$@"\n')

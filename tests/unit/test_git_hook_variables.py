"""Tests for the git variables a hook exports, under which the repository lookups still answer
for the path's own repository (#915, #919)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

from envdrift.integrations.hook_check import plaintext_files_in_commits, pushed_commits
from envdrift.utils import git as git_utils
from envdrift.utils.git import (
    _hook_env,
    get_file_from_git,
    get_git_root,
    has_git_head,
    is_file_modified,
    is_file_tracked,
    is_git_repo,
    without_git_location,
)
from envdrift.utils.gitignore import ensure_gitignore_entries, unignored_paths

_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(cwd: Path, *args: str) -> None:
    config = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *config, *args], cwd=cwd, check=True, capture_output=True)


def _traced_repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A repository that tracks ``app.txt``, under GIT_INTERNAL_SUPER_PREFIX, and a trace2 log.

    git 2.40 and later ignore the variable, so each git that runs says what reached it: trace2
    logs the variables it is told to, here the super prefix and a probe every git gets.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "app.txt").write_text("hello\n")
    _git(repo, "add", "app.txt")
    _git(repo, "commit", "-qm", "init")
    events = tmp_path / "trace2.json"
    monkeypatch.setenv("GIT_INTERNAL_SUPER_PREFIX", "sub/")
    monkeypatch.setenv("ENVDRIFT_TEST_PROBE", "kept")
    monkeypatch.setenv("GIT_TRACE2_EVENT", str(events))
    monkeypatch.setenv("GIT_TRACE2_ENV_VARS", "GIT_INTERNAL_SUPER_PREFIX,ENVDRIFT_TEST_PROBE")
    return repo, events


def _super_prefixes_git_received(events: Path) -> list[str]:
    """The GIT_INTERNAL_SUPER_PREFIX each git in the trace2 log ``events`` got.

    The probe must be in the log too: then trace2 saw the git that ran.
    """
    logged = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines()]
    received = [(e["param"], e["value"]) for e in logged if e["event"] == "def_param"]
    assert ("ENVDRIFT_TEST_PROBE", "kept") in received, logged
    return [value for name, value in received if name == "GIT_INTERNAL_SUPER_PREFIX"]


class TestHookGitVariables:
    """The repository lookups answer for the path's repository, whatever a git hook exported.

    git exports GIT_DIR, GIT_INDEX_FILE and the like to its hooks (#915). is_file_tracked asks
    the index the hook was given unless it is passed ``without_git_location()``.
    """

    def test_without_git_location_drops_the_repository_variables_only(self):
        environ = {
            "GIT_DIR": "/hook/.git",
            "GIT_WORK_TREE": "/hook",
            "GIT_INDEX_FILE": "/hook/.git/index.lock",
            "GIT_COMMON_DIR": "/hook/.git",
            "GIT_AUTHOR_NAME": "t",
            "PATH": "/usr/bin",
        }

        assert without_git_location(environ) == {"GIT_AUTHOR_NAME": "t", "PATH": "/usr/bin"}

    def test_without_git_location_reads_os_environ_by_default(self, monkeypatch):
        monkeypatch.setenv("GIT_INDEX_FILE", "/hook/.git/index.lock")
        monkeypatch.setenv("ENVDRIFT_TEST_PROBE", "kept")

        environ = without_git_location()

        assert "GIT_INDEX_FILE" not in environ
        assert environ["ENVDRIFT_TEST_PROBE"] == "kept"

    @_needs_git
    def test_without_git_location_drops_each_variable_git_counts_as_a_repositorys(
        self, tmp_path: Path
    ):
        """``git rev-parse --local-env-vars`` lists them. To run in another repository, git drops
        them all but the command-line configuration, which it keeps."""
        listed = subprocess.run(
            ["git", "rev-parse", "--local-env-vars"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        configuration = {"GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"}

        kept = without_git_location(dict.fromkeys(listed, "x"))

        assert "GIT_OBJECT_DIRECTORY" in listed, listed
        assert set(kept) == configuration & set(listed)

    def test_without_git_location_drops_git_internal_super_prefix(self):
        """Git < 2.40 counts GIT_INTERNAL_SUPER_PREFIX among --local-env-vars (#1124)."""
        assert without_git_location({"GIT_INTERNAL_SUPER_PREFIX": "sub/", "PATH": "/bin"}) == {
            "PATH": "/bin"
        }

    @_needs_git
    @pytest.mark.parametrize(
        "lookup",
        [
            get_git_root,
            is_git_repo,
            has_git_head,
            lambda path: is_file_tracked(path / "app.txt", env=without_git_location()),
        ],
        ids=["get_git_root", "is_git_repo", "has_git_head", "is_file_tracked"],
    )
    def test_git_internal_super_prefix_does_not_reach_the_lookups_git(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookup
    ):
        """git < 2.40 refuses GIT_INTERNAL_SUPER_PREFIX in rev-parse and ls-files ("doesn't
        support --super-prefix"), so with it inherited the lookups failed, and get_git_root
        said there was no repository (#1124). The trace2 log says what reached each git."""
        repo, events = _traced_repository(tmp_path, monkeypatch)

        assert lookup(repo)

        assert _super_prefixes_git_received(events) == []

    @_needs_git
    @pytest.mark.parametrize("location", [{}, {"GIT_DIR": "repo/.git"}, {"GIT_DIR": "{repo}/.git"}])
    @pytest.mark.parametrize(
        "lookup",
        [
            lambda path: is_file_tracked(path / "app.txt"),
            lambda path: not is_file_modified(path / "app.txt"),
            lambda path: get_file_from_git(path / "app.txt") == "hello\n",
        ],
        ids=["is_file_tracked", "is_file_modified", "get_file_from_git"],
    )
    def test_git_internal_super_prefix_does_not_reach_a_hook_env_lookups_git(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookup, location: dict[str, str]
    ):
        """``_hook_env`` gave the git these lookups run this process's own environment, with no
        location variable set or with ones that name the file's repository (relative, then
        absolute), GIT_INTERNAL_SUPER_PREFIX included, and git < 2.40 refuses it in commands
        such as status and show (#1169). The trace2 log says what reached each git."""
        repo, events = _traced_repository(tmp_path, monkeypatch)
        monkeypatch.chdir(tmp_path)
        for name, value in location.items():
            monkeypatch.setenv(name, value.format(repo=repo))

        assert lookup(repo)

        assert _super_prefixes_git_received(events) == []

    def test_git_location_for_drops_the_super_prefix_when_no_location_variable_is_set(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """With no location variable exported, the environment was None: this process's own.

        That hands GIT_INTERNAL_SUPER_PREFIX to the git the partial-encryption commands run
        in the file's folder, and git < 2.40 refuses it in ``update-index`` (#1169).
        """
        for name in git_utils.GIT_LOCATION_VARIABLES:
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("GIT_INTERNAL_SUPER_PREFIX", "sub/")

        folder, env = git_utils.git_location_for(tmp_path / "app.txt")

        assert folder == tmp_path
        assert env is not None and "GIT_INTERNAL_SUPER_PREFIX" not in env
        monkeypatch.delenv("GIT_INTERNAL_SUPER_PREFIX")
        assert git_utils.git_location_for(tmp_path / "app.txt") == (tmp_path, None)

    @_needs_git
    def test_git_internal_super_prefix_does_not_reach_the_pre_push_checks_git(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """The check of the pushed commits runs rev-list, config, diff-tree and cat-file itself.

        They got this process's environment, the prefix included, which git < 2.40 refuses:
        a push from a submodule was refused for a range git would not list (#1169).
        """
        repo, events = _traced_repository(tmp_path, monkeypatch)
        monkeypatch.chdir(repo)
        (repo / ".env.production").write_text("API_KEY=plaintext\n")
        _git(repo, "add", ".env.production")
        _git(repo, "commit", "-qm", "plaintext")
        head = subprocess.run(  # nosec B603 B607
            ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
        ).stdout.strip()
        events.unlink()  # only the check's own git is asked about

        commits = pushed_commits(f"refs/heads/main {head} refs/heads/main {'0' * 40}\n", "origin")
        found = plaintext_files_in_commits(commits)

        assert len(commits) == 2
        assert len(found) == 1 and ".env.production" in found[0], found
        assert _super_prefixes_git_received(events) == []

    @_needs_git
    def test_lookups_answer_for_another_repository_from_a_push_hook(
        self, tmp_path: Path, monkeypatch
    ):
        """git runs a hook of ``git push`` (pre-receive, update) in the receiving repository, with
        GIT_DIR=. and the objects being received: GIT_OBJECT_DIRECTORY, and the repository's own
        as GIT_ALTERNATE_OBJECT_DIRECTORIES. Inherited, they made git read another repository's
        objects from there, where it found no HEAD commit and no file."""
        receiving = tmp_path / "receiving.git"
        _git(tmp_path, "init", "-q", "--bare", str(receiving))
        incoming = receiving / "objects" / "tmp_objdir-incoming-test"
        incoming.mkdir()
        other = tmp_path / "other"
        other.mkdir()
        _git(other, "init", "-q")
        (other / "app.txt").write_text("hello\n")
        _git(other, "add", "app.txt")
        _git(other, "commit", "-qm", "init")
        monkeypatch.setenv("GIT_DIR", ".")
        monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(incoming))
        monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", str(receiving / "objects"))
        monkeypatch.setenv("GIT_QUARANTINE_PATH", str(incoming))
        monkeypatch.chdir(receiving)

        assert has_git_head(other) is True
        assert get_file_from_git(other / "app.txt") == "hello\n"

    @_needs_git
    @pytest.mark.parametrize("exported", ["GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE"])
    def test_a_submodules_key_file_is_ignored_in_the_submodule_from_a_superproject_hook(
        self, tmp_path: Path, monkeypatch, exported: str
    ):
        """Each key file's entry goes in, and is checked in, the repository that would stage it:
        the submodule, which the superproject's hook variables do not name."""
        upstream = tmp_path / "upstream"
        upstream.mkdir()
        _git(upstream, "init", "-q")
        _git(upstream, "commit", "-q", "--allow-empty", "-m", "init")
        superproject = tmp_path / "super"
        superproject.mkdir()
        _git(superproject, "init", "-q")
        allow_local = ("-c", "protocol.file.allow=always")
        _git(superproject, *allow_local, "submodule", "add", "-q", "../upstream", "sub")
        superproject = superproject.resolve()
        submodule = superproject / "sub"
        key_file = submodule / "config" / ".env.keys"
        key_file.parent.mkdir()
        key_file.write_text("DOTENV_PRIVATE_KEY=k\n")
        git_dir = superproject / ".git"
        if exported == "GIT_INDEX_FILE":  # git commit -a in the superproject
            monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "index"))
        else:
            monkeypatch.setenv("GIT_DIR", str(git_dir))
            if exported == "GIT_WORK_TREE":
                monkeypatch.setenv("GIT_WORK_TREE", str(superproject))
        monkeypatch.chdir(superproject)

        assert ensure_gitignore_entries([key_file]) == ["config/.env.keys"]
        assert (submodule / ".gitignore").read_text() == "config/.env.keys\n"
        assert not (superproject / ".gitignore").exists()
        assert unignored_paths([key_file]) == []

    def test_lookups_in_a_linked_worktree_answer_for_the_worktree(
        self, tmp_path: Path, monkeypatch
    ):
        """In a linked worktree, git exports an absolute GIT_DIR and GIT_INDEX_FILE to each hook.

        With GIT_DIR set, git took the directory it ran in as the top of the work tree, so the
        root of ``src`` was ``src`` itself and its tracked file read as untracked.
        """
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        _git(repo, "init", "-q")
        (repo / "src" / "app.txt").write_text("hello\n")
        _git(repo, "add", "src/app.txt")
        _git(repo, "commit", "-qm", "init")
        worktree = tmp_path / "worktree"
        _git(repo, "worktree", "add", "-q", str(worktree))
        git_dir = Path((worktree / ".git").read_text().split(":", 1)[1].strip())
        monkeypatch.setenv("GIT_DIR", str(git_dir))
        monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "index"))

        assert get_git_root(worktree / "src") == worktree.resolve()
        assert is_file_tracked(worktree / "src" / "app.txt") is True

    def test_lookups_answer_for_the_path_under_another_repositorys_variables(
        self, tmp_path: Path, monkeypatch
    ):
        """GIT_DIR and GIT_INDEX_FILE of another repository do not change the answers."""
        hook = tmp_path / "hook"
        hook.mkdir()
        _git(hook, "init", "-q")
        scanned = tmp_path / "scanned"
        scanned.mkdir()
        _git(scanned, "init", "-q")
        (scanned / "app.txt").write_text("hello\n")
        _git(scanned, "add", "app.txt")
        _git(scanned, "commit", "-qm", "init")
        monkeypatch.setenv("GIT_DIR", str(hook / ".git"))
        monkeypatch.setenv("GIT_INDEX_FILE", str(hook / ".git" / "index"))

        assert is_git_repo(scanned) is True
        assert has_git_head(scanned) is True
        assert is_file_tracked(scanned / "app.txt", env=without_git_location()) is True

    def test_is_file_tracked_asks_the_index_a_hook_exported_by_default(
        self, tmp_path: Path, monkeypatch
    ):
        """Smart encryption restores a file into the index a git hook exported, so it asks that one.

        ``without_git_location()`` asks the index of the file's own repository.
        """
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / "app.txt").write_text("hello\n")
        (repo / "other.txt").write_text("hello\n")
        _git(repo, "add", "app.txt")
        hook_index = repo / ".git" / "hook-index"
        subprocess.run(
            ["git", "add", "other.txt"],
            cwd=repo,
            env={**os.environ, "GIT_INDEX_FILE": str(hook_index)},
            check=True,
            capture_output=True,
        )
        monkeypatch.setenv("GIT_INDEX_FILE", str(hook_index))

        assert is_file_tracked(repo / "other.txt") is True
        assert is_file_tracked(repo / "app.txt") is False
        assert is_file_tracked(repo / "other.txt", env=without_git_location()) is False
        assert is_file_tracked(repo / "app.txt", env=without_git_location()) is True

    def test_helpers_answer_for_another_repository_from_a_worktree_hook(
        self, tmp_path: Path, monkeypatch
    ):
        """A linked worktree's hook exports an absolute GIT_DIR and GIT_INDEX_FILE (#919).

        For a file of another repository, get_file_from_git read the hook repository's commit,
        and is_file_tracked its index.
        """
        hook_repo, other = tmp_path / "hook", tmp_path / "other"
        for repo, content in ((hook_repo, "hook\n"), (other, "other\n")):
            repo.mkdir()
            _git(repo, "init", "-q")
            (repo / "app.txt").write_text(content)
            _git(repo, "add", "app.txt")
            _git(repo, "commit", "-qm", "init")
        (other / "own.txt").write_text("own\n")
        _git(other, "add", "own.txt")
        worktree = tmp_path / "worktree"
        _git(hook_repo, "worktree", "add", "-q", str(worktree))
        git_dir = Path((worktree / ".git").read_text().split(":", 1)[1].strip())
        monkeypatch.setenv("GIT_DIR", str(git_dir))
        monkeypatch.setenv("GIT_INDEX_FILE", str(git_dir / "index"))

        assert get_file_from_git(other / "app.txt") == "other\n"
        assert is_file_tracked(other / "own.txt") is True

    def test_ensure_gitignore_entries_reads_the_excludes_of_the_files_repository(
        self, tmp_path: Path, monkeypatch
    ):
        """Under another repository's GIT_DIR, git check-ignore read that repository's excludes.

        A key file they listed counted as ignored, so it was left out of its own repository's
        .gitignore (#919).
        """
        hook_repo, other = tmp_path / "hook", tmp_path / "other"
        for repo in (hook_repo, other):
            repo.mkdir()
            _git(repo, "init", "-q")
        with (hook_repo / ".git" / "info" / "exclude").open("a") as exclude:
            exclude.write(".env.keys\n")
        (other / ".env.keys").write_text("DOTENV_PRIVATE_KEY=k\n")
        monkeypatch.setenv("GIT_DIR", str(hook_repo / ".git"))

        assert ensure_gitignore_entries([other / ".env.keys"]) == [".env.keys"]
        assert (other / ".gitignore").read_text() == ".env.keys\n"

    def test_git_dirs_is_no_answer_when_git_cannot_start(self, tmp_path: Path, monkeypatch):
        """An OSError other than a missing git (a PermissionError, say) is no answer, not a crash.

        ``_git_dirs`` caught only a missing git and a timeout, so any other OSError escaped
        ``git_location_for``, and the skip-worktree mark that pull sets on each file.
        """
        from envdrift.utils import git as git_utils

        def _refuse(*args, **kwargs):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(git_utils, "run_tool", _refuse)

        assert git_utils._git_dirs(tmp_path, {}) is None

    def test_hook_env_drops_the_variables_when_git_cannot_place_the_repository(
        self, tmp_path: Path, monkeypatch
    ):
        """Unable to tell which repository the variables name, git runs without them."""
        monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "index.lock"))

        env = _hook_env(tmp_path)

        assert env is not None
        assert "GIT_INDEX_FILE" not in env

    @pytest.mark.parametrize(
        "runs_in",
        [
            "the repository",
            "another repository, whose GIT_DIR names the repository",
            "a directory outside every repository",
            pytest.param(
                "a working directory that is gone",
                marks=pytest.mark.skipif(
                    sys.platform == "win32", reason="Windows cannot remove a working directory"
                ),
            ),
        ],
    )
    def test_hook_env_keeps_an_alternate_index_of_the_repository(
        self, tmp_path: Path, monkeypatch, runs_in: str
    ):
        """An index the user set outside every git directory, which git exports to the hook too.

        It is the repository's when the hook runs in it or GIT_DIR names it, and nothing ties it to
        another repository when the hook runs outside every one.
        """
        repo, other = tmp_path / "repo", tmp_path / "other"
        for directory in (repo, other):
            directory.mkdir()
            _git(directory, "init", "-q")
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "alternate" / "index.lock"))
        if runs_in == "the repository":
            monkeypatch.chdir(repo)
        elif runs_in.startswith("another repository"):
            monkeypatch.setenv("GIT_DIR", str(repo / ".git"))
            monkeypatch.chdir(other)
        else:
            monkeypatch.chdir(elsewhere)
            if runs_in == "a working directory that is gone":
                elsewhere.rmdir()

        assert _hook_env(repo) is None

    def test_hook_env_drops_an_alternate_index_for_another_repository(
        self, tmp_path: Path, monkeypatch
    ):
        """The hook runs in its own repository: a file of another one gets that one's index."""
        hook_repo, other = tmp_path / "hook", tmp_path / "other"
        for repo in (hook_repo, other):
            repo.mkdir()
            _git(repo, "init", "-q")
        monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "alternate" / "index.lock"))
        monkeypatch.chdir(hook_repo)

        env = _hook_env(other)

        assert env is not None
        assert "GIT_INDEX_FILE" not in env

    def test_hook_env_places_an_index_by_the_git_directory_above_it(
        self, tmp_path: Path, monkeypatch
    ):
        """An index in a subdirectory of a git directory is that repository's, wherever git runs.

        Only the index's own directory was checked: deeper in another repository's git directory,
        it passed for an alternate index of the repository the hook runs in, and the reverse.
        """
        hook_repo, other = tmp_path / "hook", tmp_path / "other"
        for repo in (hook_repo, other):
            repo.mkdir()
            _git(repo, "init", "-q")
        monkeypatch.setenv("GIT_INDEX_FILE", str(hook_repo / ".git" / "tmp" / "index"))
        monkeypatch.chdir(other)

        env = _hook_env(other)

        assert env is not None
        assert "GIT_INDEX_FILE" not in env, "another repository's index was kept"
        assert _hook_env(hook_repo) is None, "the repository's own index was dropped"

    def test_hook_env_reads_a_relative_index_as_the_hooks_git_does(
        self, tmp_path: Path, monkeypatch
    ):
        """A relative GIT_INDEX_FILE names an index of the hook's repository, not the file's.

        It was read against the file's repository: in a repository nested in the hook's, the
        hook's ``.git/index.lock`` passed for the nested repository's, which has none, so its
        tracked file read as untracked.
        """
        hook_repo = tmp_path / "hook"
        nested = hook_repo / "nested"
        nested.mkdir(parents=True)
        for repo in (hook_repo, nested):
            _git(repo, "init", "-q")
        (nested / ".env").write_text("A=1\n")
        _git(nested, "add", ".env")
        monkeypatch.setenv("GIT_INDEX_FILE", ".git/index.lock")
        monkeypatch.chdir(hook_repo)

        assert is_file_tracked(nested / ".env") is True

    @pytest.mark.parametrize("git_dir_set", [False, True], ids=["discovered", "GIT_DIR"])
    def test_hook_env_hands_git_a_relative_index_as_an_absolute_one(
        self, tmp_path: Path, monkeypatch, git_dir_set: bool
    ):
        """From a subdirectory, git reads a relative GIT_INDEX_FILE against the top of the work
        tree, and under GIT_DIR against the subdirectory, which it takes for the top then.

        A kept index went as it was to git run in the repository, which read it against the
        repository: under GIT_DIR, another index.
        """
        repo = tmp_path / "repo"
        (repo / "sub").mkdir(parents=True)
        _git(repo, "init", "-q")
        (repo / "app.txt").write_text("hello\n")
        index = repo / "sub" / "index" if git_dir_set else repo / "index"
        subprocess.run(
            ["git", "add", "app.txt"],
            cwd=repo,
            env={**without_git_location(), "GIT_INDEX_FILE": str(index)},
            check=True,
            capture_output=True,
        )
        if git_dir_set:
            monkeypatch.setenv("GIT_DIR", str(repo / ".git"))
        monkeypatch.setenv("GIT_INDEX_FILE", "index")
        monkeypatch.chdir(repo / "sub")

        env = _hook_env(repo)

        assert env is not None
        assert Path(env["GIT_INDEX_FILE"]).resolve() == index.resolve()
        assert is_file_tracked(repo / "app.txt") is True

    @pytest.mark.parametrize(
        "runs_in",
        [
            "a directory outside every repository",
            pytest.param(
                "a working directory that is gone",
                marks=pytest.mark.skipif(
                    sys.platform == "win32", reason="Windows cannot remove a working directory"
                ),
            ),
        ],
    )
    def test_hook_env_drops_a_relative_value_git_cannot_place(
        self, tmp_path: Path, monkeypatch, runs_in: str
    ):
        """Where git finds no repository, a relative value names no index git would read."""
        repo, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
        for directory in (repo, elsewhere):
            directory.mkdir()
        _git(repo, "init", "-q")
        monkeypatch.setenv("GIT_INDEX_FILE", ".git/index")
        monkeypatch.chdir(elsewhere)
        if runs_in == "a working directory that is gone":
            elsewhere.rmdir()

        env = _hook_env(repo)

        assert env is not None
        assert "GIT_INDEX_FILE" not in env

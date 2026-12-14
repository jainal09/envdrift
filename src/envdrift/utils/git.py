"""Git utilities for envdrift.

This module provides helpers for interacting with Git to support
smart encryption that avoids unnecessary re-encryption when content
is unchanged.
"""

from __future__ import annotations

import os
import subprocess  # nosec B404
from collections.abc import Mapping
from pathlib import Path, PurePath

from envdrift.utils.deadline import run_tool

# git exports these to its hooks (githooks(5)). In a linked worktree they are absolute, and
# ``git commit -a`` or ``git commit <path>`` points GIT_INDEX_FILE at the index it is about to
# commit. A git run for some other path inherits them, and reads the hook's repository, index or
# work tree instead of that path's, or writes there (#915, #916).
GIT_LOCATION_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")

# The other variables git counts as local to a repository (``git rev-parse --local-env-vars``),
# but for the command-line configuration (GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT): to run in
# another repository, a submodule say, git drops them with the location variables and keeps that
# configuration. A hook of ``git push`` (pre-receive, update) gets GIT_OBJECT_DIRECTORY and
# GIT_ALTERNATE_OBJECT_DIRECTORIES with GIT_DIR. Inherited, they had git look for another
# repository's objects among the hook repository's: it found no HEAD commit there, and no file.
# git before 2.40 lists GIT_INTERNAL_SUPER_PREFIX too, and refuses it in rev-parse, ls-files and
# check-ignore ("doesn't support --super-prefix"), so with it inherited each lookup failed
# (#1124). Later git ignores it.
_OTHER_REPOSITORY_VARIABLES = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_GRAFT_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INTERNAL_SUPER_PREFIX",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
)
_REPOSITORY_VARIABLES = frozenset((*GIT_LOCATION_VARIABLES, *_OTHER_REPOSITORY_VARIABLES))

# Every subprocess call in this module pins ``encoding="utf-8"`` with
# ``errors="surrogateescape"``: ``text=True`` alone decodes git's output with the
# platform locale codec — cp1252 on Windows, US-ASCII under LC_ALL=C — which
# mangles non-ASCII repo paths / file content or raises an uncaught
# ``UnicodeDecodeError`` (#453). Git emits UTF-8 on every platform, so pin the
# codec; ``surrogateescape`` (not ``replace``) round-trips raw non-UTF-8 filename
# bytes exactly, matching how the OS surfaces such paths to Python, instead of
# rewriting them and corrupting the returned path.


class GitError(Exception):
    """Error executing git command."""

    pass


def without_git_location(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """``environ`` (``os.environ`` when None) without the variables that tie git to a repository.

    Those are the git location variables, and the other variables git counts as local to a
    repository (``_OTHER_REPOSITORY_VARIABLES``). It is the environment for a git, or a tool that
    runs git, that must find the repository of the path it is given.
    """
    source = os.environ if environ is None else environ
    return {key: value for key, value in source.items() if key not in _REPOSITORY_VARIABLES}


# Variables that change how git reads a pathspec. Under GIT_LITERAL_PATHSPECS ``:(literal)x``
# names a file called so, and the tracked ``x`` was "not tracked"; GIT_ICASE_PATHSPECS matches
# a name in another case.
_PATHSPEC_VARIABLES = frozenset(
    {"GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"}
)


def literal_pathspec_env(env: Mapping[str, str] | None) -> dict[str, str]:
    """``env`` (this process's when None) for a git run that names a file by a literal pathspec.

    Without the variables that change how git reads a pathspec, ``:(literal)<path>`` names
    that one file whatever the environment says (#1016).
    """
    source = os.environ if env is None else env
    return {key: value for key, value in source.items() if key not in _PATHSPEC_VARIABLES}


def _hook_env(git_root: Path) -> dict[str, str] | None:
    """The environment for a git run in ``git_root`` that reads or writes its index.

    In a git hook the location variables name the hook's repository, and GIT_INDEX_FILE the
    index git is about to commit, which smart encryption restores an unchanged file into. They
    are kept (None: this process's environment) when they name ``git_root``'s repository, and
    dropped for any other one, a submodule say, where git would read or write the hook's
    repository instead (#919).

    A relative value, ``.git/index`` during a plain ``git commit``, means what it means to a git
    run here, not to one run in ``git_root``: when the variables are kept, the environment then
    holds their absolute paths.

    GIT_INTERNAL_SUPER_PREFIX is never kept: git before 2.40 refuses it in these lookups (#1169).
    """
    exported = {name: os.environ[name] for name in GIT_LOCATION_VARIABLES if name in os.environ}
    if not exported:
        return _without_super_prefix(None)
    env = without_git_location()
    paths = _hook_paths(exported)
    if paths is None or not _paths_of(paths, git_root, env):
        return env
    return _without_super_prefix(None if paths == exported else {**os.environ, **paths})


def _without_super_prefix(env: dict[str, str] | None) -> dict[str, str] | None:
    """``env`` (None: this process's environment) without GIT_INTERNAL_SUPER_PREFIX.

    ``env`` itself, None included, when the variable is not set in it.
    """
    source = os.environ if env is None else env
    if "GIT_INTERNAL_SUPER_PREFIX" not in source:
        return env
    return {key: value for key, value in source.items() if key != "GIT_INTERNAL_SUPER_PREFIX"}


def _paths_of(paths: Mapping[str, str], git_root: Path, env: Mapping[str, str]) -> bool:
    """Whether the paths that a hook's location variables point at are ``git_root``'s.

    ``paths`` is by variable name, and ``env`` the environment without them.
    """
    dirs = _git_dirs(git_root, env)
    if dirs is None:
        return False
    git_dir, common_dir = dirs
    own = {"GIT_DIR": git_dir, "GIT_COMMON_DIR": common_dir, "GIT_WORK_TREE": git_root.resolve()}
    for name, path in paths.items():
        if name == "GIT_INDEX_FILE":
            if not _index_of(Path(path).resolve(), git_dir, named="GIT_DIR" in paths, env=env):
                return False
        elif Path(path).resolve() != own[name]:
            return False
    return True


def _hook_paths(exported: Mapping[str, str]) -> dict[str, str] | None:
    """The absolute paths that the location variables ``exported`` point at, if known.

    An absolute value is its own; for a relative one, git says (``_git_paths``).
    """
    if all(Path(value).is_absolute() for value in exported.values()):
        return dict(exported)
    return _git_paths(list(exported))


# The rev-parse options that print the path each location variable names, as git reads it.
_LOCATION_OPTIONS = {
    "GIT_DIR": ("--absolute-git-dir",),
    "GIT_WORK_TREE": ("--show-toplevel",),
    "GIT_INDEX_FILE": ("--git-path", "index"),
    "GIT_COMMON_DIR": ("--git-common-dir",),
}


def _git_paths(names: list[str]) -> dict[str, str] | None:
    """Where the location variables ``names`` point for a git run here, as absolute paths.

    git reads a relative GIT_DIR or GIT_WORK_TREE against the directory it runs in, but a
    relative GIT_INDEX_FILE against the top of the work tree, which it moves to first, from a
    subdirectory say. So git, run in this process's working directory and environment, says
    where they point, relative to that directory. None when it cannot.
    """
    try:
        cwd = Path.cwd()
        result = run_tool(
            ["git", "rev-parse", *(option for name in names for option in _LOCATION_OPTIONS[name])],
            cwd=str(cwd),
            env=_without_super_prefix(None),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError):  # OSError: no git, or the directory is gone
        return None
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) != len(names):
        return None
    return {name: str(cwd / line) for name, line in zip(names, lines, strict=True)}


def _git_dirs(cwd: Path, env: Mapping[str, str]) -> tuple[Path, Path] | None:
    """The git directory and the common git directory of the repository at ``cwd``, if any."""
    try:
        result = run_tool(
            ["git", "rev-parse", "--absolute-git-dir", "--git-common-dir"],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError):  # OSError: no git, or cwd cannot be entered
        return None
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) != 2:
        return None
    return Path(lines[0]).resolve(), (cwd / lines[1]).resolve()


def _index_of(index: Path, git_dir: Path, *, named: bool, env: Mapping[str, str]) -> bool:
    """Whether a hook's GIT_INDEX_FILE, ``index``, is an index of the repository at ``git_dir``.

    git keeps the index it commits from in the git directory: index.lock during ``git commit
    -a``, next-index-<pid>.lock during ``git commit <path>``. An index in another git directory,
    at any depth, is that repository's. One outside every git directory is an alternate index
    that the user set, which git exports as GIT_INDEX_FILE too: it is the hook's repository's,
    the one GIT_DIR names (``named``), or else the one the hook runs in, this process's working
    directory.
    """
    for directory in index.parents:
        if directory == git_dir:
            return True
        if _is_git_dir(directory):
            return False
    if named:
        return True
    try:
        hook_dirs = _git_dirs(Path.cwd(), env)
    except OSError:  # this process's working directory is gone
        return True
    # Run outside every repository, nothing ties the index to another one: git would use it
    return hook_dirs is None or hook_dirs[0] == git_dir


def _is_git_dir(path: Path) -> bool:
    """Whether ``path`` is a git directory: a repository's, or a linked worktree's."""
    return (path / "HEAD").is_file() and (
        (path / "objects").is_dir() or (path / "commondir").is_file()
    )


def is_git_repo(path: Path) -> bool:
    """
    Check if the given path is inside a git repository.

    Parameters:
        path: Path to check.

    Returns:
        True if path is inside a git repository, False otherwise.
    """
    try:
        result = run_tool(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=str(path if path.is_dir() else path.parent),
            env=without_git_location(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
        return result.returncode == 0 and result.stdout.strip() == "true"
    # OSError, not only FileNotFoundError (no git, or a missing directory): a path below a
    # regular file has a parent git cannot run in, and NotADirectoryError escaped.
    except (subprocess.TimeoutExpired, OSError):
        return False


def get_git_root(path: Path) -> Path | None:
    """
    Get the root directory of the git repository containing the given path.

    Parameters:
        path: Path inside the git repository.

    Returns:
        Path to the git root, or None if not in a git repository.
    """
    try:
        result = run_tool(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(path if path.is_dir() else path.parent),
            env=without_git_location(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
        if result.returncode == 0:
            return Path(result.stdout.strip())
        return None
    # OSError as in is_git_repo: for a path below a regular file, NotADirectoryError
    # escaped and crashed push before any environment ran.
    except (subprocess.TimeoutExpired, OSError):
        return None


def git_location_for(path: Path) -> tuple[Path, dict[str, str] | None]:
    """The folder to run git in (``git -C``) for the file ``path``, and the environment.

    git finds the repository that tracks the file from the file's folder, unless it inherits
    the location variables a git hook gets (githooks(5)), which beat ``-C``. From a
    superproject's hook, git marked the superproject's file at the same path skip-worktree, or
    failed, for a file in a submodule; from a linked worktree's hook, whose GIT_DIR makes git
    take the folder it runs in for the top of the work tree, a tracked file in a subdirectory
    read as untracked. So with them exported, git runs at the top of the work tree of the
    file's own repository, and with them only when they name that repository (``_hook_env``):
    a hook there marks the index it is about to commit. Outside every repository, git runs in
    the file's folder without them. With none exported, it runs in the file's folder, and the
    environment is this process's own: None, or a copy without GIT_INTERNAL_SUPER_PREFIX,
    which git before 2.40 refuses in ``update-index`` (#1169).
    """
    folder = path.parent
    if not any(name in os.environ for name in GIT_LOCATION_VARIABLES):
        return folder, _without_super_prefix(None)
    root = get_git_root(folder)
    if root is None or not path.is_relative_to(root):
        return folder, without_git_location()
    return root, _hook_env(root)


def has_git_head(path: Path) -> bool:
    """Return whether the repository containing ``path`` has a commit at HEAD.

    An initialized repository with no commits is a valid work tree, but history
    scanners cannot produce a trustworthy verdict for it. Keep that state
    distinct from a repository with an empty *working tree*.
    """
    git_root = get_git_root(path)
    if git_root is None:
        return False

    try:
        result = run_tool(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            cwd=str(git_root),
            env=without_git_location(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def get_file_from_git(file_path: Path, ref: str = "HEAD") -> str | None:
    """
    Get the content of a file from a git ref (default: HEAD).

    Parameters:
        file_path: Absolute path to the file.
        ref: Git ref to get the file from (default: HEAD).

    Returns:
        The file content as a string, or None if the file doesn't exist in git.
    """
    git_root = get_git_root(file_path)
    if not git_root:
        return None

    try:
        # Get relative path from git root
        relative_path = file_path.resolve().relative_to(git_root)

        # git's ``<rev>:<path>`` revision syntax does NOT normalize backslashes,
        # so the path must use forward slashes (POSIX) even on Windows — matching
        # the ``.as_posix()`` usage elsewhere in this module (e.g. line 238/267).
        result = run_tool(
            ["git", "show", f"{ref}:{relative_path.as_posix()}"],
            cwd=str(git_root),
            env=_hook_env(git_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )

        if result.returncode == 0:
            return result.stdout
        return None
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        return None


def _git_entry_above(path: Path) -> Path | None:
    """The nearest ``.git`` (a repository, or the file naming one) above ``path``, or None."""
    start = (path if path.is_dir() else path.parent).resolve()
    for folder in (start, *start.parents):
        if (folder / ".git").exists():
            return folder / ".git"
    return None


def file_at_commit(root: Path, relative_path: PurePath, commit: str) -> str | None:
    """The text of ``relative_path`` in the repository at ``root`` as ``commit`` holds it.

    None when git cannot show it. The file is named by its path in the repository, so no
    symbolic link made since is followed (#1014). Its bytes are read as they are: no line
    break is translated, so a lone ``\\r`` stays in its line, as git and the scanners count
    lines at ``\\n`` only.
    """
    try:
        result = run_tool(
            ["git", "show", f"{commit}:{relative_path.as_posix()}"],
            cwd=str(root),
            env=_hook_env(root),
            capture_output=True,
            timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.decode("utf-8", errors="surrogateescape")


def _literal_pathspec(relative_path: Path) -> str:
    """``relative_path`` as a pathspec that names that one file and nothing else.

    Pass it after ``--``, so that a name starting with ``-`` is not an option. ``:(literal)``
    stops git from reading ``[prod]`` as a glob, which matched ``p.env`` too, and a leading
    ``:`` as pathspec magic, which named another file (#1016).
    """
    return f":(literal){relative_path.as_posix()}"


def is_file_modified(file_path: Path) -> bool:
    """
    Check if a file has been modified compared to HEAD.

    Parameters:
        file_path: Absolute path to the file.

    Returns:
        True if the file is modified (staged or unstaged), False otherwise.
        Returns True if not in a git repo (treat as modified/new).
    """
    git_root = get_git_root(file_path)
    if not git_root:
        return True  # Not in git, treat as new/modified

    try:
        relative_path = file_path.resolve().relative_to(git_root)

        # Check for both staged and unstaged modifications
        result = run_tool(
            ["git", "status", "--porcelain", "--", _literal_pathspec(relative_path)],
            cwd=str(git_root),
            env=literal_pathspec_env(_hook_env(git_root)),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )

        if result.returncode != 0:
            return True  # Error, treat as modified

        # If there's any output, the file is modified
        return bool(result.stdout.strip())
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        return True  # Error, treat as modified


def restore_file_from_git(file_path: Path, ref: str = "HEAD") -> bool:
    """
    Restore a file from a git ref (default: HEAD).

    Parameters:
        file_path: Absolute path to the file to restore.
        ref: Git ref to restore from (default: HEAD).

    Returns:
        True if the file was successfully restored, False otherwise.
    """
    git_root = get_git_root(file_path)
    if not git_root:
        return False

    try:
        relative_path = file_path.resolve().relative_to(git_root)

        result = run_tool(
            ["git", "checkout", ref, "--", _literal_pathspec(relative_path)],
            cwd=str(git_root),
            env=literal_pathspec_env(_hook_env(git_root)),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )

        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
        return False


def is_file_tracked(file_path: Path, *, env: Mapping[str, str] | None = None) -> bool:
    """
    Check if a file is tracked by git.

    Parameters:
        file_path: Absolute path to the file.
        env: The environment git runs in. When None, a git hook's variables are kept if they
            name the file's repository, so that git asks the index being committed, which
            smart encryption restores the file into, and dropped otherwise.
            ``without_git_location()`` always asks the index of the file's own repository.

    Returns:
        True if the file is tracked by git, False otherwise, and False when git cannot tell.
        ``git_tracks`` raises instead.
    """
    try:
        return git_tracks(file_path, env=env)
    except GitError:
        return False


def git_tracks(
    file_path: Path, *, env: Mapping[str, str] | None = None, follow_symlinks: bool = True
) -> bool:
    """Whether git tracks ``file_path``, as ``is_file_tracked`` says, or raise when it cannot tell.

    A file outside any repository is not tracked. git failing, timing out or not running at all
    is not an answer, so it is not read as "not tracked" (#1016): neither for the file, nor for
    the repository a ``.git`` above it names, which get_git_root cannot tell from none. With
    ``follow_symlinks`` False, a symlink is asked about as the link itself (``_located``).

    Raises:
        GitError: git could not tell whether it tracks the file.
    """
    git_root = _tracking_root(file_path)
    if git_root is None:
        return False
    try:
        relative_path = _located(file_path, follow_symlinks).relative_to(git_root)
    except ValueError:
        return False  # not below the repository's root, so not a file it tracks
    return _listed_by_git(file_path, git_root, relative_path, env)


def _located(path: Path, follow_symlinks: bool) -> Path:
    """``path`` in full, as git is asked about it: a symlink as the file it points to, or itself.

    `git add` stages a symlink as a link, a blob that holds the path it points to, and the
    file it points to as a file of its own, wherever that is. So a symlinked file is two
    paths to git. With ``follow_symlinks``, it is the file the bytes are in; without, the
    link (``_staged``).
    """
    return path.resolve() if follow_symlinks else _staged(path)


def _staged(path: Path) -> Path:
    """``path`` in full as `git add` names it: its folders resolved, its own name kept.

    A symlink stays the link. Any other path is ``path.resolve()``.
    """
    if path.name in ("", ".."):  # no name of its own to keep: a root, or a parent
        return path.resolve()
    return path.parent.resolve() / path.name


def _tracking_root(file_path: Path) -> Path | None:
    """The root of the repository that could track ``file_path``; None outside any repository.

    Raises:
        GitError: a ``.git`` is above the file, and git finds no repository there.
    """
    git_root = get_git_root(file_path)
    if git_root is None and _git_entry_above(file_path) is not None:
        raise GitError(
            f"git could not tell whether it tracks {file_path}: it found no repository "
            "there, though a .git is above it"
        )
    return git_root


def _listed_by_git(
    file_path: Path, git_root: Path, relative_path: Path, env: Mapping[str, str] | None
) -> bool:
    """Whether ``git ls-files --error-unmatch`` lists ``relative_path``: exit 0 it does, 1 not.

    Raises:
        GitError: git failed with another exit, timed out or could not run.
    """
    try:
        result = run_tool(
            ["git", "ls-files", "--error-unmatch", "--", _literal_pathspec(relative_path)],
            cwd=str(git_root),
            env=literal_pathspec_env(_hook_env(git_root) if env is None else env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise GitError(f"git could not tell whether it tracks {file_path}: {exc}") from exc
    if result.returncode not in (0, 1):  # 1: the file is not tracked
        raise GitError(
            f"git could not tell whether it tracks {file_path} "
            f"(exit {result.returncode}){_first_line(result.stderr)}"
        )
    return result.returncode == 0


def _first_line(stderr: str) -> str:
    """``": "`` and the first line of git's ``stderr``, or "" when it printed nothing."""
    lines = stderr.strip().splitlines()
    return f": {lines[0]}" if lines else ""

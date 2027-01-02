"""Write .gitignore entries and verify them with Git."""

from __future__ import annotations

import subprocess  # nosec B404
from collections.abc import Iterable
from pathlib import Path

from envdrift.utils.deadline import run_tool
from envdrift.utils.git import _hook_env, _located, _staged, get_git_root


class GitignoreOverrideError(OSError):
    """git still tracks a path after its ignore entry was added: a ``!`` rule re-includes it.

    An ``OSError``, so a caller that stops on an unwritable ``.gitignore``
    stops on this too instead of writing a file git would commit.
    """


def ensure_gitignore_entries(
    paths: Iterable[Path], *, git_root: Path | None = None, follow_symlinks: bool = True
) -> list[str]:
    """
    Ensure the provided paths are listed in their repository's .gitignore.

    Each path's entry goes in the .gitignore at the root of the repository that would
    stage it, the one git reports for the path's folder (``_repository_of``). For a path
    in a submodule that is the submodule, whose ``git add`` never reads the superproject's
    .gitignore. The entry is the path relative to that root, escaped so that it matches
    that path and nothing else (``gitignore_escape``).

    Parameters:
        paths: Iterable of file paths to ignore.
        git_root: Optional git root override: every entry goes in its .gitignore, and a
            path outside it is skipped. Auto-detected for each path when omitted.
        follow_symlinks: Whether a symlink stands for the file it points to, as by
            default, or for the link itself, which `git add` stages too (``_located``).

    Returns:
        List of entries added, as written in their .gitignore files.

    Raises:
        OSError: a path's name holds a newline or carriage return, which no
            single ``.gitignore`` pattern can match exactly
            (:func:`gitignore_escape`), or ``.gitignore`` could not be read
            or written.
    """
    added: list[str] = []
    located = [_located(Path(path), follow_symlinks) for path in paths]
    for root, group in _by_repository(located, git_root).items():
        added.extend(_add_gitignore_entries(root, group))
    return added


def _by_repository(paths: Iterable[Path], git_root: Path | None) -> dict[Path, list[Path]]:
    """``paths`` by the root of the repository that would stage each.

    That is ``git_root`` for every path when it is given, else each path's own repository
    (``_repository_of``). A path outside every repository is left out.
    """
    groups: dict[Path, list[Path]] = {}
    for path in (Path(path) for path in paths):
        root = git_root if git_root is not None else _repository_of(path)
        if root is not None:
            groups.setdefault(root, []).append(path)
    return groups


def _repository_of(path: Path) -> Path | None:
    """The root of the repository that would stage the file ``path`` names.

    git reports it for the file's folder, or for its nearest existing parent when the
    folder does not exist yet. A symlink on the way to the folder is followed, and
    ``path`` itself is taken as it is (``_staged``): ``_located`` has made a symlinked
    file the file the bytes are in, or the link. None when that folder is outside every
    repository, or git cannot say.
    """
    folder = _nearest_folder(_staged(path))
    return None if folder is None else get_git_root(folder)


def _nearest_folder(resolved: Path) -> Path | None:
    """The nearest of the parents of ``resolved`` that is a directory, if any."""
    for folder in resolved.parents:
        try:
            if folder.is_dir():
                return folder
        except OSError:  # a parent this process cannot even look at
            return None
    return None


def _add_gitignore_entries(git_root: Path, path_list: list[Path]) -> list[str]:
    """Add each path in ``path_list`` that git does not ignore yet to ``git_root``'s .gitignore.

    Returns the entries added, as written there. The file is read and extended as bytes,
    as ``_append_gitignore_entry`` does: git reads a ``.gitignore`` that is not UTF-8 (a
    Latin-1 comment, say) without complaint, and decoding it as UTF-8 raised after dotenvx
    had written the private key, which then stayed stageable (#1030).
    """
    gitignore_path = git_root / ".gitignore"
    content = gitignore_path.read_bytes() if gitignore_path.exists() else b""
    existing = {_pattern(line) for line in content.splitlines() if line.strip()}
    new_entries: list[str] = []

    for path in path_list:
        if _is_path_ignored(path, git_root):
            continue
        try:
            relative_path = _staged(path).relative_to(git_root)
        except ValueError:
            continue

        entry = gitignore_escape(relative_path.as_posix())
        # Compared as the lines are, as git reads them, so the entry is found again on
        # the next run, an escaped trailing space included.
        line = _pattern(_entry_bytes(entry))
        if line not in existing:
            new_entries.append(entry)
            existing.add(line)

    if new_entries:
        _append_lines(gitignore_path, content, new_entries)
    return new_entries


def _pattern(line: bytes) -> bytes:
    """``line`` of a ``.gitignore`` as git reads it: without its unescaped trailing spaces.

    git keeps a leading space or tab, and a trailing tab, as part of the pattern, so
    ``partial/.env.keys`` is no entry for `` partial/.env.keys``. The lines were compared
    stripped of both, and the entry for a folder whose name starts with a space was never
    added (#1118). A trailing space after an odd number of backslashes is escaped and
    kept too (``foo\\ `` ignores ``foo ``), so ``foo\\`` is no entry for it either.

    The line is read in one pass: dropping one space at a time copied it each time, which
    took quadratic time on a line with many trailing spaces.
    """
    end = len(line.rstrip(b" "))
    start = end
    while start and line[start - 1] == 0x5C:  # the backslashes before the trailing spaces
        start -= 1
    if end < len(line) and (end - start) % 2:  # they escape the first space: git keeps it
        end += 1
    return line[:end]


def _entry_bytes(entry: str) -> bytes:
    """``entry`` as the bytes of a ``.gitignore`` line: UTF-8, a raw filename byte as it is."""
    return entry.encode("utf-8", errors="surrogateescape")


def _append_lines(gitignore_path: Path, content: bytes, lines: list[str]) -> None:
    """Append ``lines`` to ``gitignore_path``, whose bytes are ``content``, one per line.

    A line break goes first when ``content`` does not end with one, so the first line is
    not glued to the last line already there.
    """
    with gitignore_path.open("ab") as handle:
        if content and not content.endswith(b"\n"):
            handle.write(b"\n")
        for line in lines:
            handle.write(_entry_bytes(line) + b"\n")


def gitignore_escape(name: str) -> str:
    """Escape ``name`` so a ``.gitignore`` pattern matches it literally.

    ``name`` is a file or folder name, or a path relative to the repository root
    with POSIX separators. git reads ``\\``, ``*``, ``?`` and ``[`` as glob syntax, a
    leading ``!`` as a negation and a leading ``#`` as a comment, and drops trailing
    spaces. Written as it is, ``config/[prod]/.env.keys`` is a character class that
    matches ``config/p/.env.keys`` but not the folder ``[prod]``, so the private key it
    was meant to hide stayed stageable. Each of those is escaped with a backslash.

    Raises:
        OSError: ``name`` holds a newline or carriage return. A pattern is one
            line, so such a name cannot be written exactly: written as it is,
            the line break splits the entry into two patterns, the first of
            which can ignore an unrelated path while the file itself stays
            stageable. Refusing, with the error type callers already stop on,
            keeps the broken entry out of ``.gitignore``.
    """
    if "\n" in name or "\r" in name:
        raise OSError(
            f"a .gitignore entry cannot name {name!r}: it holds a line break, "
            "so no single pattern matches it exactly"
        )
    escaped = "".join(f"\\{char}" if char in "*?[\\" else char for char in name)
    if escaped[:1] in ("#", "!"):
        escaped = f"\\{escaped}"
    kept = escaped.rstrip(" ")
    return kept + "\\ " * (len(escaped) - len(kept))


def unignored_paths(
    paths: Iterable[Path], *, git_root: Path | None = None, follow_symlinks: bool = True
) -> list[tuple[str, str | None]]:
    """The paths in ``paths`` that git does not confirm it ignores, each with the reason.

    The check behind ``ensure_gitignore_entries``, to run after it: an entry it wrote can
    still be overridden, by a later ``!`` rule in a .gitignore for example. Each path is
    asked about in the repository that would stage it, where ``ensure_gitignore_entries``
    writes its entry (``git_root`` when given, and then a path outside it is skipped). The
    repository's own rules count, a user's global excludes file does not. A symlink is
    asked about as the file it points to, or, with ``follow_symlinks`` False, as the link
    itself (``_located``).

    It fails closed: every path in a repository is listed unless git says it ignores it.
    The reason is None when git says it does not (a rule re-includes it), else why git
    could not say: it failed, timed out or could not run, for example. A path outside
    every repository is not listed, since git cannot stage it.

    Each path is shown relative to ``git_root``, else to the root of the working
    directory's repository (a submodule's key as ``sub/config/.env.keys``, say), and in
    full when it is not in there.
    """
    listed: list[tuple[Path, str | bool]] = []
    for path in (Path(path) for path in paths):
        located = _located(path, follow_symlinks)
        verdict = _ignore_status(located, git_root)
        if verdict is not None and verdict is not True:
            listed.append((located, verdict))
    if not listed:
        return []
    base = git_root if git_root is not None else _working_directory_root()
    return [
        (_shown(located, base), None if verdict is False else str(verdict))
        for located, verdict in listed
    ]


def _ignore_status(located: Path, git_root: Path | None) -> str | bool | None:
    """``_ignore_verdict`` for ``located`` in the repository that would stage it.

    That is ``git_root`` when it is given, else the one git reports (``_repository_of``).
    None when there is none: ``located`` is outside ``git_root``, or outside every
    repository. When git reports none although a ``.git`` is above ``located``, git
    failed there, and the verdict says so.
    """
    if git_root is not None:
        return _ignore_verdict(located, git_root) if located.is_relative_to(git_root) else None
    root = _repository_of(located)
    if root is not None:
        return _ignore_verdict(located, root)
    checkout = _checkout_above(located.parent)
    if checkout is None:
        return None  # outside every repository: git cannot stage it
    return f"git did not report the repository at {checkout}"


def _working_directory_root() -> Path | None:
    """The root of the working directory's repository, if it is in one."""
    try:
        return get_git_root(Path.cwd())
    except OSError:  # the working directory is gone
        return None


def _shown(resolved: Path, base: Path | None) -> str:
    """``resolved`` relative to ``base`` when it is in there, else in full (POSIX)."""
    if base is not None and resolved.is_relative_to(base):
        return resolved.relative_to(base).as_posix()
    return resolved.as_posix()


def ensure_gitignore_glob(sample: Path, pattern: str) -> str | None:
    """Ensure files named like ``pattern`` next to ``sample`` are gitignored.

    ``sample`` is one concrete path the pattern must cover (it need not exist;
    ``git check-ignore`` works on names). When it is not ignored yet, the
    pattern is appended to the repo's ``.gitignore``, scoped to ``sample``'s
    folder (``svc/.env.keys.backup.*``, with the folder's names escaped). The
    pattern is the caller's: escape its literal part with :func:`gitignore_escape`.
    A no-op outside a git repo.

    Returns:
        The entry added, or ``None`` when nothing had to change.

    Raises:
        OSError: ``.gitignore`` could not be read or written, or git could not
            say where the repository of ``sample`` is although it is in one, or
            whether it ignores ``sample`` with the entry in place.
        GitignoreOverrideError: git still does not ignore ``sample`` with the
            entry in place, because a later ``!`` rule (in a nested
            ``.gitignore``, say) re-includes it.
    """
    git_root = get_git_root(sample.parent)
    if git_root is None:
        _require_outside_a_checkout(sample)
        return None
    if _is_path_ignored(sample, git_root):
        return None
    try:
        folder = sample.parent.resolve().relative_to(git_root)
    except ValueError:
        raise OSError(
            f"{sample.parent} is not under the repository root git reports ({git_root}), "
            f"so envdrift cannot make sure git ignores {sample.name}"
        ) from None
    scope = "/".join(gitignore_escape(part) for part in folder.parts)
    entry = f"{scope}/{pattern}" if scope else pattern
    added = _append_gitignore_entry(git_root / ".gitignore", entry)
    _require_ignored(sample, git_root, entry)
    return added


def _require_ignored(sample: Path, git_root: Path, entry: str) -> None:
    """Raise unless git, in ``git_root``, says it ignores ``sample`` with ``entry`` in place.

    Raises:
        GitignoreOverrideError: git says it does not: a later ``!`` rule re-includes it.
        OSError: git could not say (it failed, timed out or could not run).
    """
    verdict = _ignore_verdict(sample, git_root)
    if verdict is False:
        raise GitignoreOverrideError(
            f"git would still track {sample.name}: a '!' rule in a .gitignore re-includes "
            f"files that '{entry}' ignores. Remove that rule or make it more specific, "
            f"and re-run."
        )
    if verdict is not True:
        raise OSError(f"envdrift cannot make sure git ignores {sample.name}: {verdict}")


def _require_outside_a_checkout(sample: Path) -> None:
    """Raise when git named no repository for ``sample`` but a ``.git`` is above it.

    That is git failing (a timeout, a broken repository), not a folder outside
    a repository: nothing then makes sure git ignores ``sample``.
    """
    candidate = _checkout_above(sample.parent.resolve())
    if candidate is not None:
        raise OSError(
            f"git did not report the repository at {candidate}, so envdrift cannot "
            f"make sure git ignores {sample.name}"
        )


def _checkout_above(folder: Path) -> Path | None:
    """The nearest of ``folder`` and its parents that holds a ``.git``, if any."""
    for candidate in (folder, *folder.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _append_gitignore_entry(gitignore_path: Path, entry: str) -> str | None:
    """Append ``entry`` to ``gitignore_path`` unless a line already reads so.

    Works on bytes, so a ``.gitignore`` that is not UTF-8 is extended, not refused.
    """
    content = gitignore_path.read_bytes() if gitignore_path.exists() else b""
    line = entry.encode("utf-8")
    if line in {existing.strip() for existing in content.splitlines()}:
        return None
    with gitignore_path.open("ab") as handle:
        if content and not content.endswith(b"\n"):
            handle.write(b"\n")
        handle.write(line + b"\n")
    return entry


def _is_path_ignored(path: Path, git_root: Path) -> bool:
    """Whether git ignores ``path``; ``False`` too when git cannot say."""
    return _ignore_verdict(path, git_root) is True


def _ignore_verdict(path: Path, git_root: Path) -> str | bool:
    """Whether git ignores ``path`` in the repository at ``git_root``, or why git cannot say.

    True or False is git check-ignore's answer (exit 0 or 1). Anything else is the reason
    it gave none: ``path`` is outside ``git_root``, git failed (exit 128 for a path in a
    submodule of ``git_root``, say), timed out or could not run.

    The path follows ``--`` and starts with ``./``, so git reads it as a path. Without
    them a folder named ``-secrets`` was read as options (exit 129), and one named
    ``:secrets`` as pathspec magic: git answered for ``secrets/.env.keys`` instead.
    ``path`` names the file as `git add` would stage it (``_staged``): a symlink is the
    link, as git's own answer is about the name.
    """
    try:
        relative_path = _staged(path).relative_to(git_root)
    except ValueError:
        return f"it is not under the repository root git reports ({git_root})"

    try:
        result = run_tool(
            [
                "git",
                "-c",
                "core.excludesfile=/dev/null",
                "check-ignore",
                "-q",
                "--",
                f"./{relative_path.as_posix()}",
            ],
            cwd=str(git_root),
            env=_hook_env(git_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        return "git check-ignore timed out"
    except OSError as exc:  # no git, or git_root is not a directory
        return f"git could not run: {exc}"
    if result.returncode in (0, 1):
        return result.returncode == 0
    detail = next((line.strip() for line in result.stderr.splitlines() if line.strip()), "")
    return f"git check-ignore exited {result.returncode}" + (f": {detail}" if detail else "")

"""Make git ignore each keys file a command writes the vault key to (#1096).

``sync``, ``pull`` and ``lock --sync-keys`` write the private key they fetch from the vault to
each mapping's keys file. A keys file holds what decrypts every secret of its env files, so git
must ignore it once it is written: each one whose content the command changed goes through
encrypt's check (``protect_keys_file``).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from envdrift.output.rich import print_error

if TYPE_CHECKING:
    from envdrift.sync.config import SyncConfig


def mapped_keys_files(config: SyncConfig) -> list[Path]:
    """Each mapping's keys file, once: ``[vault.sync] env_keys_filename`` in its folder."""
    name = config.env_keys_filename or ".env.keys"
    return list(dict.fromkeys(mapping.folder_path / name for mapping in config.mappings))


def keys_file_states(paths: Iterable[Path]) -> dict[Path, bytes | str | None]:
    """What each keys file of ``paths`` holds before a key sync (``file_state``), by path."""
    return {path: file_state(path) for path in paths}


def file_state(path: Path) -> bytes | str | None:
    """The bytes of the file ``path``; None when there is none, why when it cannot be read."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"unreadable: {exc}"


def written_keys_files(before: dict[Path, bytes | str | None]) -> list[Path]:
    """The keys files of ``before`` (``keys_file_states``) that the key sync created or changed.

    Read from the files, not from the result the sync returns, which a sync that stops early,
    at a Ctrl-C while the vault answers, never does. One whose content is the same as before
    is not the sync's.
    """
    return [path for path, content in before.items() if file_state(path) != content]


def protect_written_keys_files(before: dict[Path, bytes | str | None]) -> bool:
    """Make git ignore each keys file a key sync wrote; False when git would still stage one.

    ``sync`` and ``pull`` write the vault key to the mapping's keys file, and nothing made
    git ignore it: the command said it succeeded, and the next `git add -A` staged the
    private key (#1096). This is encrypt's check (``protect_keys_file``), as lock runs it
    (#1091): an entry goes in .gitignore, and a file git still does not ignore (it tracks it,
    or a ``!`` rule re-includes it) is an error, printed here, that names the file and the
    fix. ``before`` is what the keys files held before the sync (``keys_file_states``).
    """
    from envdrift.cli_commands.encryption import protect_keys_file, unwritable_gitignore_message

    protected = True
    for keys_file in written_keys_files(before):
        try:
            problem = protect_keys_file(keys_file)
        except (OSError, UnicodeError) as exc:
            problem = unwritable_gitignore_message(keys_file, exc)
        if problem is not None:
            print_error(problem)
            protected = False
    return protected


class KeysFilesOutOfGit:
    """Fail the command when git would stage a keys file the ``with`` body wrote.

    ``paths`` are the keys files the body may write the vault key to. However the body ends,
    each one it changed then goes through ``protect_written_keys_files``, which prints why git
    would stage it: a keys file written before an error or a Ctrl-C is checked too. When the
    body finished and git would stage one, the command exits 1, after ``stop`` when given.
    """

    def __init__(self, paths: Iterable[Path], stop: str | None = None) -> None:
        self._paths = list(paths)
        self._stop = stop
        self._before: dict[Path, bytes | str | None] = {}

    def __enter__(self) -> None:
        self._before = keys_file_states(self._paths)

    def __exit__(self, exc_type: type[BaseException] | None, *_exc: object) -> None:
        if protect_written_keys_files(self._before) or exc_type is not None:
            return
        if self._stop:
            print_error(self._stop)
        raise typer.Exit(code=1)

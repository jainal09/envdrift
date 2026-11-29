"""Words for the commands envdrift prints for the user to paste into a shell."""

from __future__ import annotations

import os
import re
import shlex

# Whether the printed commands are for a Windows shell. Read at each call, so a test can
# stand in for either platform without changing ``os.name``, which pathlib reads too.
_WINDOWS = os.name == "nt"


def shell_word(text: str) -> str:
    """``text`` as one word of a command the user pastes into a shell.

    A path with a space, ``my dir/.env.production`` say, split into two arguments, so
    the printed command failed or acted on the wrong file (#1000). POSIX shells read
    ``shlex.quote``; Windows shells read :func:`windows_word`.
    """
    if _WINDOWS:
        return windows_word(text)
    return shlex.quote(text)


def path_word(path: str | os.PathLike[str]) -> str:
    """The path ``path`` as one word of a command the user pastes into a shell.

    As :func:`shell_word`, and a path that starts with ``-`` is given a leading ``./``
    (``.\\`` on Windows), the same file: git read ``-prod.env`` as an option and refused
    the command, and envdrift's own commands would too.
    """
    text = os.fspath(path)
    if text.startswith("-"):
        text = f"{os.curdir}{os.sep}{text}"  # not Path: it drops a leading "."
    return shell_word(text)


def windows_word(text: str) -> str:
    """``text`` as one word for cmd.exe and PowerShell alike.

    A word of only letters, digits and ``_.:\\/~-`` means nothing else to either shell,
    so it stays as it is (``C:\\Users\\RUNNER~1\\...``). Any other word is put in double
    quotes, which both read: a space or ``&`` there split the command in two, and
    ``|``, ``<``, ``>``, ``^``, ``(``, ``)``, ``;``, ``,`` and ``@`` are each special to one
    of them. A Windows file name cannot hold a double quote, so a path needs no escaping.
    """
    if re.fullmatch(r"[\w.:\\/~-]+", text):
        return text
    return f'"{text}"'

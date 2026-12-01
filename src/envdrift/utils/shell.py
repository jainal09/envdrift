"""Words for the commands envdrift prints for the user to paste into a shell."""

from __future__ import annotations

import os
import re
import shlex

# Whether the printed commands are for a Windows shell. Read at each call, so a test can
# stand in for either platform without changing ``os.name``, which pathlib reads too.
_WINDOWS = os.name == "nt"

# Read even inside double quotes: cmd.exe expands %NAME% (and !NAME! with delayed expansion), and
# PowerShell expands $NAME, escapes with a backtick and ends a string at a curly double quote.
_READ_IN_DOUBLE_QUOTES = frozenset("%!$`\u201c\u201d\u201e")

# A double quote inside a word, which windows_word doubles ("release""blue"): a "" next to
# another character, as the empty word "" is not.
_EMBEDDED_QUOTE = re.compile(r'\S""|""\S')

_EXPANSION_NOTE = (
    " A name in a command here holds `%`, `!`, `$`, a backtick or a curly quote, which "
    "cmd.exe or PowerShell can change even in double quotes: check that your shell passes "
    "the name as it is (in PowerShell, put it in single quotes) before you run the command."
)

# Windows PowerShell 5.1 passes a double quote on to the program it runs without escaping
# it, from single quotes too: git read release"blue as releaseblue. A backslash escapes it.
_QUOTE_NOTE = (
    " A name in a command here holds a double quote, which Windows PowerShell 5.1 passes on "
    "to the program without escaping it, even in single quotes: there, write the name in "
    'single quotes with `\\"` for each double quote in it before you run the command.'
)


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
    the command, and envdrift's own commands would too. So is one that starts with ``:``,
    which git reads as pathspec magic: it refused ``git rm --cached ':(bogus)/.env.keys'``,
    and read ``:/x`` from the repository's root.
    """
    text = os.fspath(path)
    if text.startswith(("-", ":")):
        text = f"{os.curdir}{os.sep}{text}"  # not Path: it drops a leading "."
    return shell_word(text)


def windows_word(text: str) -> str:
    """``text`` as one word for cmd.exe and PowerShell alike.

    A word of only letters, digits and ``_.:\\/~-`` that does not start with ``~`` means
    nothing else to either shell, so it stays as it is (``C:\\Users\\RUNNER~1\\...``).
    Any other word is put in double quotes, which both read: a space or ``&`` there split
    the command in two, and ``|``, ``<``, ``>``, ``^``, ``(``, ``)``, ``;``, ``,`` and ``@``
    are each special to one of them. PowerShell 7.6 reads a word that starts with ``~`` as
    the home folder when it runs a native command, so ``~\\.env`` named ``<home>\\.env``;
    in double quotes it keeps the ``~``. A program reads a backslash before the closing quote
    as escaping it: ``"\\\\server\\my share\\"`` ran on into the next word, so a word's trailing
    backslashes are doubled. A Windows file name cannot hold a double quote, but a git ref
    can (``release"blue``): it is doubled, which cmd.exe passes on and PowerShell reads as
    one double quote, though Windows PowerShell 5.1 then passes it on unescaped. The
    backslashes before one are doubled too, or the program read them as escaping it, and
    ``a\\"b`` lost its backslash. The shells
    still read ``%``, ``!``, ``$``, a backtick and a curly double quote inside double quotes,
    and no quoting stops both: :func:`expansion_note` warns about those, and about that.
    """
    if re.fullmatch(r"[\w.:\\/-][\w.:\\/~-]*", text):
        return text
    trailing = len(text) - len(text.rstrip("\\"))
    doubled = re.sub(r'(\\*)"', lambda quote: quote[1] * 2 + '""', text)
    return '"' + doubled + "\\" * trailing + '"'


def expansion_note(*words: str) -> str:
    """The sentence that warns about a printed word a Windows shell still changes, else "".

    ``words`` are the words of the printed commands, or the commands built from them.
    Double quotes (:func:`windows_word`) keep a space or ``&`` in one word, but no quoting
    keeps ``%NAME%`` from cmd.exe and ``$NAME`` from PowerShell alike: PowerShell keeps a
    ``$`` only in single quotes or after a backtick, and cmd.exe reads neither and expands
    ``%NAME%`` inside double quotes too. A command that names such a file or ref acts on
    another one, so each printed command that holds one says so (#1000). POSIX words
    (``shlex.quote``) keep every character: there the note is "". It starts with a space,
    so it reads as the sentence after the one that holds the commands. A double quote inside
    a word (a git ref can hold one) gets a sentence of its own: :func:`windows_word` doubles
    it, which cmd.exe and PowerShell 7.3 and later pass on as one quote, but Windows
    PowerShell 5.1 passes it on unescaped, from single quotes too, so that sentence says what
    to write there.
    """
    if not _WINDOWS:
        return ""
    # Joined without a space, the closing quote of one word and the opening quote of the
    # next read as a double quote in a name.
    text = " ".join(words)
    note = _EXPANSION_NOTE if _READ_IN_DOUBLE_QUOTES.intersection(text) else ""
    if _EMBEDDED_QUOTE.search(text):
        note += _QUOTE_NOTE
    return note


def renamed_note(text: str, old_word: str, new_word: str) -> str:
    """``text``, in which the command word ``old_word`` was renamed ``new_word``, with its note.

    ``text`` ended with the :func:`expansion_note` of ``old_word``, as a guard finding's
    description does for the path its command names. Guard shows that path in another form,
    which can gain or lose a character a Windows shell changes (a folder above the cwd, a
    symlink's name, the temporary folder of the staged copies), so the note becomes the one
    ``new_word`` needs.
    """
    old_note, new_note = expansion_note(old_word), expansion_note(new_word)
    if old_note == new_note:
        return text
    text = text.removesuffix(old_note)
    return text if text.endswith(new_note) else text + new_note

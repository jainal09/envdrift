"""A ``.gitignore`` line counts as the entry for a path only as git reads it (#1118).

Before ``ensure_gitignore_entries`` appends an entry, it looks for the same line among
those already there, so a run never adds a second copy. git keeps a leading space or tab,
a trailing tab and a backslash-escaped trailing space as part of a pattern, and drops only
the trailing spaces that are not escaped, so the lines are compared that way. Each test
asks the real git (``git check-ignore``) what a line ignores.
"""

from __future__ import annotations

import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

from envdrift.utils.gitignore import _pattern, ensure_gitignore_entries


def _check_ignore(repo: Path, path: str) -> int:
    """``git check-ignore``'s exit code for ``path``: 0 ignored, 1 not."""
    return subprocess.run(
        ["git", "check-ignore", "-q", "--no-index", "--", path], cwd=repo, capture_output=True
    ).returncode


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path.resolve()  # git's own spelling of the root (macOS: /private/var)
    subprocess.run(["git", "init"], cwd=repo, capture_output=True, check=True)
    return repo


@pytest.mark.parametrize(
    ("existing", "path"),
    [
        ("partial/.env.keys", " partial/.env.keys"),
        ("partial/.env.keys", "\tpartial/.env.keys"),
        ("partial/.env.keys\t", "partial/.env.keys"),
    ],
    ids=["leading-space", "leading-tab", "trailing-tab"],
)
def test_a_line_git_reads_as_another_pattern_is_no_entry_for_the_path(
    tmp_path: Path, existing: str, path: str
) -> None:
    """git keeps a leading space or tab, and a trailing tab, as part of a pattern (#1118).

    The lines were compared stripped, so ``partial/.env.keys``, which envdrift wrote
    before it kept a ``secret_file``'s leading space, counted as the entry for
    `` partial/.env.keys``: nothing was added, and the private key stayed stageable.
    """
    if sys.platform == "win32" and "\t" in path + existing:
        pytest.skip("a tab is not a valid Windows file name character")
    repo = _repo(tmp_path)
    gitignore = repo / ".gitignore"
    gitignore.write_text(f"{existing}\n", encoding="utf-8")
    assert _check_ignore(repo, path) == 1

    added = ensure_gitignore_entries([repo / path])

    assert added == [path]
    assert gitignore.read_text(encoding="utf-8") == f"{existing}\n{path}\n"
    assert _check_ignore(repo, path) == 0
    assert ensure_gitignore_entries([repo / path]) == []


def test_an_entry_git_reads_without_its_trailing_spaces_is_not_added_again(
    tmp_path: Path,
) -> None:
    """git drops a line's trailing spaces, so the line is the entry: a negated rule keeps
    git from ignoring the file, and only the line comparison stops a second copy."""
    repo = _repo(tmp_path)
    gitignore = repo / ".gitignore"
    content = b"partial/.env.keys  \n!partial/.env.keys\n"
    gitignore.write_bytes(content)

    assert ensure_gitignore_entries([repo / "partial/.env.keys"]) == []
    assert gitignore.read_bytes() == content


_NOT_ON_WINDOWS = pytest.mark.skipif(
    sys.platform == "win32", reason="not a valid Windows file name (a trailing space or \\)"
)


@_NOT_ON_WINDOWS
@pytest.mark.parametrize(
    ("line", "pattern", "ignores"),
    [
        (b"foo  ", b"foo", "foo"),
        (b"foo\\ ", b"foo\\ ", "foo "),
        (b"foo\\  ", b"foo\\ ", "foo "),
        (b"foo\\\\ ", b"foo\\\\", "foo\\"),
        (b"foo\\\\\\ ", b"foo\\\\\\ ", "foo\\ "),
    ],
)
def test_a_line_keeps_the_trailing_spaces_git_keeps(
    tmp_path: Path, line: bytes, pattern: bytes, ignores: str
) -> None:
    """git drops a trailing space unless a backslash escapes it, and ``\\\\`` escapes the
    backslash instead. The pattern ``_pattern`` reads is the one git matches with."""
    repo = _repo(tmp_path)
    (repo / ".gitignore").write_bytes(line + b"\n")
    assert _check_ignore(repo, ignores) == 0

    assert _pattern(line) == pattern


@_NOT_ON_WINDOWS
def test_a_line_ending_in_a_backslash_is_no_entry_for_a_name_ending_in_a_space(
    tmp_path: Path,
) -> None:
    """``foo\\`` ignores no ``foo ``: git keeps the escaped space of the entry ``foo\\ ``.

    Both lines were compared without their trailing spaces, so ``foo\\`` counted as the
    entry for ``foo ``, nothing was added, and the file stayed stageable.
    """
    repo = _repo(tmp_path)
    gitignore = repo / ".gitignore"
    gitignore.write_bytes(b"foo\\\n")
    assert _check_ignore(repo, "foo ") == 1

    added = ensure_gitignore_entries([repo / "foo "])

    assert added == ["foo\\ "]
    assert _check_ignore(repo, "foo ") == 0
    assert ensure_gitignore_entries([repo / "foo "]) == []


def test_a_line_with_many_trailing_spaces_is_read_in_one_pass() -> None:
    """Dropping one trailing space at a time copied the line each time, so a line of
    ``foo`` and 2,000,000 spaces took about a minute; read in one pass, it takes
    milliseconds. The bound is far above one pass and far below the old way."""
    import time

    spaces = b" " * 2_000_000
    start = time.perf_counter()

    assert _pattern(b"foo" + spaces) == b"foo"
    assert _pattern(b"foo\\" + spaces) == b"foo\\ "

    assert time.perf_counter() - start < 2.0


@pytest.mark.skipif(
    sys.platform == "win32", reason="a line break is not a valid Windows file name character"
)
@pytest.mark.parametrize("break_char", ["\n", "\r"], ids=["newline", "carriage-return"])
def test_a_name_with_a_line_break_is_refused_before_anything_is_written(
    tmp_path: Path, break_char: str
) -> None:
    """A pattern is one line, so a name holding a line break has no exact entry.

    Written as it was, ``dir<newline>foo/.env.keys`` became the two patterns
    ``dir`` and ``foo/.env.keys``: the first ignores an unrelated folder, the
    key file itself stayed stageable, and the broken lines stayed in
    ``.gitignore`` after the stageable check reported it.
    """
    repo = _repo(tmp_path)
    gitignore = repo / ".gitignore"
    gitignore.write_text("node_modules\n", encoding="utf-8")
    path = repo / f"dir{break_char}foo" / ".env.keys"

    with pytest.raises(OSError, match="line break"):
        ensure_gitignore_entries([path])

    assert gitignore.read_text(encoding="utf-8") == "node_modules\n"

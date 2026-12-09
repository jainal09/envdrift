"""Text helpers shared across envdrift."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from rich.cells import cell_len
from rich.text import Span, Text

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

# CSI escape sequences (colors, styles, cursor control). Go CLIs that log
# through zerolog's console writer, such as gitleaks and Infisical, emit them
# even when stderr is a pipe. Parameter bytes span the full 0x30-0x3F range
# (digits and ``:;<=>?``), so colon-form colors like ``\x1b[38:2::1:2:3m`` match.
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

# A ``styled_text`` slot, and the private-use character that stands in for it
# while the template's markup is parsed. envdrift's own templates never hold it.
_SLOT = "{}"
_SLOT_MARK = "\ue000"

# The line breaks the .env parser splits at (#486): a newline, as git, grep and the
# external scanners count lines, and a lone carriage return, a line break in old Mac
# files and to editors. str.splitlines() also breaks at \v, \f, \x1c-\x1e, \x85,
# U+2028 and U+2029 (#937).
_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")

# A command a message gives the user to run is in backticks (`git add .`), or is one of
# envdrift's own in single quotes ('envdrift push'). An apostrophe starts none.
_QUOTED_COMMAND_RE = re.compile(r"'(?:envdrift|git|dotenvx|sops) [^'\n]+'")
# The quotes ``path_word`` puts around a word, and what comes before one that starts a
# quoted part of a word: ``'my dir/.env'``, ``"my dir\.env"``, ``'it'"'"'s.env'``.
_SHELL_QUOTES = "'\""
_BEFORE_A_QUOTE = " `='\""
_SPACES_RE = re.compile(r" +")

# How many lines a finding filter keeps what it read from. A scanner reports the findings on one
# line together, so a few lines are enough to read each long line once, however many findings it
# holds, and a file of many lines costs no more memory than a few.
LINE_CACHE_SIZE = 64


def split_lines(text: str) -> list[str]:
    """Split ``text`` into lines at ``\\n``, ``\\r\\n`` and ``\\r`` only.

    ``str.splitlines()`` also breaks a line at a form feed, a vertical tab, or a Unicode
    line separator, where git and the external scanners see none. After one, a line
    number counted one way names another line counted the other (#937). A lone ``\\r``
    stays a line break, as it was: git and most scanners count only ``\\n``, so in a file
    with bare ``\\r`` line endings their line numbers name :func:`git_lines` instead. As
    with ``splitlines()``, a line break at the end starts no empty line.
    """
    lines = _LINE_BREAK_RE.split(text)
    if lines[-1] == "":
        lines.pop()
    return lines


def git_lines(text: str) -> list[str]:
    """The lines of ``text`` as git counts them, at ``\\n`` only.

    A line number that git or a scanner counting as git does reports names one of these,
    so a lone ``\\r`` stays in its line here, where :func:`split_lines` would break it
    (#1049). The ``\\r`` of a ``\\r\\n`` is no part of the line it ends; a final ``\\r``
    with no ``\\n`` after it ends no line, and stays. As with :func:`split_lines`, a line
    break at the end starts no empty line.
    """
    *ended, last = text.split("\n")
    lines = [line.removesuffix("\r") for line in ended]
    return [*lines, last] if last else lines


def line_and_column(text: str, index: int) -> tuple[int, int]:
    """The 1-based line and column of ``text[index]``, its lines as :func:`split_lines` splits."""
    line, line_start = 1, 0
    for line_break in _LINE_BREAK_RE.finditer(text, 0, index):
        line += 1
        line_start = line_break.end()
    return line, index - line_start + 1


def strip_ansi(text: str) -> str:
    """Return ``text`` without ANSI escape sequences.

    Tool output surfaced as an error message ends up in ``--json`` and SARIF
    documents, which must stay free of terminal escapes.
    """
    return _ANSI_ESCAPE_RE.sub("", text)


def styled_text(template: str, *values: object) -> Text:
    """Render envdrift's own Rich markup with each ``{}`` slot filled by a literal value.

    ``template`` is envdrift's text and may style itself with Rich markup
    (``"[red]Error:[/red] {}"``). Each ``{}`` slot is replaced, in order, by
    ``str(value)`` exactly as it is: the value is never parsed as markup or as
    emoji codes, so a path such as ``cfg[/x]/a.env``, ``C:\\[2024]\\x`` or
    ``:fire:.env`` prints as written instead of raising ``MarkupError`` or
    losing text. ``rich.markup.escape`` cannot promise that: it doubles a
    trailing backslash and drops one before a bracket that is not a tag.

    A value takes the style of the markup around its slot; a ``Text`` value
    also keeps its own styling. A slot cannot stand for a markup tag.

    Raises:
        ValueError: When the slots and the values do not pair up.
    """
    rendered, offsets = _render_with_slot_marks(template, len(values))
    plain, spans = rendered.plain, list(rendered.spans)
    # Right to left, so each replacement only shifts text that is already final.
    for offset, value in reversed(list(zip(offsets, values, strict=True))):
        plain, spans = _fill_slot(plain, spans, offset, value)
    return Text(plain, style=rendered.style, spans=[s for s in spans if s.end > s.start])


def _render_with_slot_marks(template: str, count: int) -> tuple[Text, list[int]]:
    """Render ``template``'s markup with a mark in each slot, and where the marks landed.

    Raises:
        ValueError: When ``template`` does not have ``count`` slots, or a slot sits in a tag.
    """
    pieces = template.split(_SLOT)
    if len(pieces) != count + 1:
        raise ValueError(f"template has {len(pieces) - 1} slot(s) for {count} value(s)")
    rendered = Text.from_markup(_SLOT_MARK.join(pieces), emoji=False)
    offsets = [index for index, char in enumerate(rendered.plain) if char == _SLOT_MARK]
    if len(offsets) != count:
        raise ValueError("a styled_text slot cannot sit inside a markup tag")
    return rendered, offsets


def _fill_slot(plain: str, spans: list[Span], offset: int, value: object) -> tuple[str, list[Span]]:
    """Put ``value`` as it is in the one-character slot at ``offset``, keeping its style."""
    literal = value if isinstance(value, Text) else Text(str(value))
    spans = [_shift_span(span, offset, len(literal) - 1) for span in spans]
    if literal.style:
        spans.append(Span(offset, offset + len(literal), literal.style))
    spans.extend(Span(s.start + offset, s.end + offset, s.style) for s in literal.spans)
    return plain[:offset] + literal.plain + plain[offset + 1 :], spans


def _shift_span(span: Span, offset: int, grow: int) -> Span:
    """Move ``span`` after the one-character slot at ``offset`` grew by ``grow``."""
    if span.end <= offset:
        return span
    if span.start <= offset:
        return Span(span.start, span.end + grow, span.style)
    return Span(span.start + grow, span.end + grow, span.style)


def break_outside_commands(text: Text, width: int) -> Text:
    """``text`` with each line wider than ``width`` cells broken at spaces outside its commands.

    Rich breaks a line wider than the console at a space by writing a newline there. A
    command copied from the terminal took that newline along, so the shell ran it without
    its tail, or with a newline in a quoted path (#1101). Here a line is broken only at the
    spaces outside the commands it holds (:func:`_command_spans`), before the word that would
    take it past ``width``: prose breaks where Rich breaks it. A command or a word wider than
    ``width`` stays whole on a line of its own. Printed with ``soft_wrap=True``, Rich leaves
    that line as it is and the terminal wraps it on screen without a newline, so it copies
    as one line. The newlines in ``text``, the spaces that start a line, and the styles stay.
    """
    plain = text.plain
    cuts: list[int] = []
    start = 0
    for line in plain.split("\n"):
        cuts += [start + cut for cut in _line_cuts(line, width)]
        start += len(line) + 1
    if not cuts:
        return text
    # The pieces alternate: the text to keep, then the spaces a newline replaces.
    return text.blank_copy("\n").join(list(text.divide(cuts))[::2])


def _line_cuts(line: str, width: int) -> list[int]:
    """Where ``line`` is broken: the start and end of each run of spaces a newline replaces."""
    commands = _command_spans(line)
    gaps = [
        match.span()
        for match in _SPACES_RE.finditer(line)
        if 0 < match.start() < match.end() < len(line)
        and not any(first < match.start() < last for first, last in commands)
    ]
    cuts: list[int] = []
    row = 0  # where the line being filled starts
    for index, (gap_start, gap_end) in enumerate(gaps):
        word_end = gaps[index + 1][0] if index + 1 < len(gaps) else len(line)
        if cell_len(line[row:word_end]) > width:
            cuts += [gap_start, gap_end]
            row = gap_end
    return cuts


def _command_spans(line: str) -> list[tuple[int, int]]:
    """Where each command in ``line`` starts and ends, as ``(start, end)`` offsets."""
    spans: list[tuple[int, int]] = []
    index = 0
    while index < len(line):
        end = _command_end(line, index)
        if end is None:
            index += 1
        else:
            spans.append((index, end))
            index = end
    return spans


def _command_end(line: str, start: int) -> int | None:
    """Where the command that starts at ``line[start]`` ends, or None when none starts there."""
    if line[start] != "`":
        match = _QUOTED_COMMAND_RE.match(line, start)
        return match.end() if match else None
    if not _starts_command(line, start):
        return None
    return _closing_backtick(line, start)


def _in_a_word(char: str) -> bool:
    return char.isalnum() or char == "_"


def _starts_command(line: str, index: int) -> bool:
    """Whether the backtick at ``line[index]`` starts a word, as a command's first one does.

    A backtick in a path is inside a word (my` dir/.env), so it starts no command, while a
    command can follow a space or punctuation: ``Run:`git add .``.
    """
    after = line[index + 1 : index + 2]
    return (index == 0 or not _in_a_word(line[index - 1])) and after.strip() not in ("", "`")


def _ends_command(line: str, index: int) -> bool:
    """Whether the backtick at ``line[index]`` ends a word, as a command's last one does."""
    after = line[index + 1 : index + 2]
    return not line[index - 1].isspace() and not (after and _in_a_word(after))


def _closing_backtick(line: str, start: int) -> int | None:
    """The end of the command in backticks that opens at ``line[start]``, or None.

    A path that ``path_word`` quotes can hold a backtick, as in
    ``envdrift decrypt 'my` dir/.env'``, and that one does not end the command: the end is the
    first backtick outside a quoted part of a word that ends a word (#1101). When a quote
    never closes, the command ends at the first backtick that ends a word.
    """
    end = _first_end(line, _unquoted_backticks(line, start))
    if end is None:
        end = _first_end(line, (i for i in range(start + 1, len(line)) if line[i] == "`"))
    return None if end is None else end + 1


def _first_end(line: str, backticks: Iterable[int]) -> int | None:
    """The first of ``backticks``, indexes into ``line``, that can end a command, or None."""
    return next((index for index in backticks if _ends_command(line, index)), None)


def _unquoted_backticks(line: str, start: int) -> Iterator[int]:
    """The index of each backtick after ``line[start]`` outside a quoted part of a word.

    A quote that follows a letter is an apostrophe and quotes nothing (`` `can't` ``).
    """
    quote = ""
    for index in range(start + 1, len(line)):
        char = line[index]
        if quote:
            quote = "" if char == quote else quote
        elif char == "`":
            yield index
        elif char in _SHELL_QUOTES and line[index - 1] in _BEFORE_A_QUOTE:
            quote = char

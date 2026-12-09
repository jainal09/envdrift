"""Tests for envdrift.utils.text."""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
from rich.cells import cell_len
from rich.console import Console
from rich.text import Text

from envdrift.utils.shell import windows_word
from envdrift.utils.text import break_outside_commands, strip_ansi, styled_text


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        # gitleaks 8.30.1 stderr for a missing scan path (#843).
        (
            "\x1b[90m4:30AM\x1b[0m \x1b[31mFTL\x1b[0m "
            "\x1b[1mstat proj: no such file or directory\x1b[0m",
            "4:30AM FTL stat proj: no such file or directory",
        ),
        # Infisical 0.43.141 stderr: a colored ``key=value`` field.
        (
            "\x1b[90m2026-10-13T04:30:26Z\x1b[0m \x1b[31mFTL\x1b[0m Failed to load config "
            '\x1b[36merror=\x1b[0m\x1b[31m\x1b[1m"stat proj: no such file"\x1b[0m\x1b[0m',
            '2026-10-13T04:30:26Z FTL Failed to load config error="stat proj: no such file"',
        ),
        # Cursor control and private-mode sequences.
        ("\x1b[2K\x1b[1Gdone\x1b[?25h", "done"),
        # Colon-form truecolor and ``<``-prefixed parameters (full 0x30-0x3F range).
        ("\x1b[38:2::1:2:3mred\x1b[0m", "red"),
        ("\x1b[<5;10;20Mclick", "click"),
        ("plain text [not an escape]", "plain text [not an escape]"),
        ("", ""),
    ],
)
def test_strip_ansi(raw: str, clean: str):
    assert strip_ansi(raw) == clean


# Values that ``rich.markup.escape`` does not round-trip, or that Rich would
# parse as markup or emoji codes when interpolated into a markup string.
_LITERAL_VALUES = [
    "cfg[/x]/a.env",
    "kv/app[legacy]/key",
    "cfg[bold]/a.env",
    ":fire:.env",
    "C:\\",
    "C:\\[2024]\\x",
    "a\\\\[b]",
    "dir\\\\\\[red]x",
    "[red]",
    "{}",
    "",
]


@pytest.mark.parametrize("value", _LITERAL_VALUES)
@pytest.mark.parametrize(
    ("template", "plain"),
    [
        ("{}", "{v}"),
        ("[red]{}[/red]", "{v}"),
        ("[red][ERROR][/red] {}", "[ERROR] {v}"),
        ("  [dim]=[/dim] {} [dim]- skipped ({})[/dim]", "  = {v} - skipped ({v})"),
        (r"\[guardian] {}", "[guardian] {v}"),
    ],
)
def test_styled_text_prints_values_exactly(value: str, template: str, plain: str):
    values = (value,) * template.count("{}")
    assert styled_text(template, *values).plain == plain.replace("{v}", value)


def test_styled_text_values_take_the_style_of_their_slot():
    text = styled_text("  [red]![/red] {} [red]- error: {}[/red]", "cfg[/x]", "x [bold]y")

    assert text.plain == "  ! cfg[/x] - error: x [bold]y"
    red = [(span.start, span.end) for span in text.spans if span.style == "red"]
    assert red == [(2, 3), (12, len(text.plain))]


def test_styled_text_keeps_the_styling_of_a_text_value():
    inner = styled_text("{} [dim]({})[/dim]", "svc", "kv/app[legacy]/key")
    text = styled_text("  [green]+[/green] {} - [green]created[/green]", inner)

    assert text.plain == "  + svc (kv/app[legacy]/key) - created"
    styled = {(span.start, span.end, str(span.style)) for span in text.spans}
    start = text.plain.index("(")
    end = text.plain.index(")") + 1
    assert (start, end, "dim") in styled
    assert (2, 3, "green") in styled


def test_styled_text_stringifies_values():
    assert styled_text("{} file(s) in {}", 3, Path("cfg[/x]")).plain == (
        f"3 file(s) in {Path('cfg[/x]')}"
    )


@pytest.mark.parametrize(("template", "values"), [("{} {}", ("a",)), ("{}", ("a", "b"))])
def test_styled_text_rejects_unpaired_slots(template: str, values: tuple[str, ...]):
    with pytest.raises(ValueError, match="slot"):
        styled_text(template, *values)


def test_styled_text_rejects_a_slot_inside_a_tag():
    with pytest.raises(ValueError, match="markup tag"):
        styled_text("[link={}]x[/link]", "https://example.com")


# A command a message gives the user to run, wider than a narrow terminal (#1101).
_DECRYPT = "`envdrift decrypt 'my services dir/.env.production' --backend sops`"


def _rows(text: Text) -> list[str]:
    return text.plain.split("\n")


def test_a_line_that_fits_is_left_as_it_is():
    text = styled_text("[red][ERROR][/red] {}", "run `git add .` now")

    broken = break_outside_commands(text, 40)

    assert broken.plain == text.plain
    assert broken.spans == text.spans


@pytest.mark.parametrize("width", [16, 20, 33, 40, 80])
def test_prose_is_broken_where_rich_breaks_it(width: int):
    """Without a command, the lines are the ones Rich prints."""
    prose = (
        "envdrift could not restore the file, so it may now hold decrypted plaintext "
        "values. It is marked skip-worktree, so a plain add won't stage it."
    )
    rich_rows = Text(prose).wrap(Console(width=width), width)

    assert _rows(break_outside_commands(Text(prose), width)) == [
        row.plain.rstrip() for row in rich_rows
    ]


def test_a_command_is_never_broken():
    """Rich broke the command inside its quoted path, so it ran with a newline in it."""
    text = Text(f"Decrypt it first with {_DECRYPT} or re-run with `--backend sops`.")

    rows = _rows(break_outside_commands(text, 40))

    assert rows == ["Decrypt it first with", _DECRYPT, "or re-run with `--backend sops`."]


def test_a_command_that_would_straddle_the_edge_starts_the_next_line():
    text = Text("aaaa bbbb `git add .` cccc")

    assert _rows(break_outside_commands(text, 15)) == ["aaaa bbbb", "`git add .`", "cccc"]


def test_a_command_in_single_quotes_is_kept_whole():
    text = Text("Key verification failed. Run 'envdrift lock --sync-keys' to sync keys")

    rows = _rows(break_outside_commands(text, 40))

    assert rows == ["Key verification failed. Run", "'envdrift lock --sync-keys' to sync keys"]


def test_an_apostrophe_starts_no_command():
    rows = _rows(break_outside_commands(Text("it's a file the shell can't read"), 10))

    assert rows == ["it's a", "file the", "shell", "can't read"]


def test_line_breaks_and_indentation_are_kept():
    text = Text("  \u2022 one two three four\n  \u2022 five six")

    rows = _rows(break_outside_commands(text, 12))

    assert rows == ["  \u2022 one two", "three four", "  \u2022 five six"]


def test_a_word_wider_than_the_line_is_left_whole():
    text = Text("see /a/very/long/path/that/does/not/fit here")

    rows = _rows(break_outside_commands(text, 10))

    assert rows == ["see", "/a/very/long/path/that/does/not/fit", "here"]


def test_a_wide_character_takes_two_cells():
    rows = _rows(break_outside_commands(Text("\u8def\u5f84 \u8def\u5f84 \u8def\u5f84"), 9))

    assert rows == ["\u8def\u5f84 \u8def\u5f84", "\u8def\u5f84"]
    assert all(cell_len(row) <= 9 for row in rows)


def test_the_styles_stay_on_their_characters():
    text = styled_text("[red][ERROR][/red] {} [bold]done[/bold]", f"alpha beta {_DECRYPT} gamma")

    broken = break_outside_commands(text, 30)

    assert _rows(broken) == ["[ERROR] alpha beta", _DECRYPT, "gamma done"]
    styled = [(broken.plain[span.start : span.end], span.style) for span in broken.spans]
    assert styled == [("[ERROR]", "red"), ("done", "bold")]


@pytest.mark.parametrize(
    "word",
    [
        shlex.quote("my` services dir/.env.production"),
        shlex.quote("it's my` dir/.env.production"),
        windows_word("my` services dir\\.env.production"),
    ],
    ids=["posix", "posix-with-a-quote", "windows"],
)
def test_a_backtick_in_a_quoted_path_does_not_end_the_command(word: str):
    """The command ended at the backtick in its path, which was then broken in two."""
    command = f"`envdrift decrypt {word} --backend sops`"
    text = Text(f"Decrypt it first with {command} or re-run with `--backend sops`.")

    rows = _rows(break_outside_commands(text, 40))

    assert rows == ["Decrypt it first with", command, "or re-run with `--backend sops`."]


def test_an_apostrophe_in_backticks_quotes_nothing():
    text = Text("Run `can't stop` and it's `git add .` here")

    rows = _rows(break_outside_commands(text, 12))

    assert rows == ["Run", "`can't stop`", "and it's", "`git add .`", "here"]


def test_a_quote_that_never_closes_ends_the_command_at_its_backtick():
    rows = _rows(break_outside_commands(Text("`foo 'bar` baz qux"), 8))

    assert rows == ["`foo 'bar`", "baz qux"]


def test_a_lone_backtick_starts_no_command():
    rows = _rows(break_outside_commands(Text("a lone ` here and there"), 8))

    assert rows == ["a lone `", "here and", "there"]


def test_a_command_right_after_punctuation_is_kept_whole():
    """A command's first backtick after ``:`` was not taken to open it, so it was broken."""
    rows = _rows(break_outside_commands(Text("Run:`git add .` now"), 8))

    assert rows == ["Run:`git add .`", "now"]


def test_a_command_right_before_punctuation_is_kept_whole():
    """A command's last backtick before ``—`` was not taken to close it, so it was broken."""
    rows = _rows(break_outside_commands(Text("Then run `git add .`—or not"), 10))

    assert rows == ["Then run", "`git add .`—or", "not"]


def test_a_backtick_that_never_closes_starts_no_command():
    """With no command in it, the line breaks where Rich breaks it."""
    line = "run `git add . now"
    rich_rows = Text(line).wrap(Console(width=8), 8)

    assert _rows(break_outside_commands(Text(line), 8)) == [row.plain.rstrip() for row in rich_rows]

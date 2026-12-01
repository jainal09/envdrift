"""The CLI's output streams write every character instead of raising (#1017).

``envdrift.cli`` sets its streams up as it is imported. These tests stand in for the
platform with ``sys.platform`` and for stdout/stderr with streams over bytes, run that
setup again, and write what crashed the CLI: a path holding a byte that is not UTF-8
(the lone surrogate ``\\udce9`` Python reads it as) and the glyphs envdrift prints. The
integration twin, ``test_undecodable_path_output_e2e``, runs the real CLI.
"""

from __future__ import annotations

import io
import sys

import pytest

from envdrift import cli

_TEXT = "caf\udce9/.env ✓"


def _stream(encoding: str, errors: str) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors=errors, newline="")


def _written(stream: io.TextIOWrapper) -> bytes:
    stream.flush()
    buffer = stream.buffer
    assert isinstance(buffer, io.BytesIO)
    return buffer.getvalue()


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_a_strict_stream_writes_an_unencodable_character_as_its_escape(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    """The #1017 crash: a strict UTF-8 stdout raised on the surrogate in a path."""
    stdout, stderr = _stream("utf-8", "strict"), _stream("utf-8", "strict")
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    cli._force_utf8_output()
    stdout.write(_TEXT)
    stderr.write(_TEXT)

    assert (stdout.encoding, stdout.errors) == ("utf-8", "backslashreplace")
    assert _written(stdout) == b"caf\\udce9/.env \xe2\x9c\x93"
    assert (stderr.encoding, stderr.errors) == ("utf-8", "backslashreplace")
    assert _written(stderr) == b"caf\\udce9/.env \xe2\x9c\x93"


def test_a_strict_stream_in_another_encoding_keeps_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """A Latin-1 locale's stdout keeps its encoding, and escapes what Latin-1 lacks."""
    stdout = _stream("latin-1", "strict")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "stdout", stdout)

    cli._force_utf8_output()
    stdout.write("caf\xe9 ✓")

    assert _written(stdout) == b"caf\xe9 \\u2713"


def test_a_stream_that_writes_the_byte_back_keeps_its_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The C and C.UTF-8 locales write an undecodable byte back as it was: that stays."""
    stdout = _stream("utf-8", "surrogateescape")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "stdout", stdout)

    cli._force_utf8_output()
    stdout.write("caf\udce9")

    assert stdout.errors == "surrogateescape"
    assert _written(stdout) == b"caf\xe9"


def test_windows_streams_become_utf8_and_never_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """cp1252 cannot encode ``✓``: Windows streams are UTF-8, and replace what is left."""
    stdout, stderr = _stream("cp1252", "strict"), _stream("cp1252", "strict")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    cli._force_utf8_output()
    stdout.write(_TEXT)

    assert (stdout.encoding, stdout.errors) == ("utf-8", "replace")
    assert (stderr.encoding, stderr.errors) == ("utf-8", "replace")
    assert _written(stdout) == b"caf?/.env \xe2\x9c\x93"


def test_a_stream_that_is_not_a_text_wrapper_is_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "stdout", stdout)

    cli._force_utf8_output()

    assert sys.stdout is stdout

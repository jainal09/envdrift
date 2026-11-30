"""Pure structure-aware filters for the native scanner.

Extracted from ``native.py`` so the scanner module stays within CodeScene's
single-file LOC budget and the line/content classification helpers form a
cohesive, independently testable unit. These functions have no scanner state —
they take a line or file content and answer a yes/no structural question.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator
from itertools import accumulate
from typing import NamedTuple

from envdrift.core.encryption import is_dotenvx_public_key_var
from envdrift.core.partial_encryption import _is_sops_metadata_key
from envdrift.encryption.sops import SOPSEncryptionBackend

# A dotenvx public key is a secp256k1 *compressed* EC point: a 0x02/0x03 prefix
# byte followed by 32 bytes (64 hex chars) — 66 hex chars total. It is public by
# definition (not a secret) but is high-entropy and matches generic patterns, so
# we drop it at detection by value shape (anchored) regardless of var name. This
# complements the var-name skip (is_dotenvx_public_key_var) for cases where the
# key appears under an unexpected name. See #370.
_EC_PUBKEY_RE = re.compile(r"^0[23][0-9a-fA-F]{64}$")


# Code member-access shape: identifier segments chained by ``.`` / ``?.`` / ``->``,
# optional trailing call parens — e.g. ``config.Password``, ``handler.ReadToken()``,
# ``obj?.Property``, ``ptr->field``, ``this.props.apiKey``. The generic-secret rule
# uses this to drop values that look like dotted *code references* without
# discarding every value that merely contains a ``.``/``?`` — a high-entropy
# dotted password like ``Xk9.mQ2vLp8wRt4nZs6yBdFh`` is a real secret and must
# still be reported (it already cleared the entropy gate) (#413).
_MEMBER_ACCESS_SHAPE_RE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$]*"  # leading identifier
    r"(?:\s*(?:\?\.|\.|->)\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\(\s*\))?)+$"
)
# Real code segments are word-like identifiers; split a chain on its access ops.
_MEMBER_SPLIT_RE = re.compile(r"\?\.|->|\.")
_VOWEL_RE = re.compile(r"[AaEeIiOoUu]")
# Min vowel density of a real identifier: >=1 vowel per 6 chars. A single-vowel
# test is too permissive — random base62 noise with one stray vowel (e.g.
# ``mQ2vLpaWRt4nZs6yBdFh``, 1/20) would be misread as code and a dotted secret
# silently skipped (#413). Density admits identifiers, rejects high-entropy noise.
_VOWEL_DENSITY_CHARS = 6


def _segment_is_word_like(seg: str) -> bool:
    """True if a member-access segment is real code, not random secret noise.

    Word-like: a trailing ``()`` call, a short member (<=4 chars), or a longer
    identifier with natural vowel density. Long vowel-sparse segments are noise.
    """
    if seg.endswith("()") or len(seg) <= 4:  # method call / short member (env, id)
        return True
    return len(_VOWEL_RE.findall(seg)) * _VOWEL_DENSITY_CHARS >= len(seg)


def _looks_like_code_member_access(value: str) -> bool:
    """True if ``value`` is a dotted/arrow code member-access chain, not a secret.

    Requires the member-access shape AND that *every* segment is word-like, so a
    high-entropy dotted password whose segments are random base62 noise — even
    noise with a stray vowel — is reported as a generic-secret, not skipped (#413).
    """
    if not _MEMBER_ACCESS_SHAPE_RE.match(value):
        return False
    # The shape regex guarantees a non-empty identifier after each access operator.
    return all(_segment_is_word_like(seg.strip()) for seg in _MEMBER_SPLIT_RE.split(value))


# Structure-aware encryption detection (#348). A bare ``"encrypted:" in content``
# / ``"sops:" in content`` substring check misfires on plaintext that merely
# mentions the marker — e.g. a comment ``# this is not encrypted: true`` or a
# value ``MESSAGE=not encrypted: yes`` would suppress the unencrypted-env-file
# policy and hide a real leak. We instead require the marker in its real
# structural position.

# dotenvx: ``encrypted:`` must be the (optionally quoted) start of an assignment's
# *value* — ``NAME="encrypted:..."`` / ``NAME=encrypted:...`` — not anywhere in the
# line (and never inside a comment line, which is excluded separately). The quote
# may be a backtick: dotenvx keeps a backtick-quoted value's backticks around its
# ciphertext (#964).
_DOTENVX_VALUE_RE = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*[\"'`]?encrypted:",
)

# SOPS: a canonical ``ENC[AES256_GCM,...]`` value envelope (dotenv- or YAML-style).
_SOPS_ENC_RE = re.compile(r"ENC\[AES256_GCM,")

# SOPS metadata block markers, matched per (non-comment) line. *Derived* from the
# canonical set on ``envdrift.encryption.sops.SOPSEncryptionBackend`` (the single
# source of truth) so the scanner and the encryption backend can never silently
# diverge: a new SOPS format variant added there is honoured here automatically.
# The canonical patterns are compiled with ``re.MULTILINE`` for whole-content
# ``.search()``; the scanner instead matches each line with ``.match()``, so we
# recompile the same source strings without ``re.MULTILINE`` (with per-line input
# the multiline ``^``/``$`` anchors are equivalent to plain ``.match()`` anchoring,
# verified by parity test). A bare ``^sops[:_]`` prefix was too loose: it matched
# plaintext dotenv assignments like ``sops_token=...`` / ``sops_enabled=...`` (vars
# that merely *start with* ``sops_``), misclassifying an unencrypted file as
# encrypted (#348). SOPS only emits ``sops_version`` / ``sops_mac`` keys in its
# dotenv metadata trailer.
_SOPS_METADATA_RES = tuple(
    re.compile(pattern.pattern, pattern.flags & ~re.MULTILINE)
    for pattern in SOPSEncryptionBackend.SOPS_METADATA_PATTERNS
)


def _line_is_dotenvx_encrypted(line: str) -> bool:
    """True if ``line`` assigns an actual dotenvx-encrypted value."""
    return bool(_DOTENVX_VALUE_RE.match(line))


def _line_is_sops_metadata(line: str) -> bool:
    """True if ``line`` is a canonical SOPS metadata-block marker."""
    return any(pattern.match(line) for pattern in _SOPS_METADATA_RES)


# The extent of an already-encrypted value on a line, its assignment included: a dotenvx value
# runs to the end of its ``encrypted:`` token (and its closing quote), a SOPS value to the end of
# its ``ENC[AES256_GCM,...]`` envelope. Neither holds whitespace, so whatever follows on the line
# is plaintext. Nor does dotenvx's base64 hold a ``#``: text after one, inside the quotes or not,
# is plaintext that dotenvx left as it was (#947), and is scanned.
_DOTENVX_VALUE_SPAN_RE = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*[\"'`]?encrypted:[^\s\"'`#]*[\"'`]?",
)
# A SOPS value runs from its envelope to the envelope's ``]``, or to the end of the line. Its
# assignment, ``NAME=`` or ``"name": "``, is found by stepping back from the envelope, not by a
# regex: an optional name before the envelope made a regex retry a long run of name characters
# at every position of the line, so a 40,000-character line took guard 49 seconds.
_SOPS_VALUE_MARKER = "ENC[AES256_GCM,"
_QUOTES = "\"'"
# Matched against the text before an envelope, reversed: the assignment read backwards, as far as
# the run of name characters before its ``=`` or ``:``. Anchored, so linear in what it reads.
_SOPS_ASSIGNMENT_REVERSED_RE = re.compile(r"[\"']?\s*[=:]\s*[\"']?([\w.-]*)")
_NAME_START_RE = re.compile(r"[A-Za-z_]")
# An assignment the entropy check reads: a name in any case (#369), ``=`` or ``:``, and a value of
# 16 or more characters, as ``[A-Za-z_][A-Za-z0-9_]*\s*[=:]\s*["']?([^"'\s=]{16,})["']?`` matches
# it. Found from each ``=`` and ``:``, not by that regex: unanchored, it retried a long run of name
# characters at every position of the line, in time quadratic in the line's length (#995).
_ASSIGNMENT_SEPARATOR_RE = re.compile(r"[=:]")
# Matched against the text before a separator, reversed: the run of name characters before it.
_ASSIGNMENT_NAME_REVERSED_RE = re.compile(r"\s*([A-Za-z0-9_]*)")
_ASSIGNMENT_VALUE_RE = re.compile(r"\s*[\"']?([^\"'\s=]{16,})[\"']?")
# The value of an assignment, as far as its first whitespace (and closing quote).
_VALUE_TOKEN_RE = re.compile(r"\s*[\"']?[^\s\"']*[\"']?")
# Where str.splitlines() breaks a line and git does not. A line counts to its line break (#937),
# but an assignment can start after one of these, as at the start of the line. A lone \r is one
# of them: a line that git, and a scanner counting as it does, numbers can hold one, and
# dotenvx starts a line after it (#1049).
_NON_GIT_LINE_BREAK_RE = re.compile("[\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")


def _segments(line: str) -> list[tuple[int, str]]:
    """``line`` cut where ``str.splitlines()`` would cut it, each piece with its offset."""
    segments: list[tuple[int, str]] = []
    start = 0
    for separator in _NON_GIT_LINE_BREAK_RE.finditer(line):
        segments.append((start, line[start : separator.start()]))
        start = separator.end()
    segments.append((start, line[start:]))
    return segments


def _sops_assignment_start(line: str, marker: int, floor: int) -> int:
    """Where the assignment of the SOPS value at ``marker`` starts, or ``marker`` if it has none.

    The assignment is the text ``["']?[A-Za-z_][\\w.-]*["']?\\s*[=:]\\s*["']?`` matches right
    before the envelope, at its leftmost start, read backwards from the envelope in time linear in
    its length. ``floor`` is where the previous value ended: an assignment does not reach back
    past it.
    """
    assignment = _SOPS_ASSIGNMENT_REVERSED_RE.match(line[floor:marker][::-1])
    if assignment is None:
        return marker
    run_start = marker - assignment.end()
    # The name starts at the run's first ASCII letter or underscore, after the quote before it
    # when it starts the run.
    name = _NAME_START_RE.search(line, run_start, marker - assignment.start(1))
    if name is None:
        return marker
    quoted = run_start > floor and line[run_start - 1] in _QUOTES
    return name.start() - 1 if quoted and name.start() == run_start else name.start()


def _secret_group(match: re.Match[str]) -> int:
    """The group of a pattern's ``match`` that holds the secret: the first, if it matched, else 0.

    A pattern's leading boundary, such as the character before a key that aws-access-key-id
    reads, is not part of the secret. The secret's own span decides whether it lies in an
    encrypted value, and where its finding's column is.
    """
    return 1 if match.re.groups and match.group(1) is not None else 0


def _assignments(line: str) -> Iterator[tuple[int, int, int, str]]:
    """The ``(start, end, value_start, value)`` of each assignment the entropy check reads.

    Exactly that regex's matches, left to right, in time linear in the line's length: the name
    before a separator is looked for no further back than the separator before it.
    """
    floor = 0
    previous = -1
    for separator in _ASSIGNMENT_SEPARATOR_RE.finditer(line):
        at = separator.start()
        segment_start, previous = max(floor, previous + 1), at
        if at < floor:
            continue
        run = _ASSIGNMENT_NAME_REVERSED_RE.match(line[segment_start:at][::-1])
        name = run and _NAME_START_RE.search(line, at - run.end(1), at - run.start(1))
        value = _ASSIGNMENT_VALUE_RE.match(line, at + 1) if name else None
        if name and value:
            yield name.start(), value.end(), value.start(1), value.group(1)
            floor = value.end()


def _sops_value_spans(line: str) -> list[tuple[int, int]]:
    """The spans of the SOPS values on ``line``, each with its assignment."""
    spans: list[tuple[int, int]] = []
    floor = 0
    while (marker := line.find(_SOPS_VALUE_MARKER, floor)) != -1:
        close = line.find("]", marker + len(_SOPS_VALUE_MARKER))
        end = len(line) if close == -1 else close + 1
        spans.append((_sops_assignment_start(line, marker, floor), end))
        floor = end
    return spans


def _encrypted_value_spans(line: str) -> list[tuple[int, int]]:
    """The ``(start, end)`` spans of ``line`` that hold an already-encrypted value.

    Structure-aware (mirrors the file-level ``_content_is_encrypted``): a bare
    ``"encrypted:" in line`` / ``"ENC[" in line`` substring check misfires on a
    plaintext line that merely *mentions* the marker — e.g.
    ``DATA=ENC[something] AKIA…`` or ``URL=https://x/encrypted:y?key=AKIA…`` (#413).
    We instead require the marker in its real structural position: a
    dotenvx-encrypted value (anchored value-position ``encrypted:``) or a
    canonical SOPS ``ENC[AES256_GCM,`` envelope — not a bare ``ENC[``.

    Only the value is skipped, not its whole line: a plaintext secret after it
    on the same line, past a space or a form feed, is still found (#937). A
    dotenvx value is looked for at the start of each piece of the line that
    ``str.splitlines()`` would cut, as it was before lines ran to their break.
    """
    spans = _sops_value_spans(line)
    for offset, segment in _segments(line):
        dotenvx = _DOTENVX_VALUE_SPAN_RE.match(segment)
        if dotenvx:
            spans.append((offset + dotenvx.start(), offset + dotenvx.end()))
    return spans


def _skipped_value_spans(line: str, *, sops: bool = False) -> list[tuple[int, int]]:
    """The spans of ``line`` that pattern and entropy scanning leave out.

    The encrypted values, which are never re-flagged, and dotenvx's public key. Shared by
    both scans so they stay in sync. In a SOPS file (``sops``), also each assignment of a
    key of SOPS's own metadata, such as ``sops_age__list_0__map_recipient``: its values are
    the recipients' public keys, their encrypted data keys and the MAC, high-entropy but no
    secret (#1055), and they run to the end of the line (the age armor holds spaces). A
    value SOPS left unencrypted sits under the user's own name, so it is still scanned.
    """
    spans = _encrypted_value_spans(line)
    for offset, segment in _segments(line):
        name, equals, _ = segment.partition("=")
        if not equals:
            continue
        if sops and _is_sops_metadata_key(name.strip()):
            spans.append((offset, offset + len(segment)))
        elif is_dotenvx_public_key_var(name.strip()):
            value = _VALUE_TOKEN_RE.match(segment, len(name) + 1)
            spans.append((offset, offset + (value.end() if value else len(segment))))
    return spans


# The line that opens a YAML file's ``sops:`` mapping: a top-level key, at column 0, as
# ``SOPSEncryptionBackend.SOPS_METADATA_PATTERNS`` matches it, or with a comment after it,
# which sops still reads. Only a file already known to be a SOPS file is searched for it.
_SOPS_YAML_BLOCK_RE = re.compile(r"sops:(?:[ \t]+#.*)?\s*$")


def _sops_yaml_block_lines(lines: list[str]) -> frozenset[int]:
    """The numbers, from 1, of the lines in a YAML file's top-level ``sops:`` mapping.

    SOPS writes its metadata there, as the dotenv format's ``sops_*`` keys: each recipient
    and its encrypted data key, the MAC and the dates (#1055). The mapping runs from the
    ``sops:`` line to the next line that starts at column 0 (another top-level key, or a
    ``---``), or to the end of the file. A blank line, an indented one or a comment does not
    end it.
    """
    block: set[int] = set()
    inside = False
    for number, line in enumerate(lines, start=1):
        if inside and line[:1] not in ("", " ", "\t", "#"):
            inside = False
        if not inside and _SOPS_YAML_BLOCK_RE.match(line):
            inside = True
        if inside:
            block.add(number)
    return frozenset(block)


class _Spans:
    """Spans of a line, sorted once so that each overlap test is a binary search.

    A long line can hold thousands of encrypted values and thousands of candidates: testing each
    candidate against every span took time quadratic in the line's length (reported by
    CodeRabbit on #936).
    """

    def __init__(self, spans: Iterable[tuple[int, int]]) -> None:
        ordered = sorted(spans)
        self._starts = [start for start, _ in ordered]
        # The furthest end of the spans up to each one, in order of their starts
        self._reach = list(accumulate((end for _, end in ordered), max))

    def __bool__(self) -> bool:
        return bool(self._starts)

    def overlaps(self, start: int, end: int) -> bool:
        """True if ``[start, end)`` overlaps a span: ``start < span_end and span_start < end``."""
        before = bisect_left(self._starts, end)  # the spans that start before ``end``
        return before > 0 and self._reach[before - 1] > start


class _LineValues(NamedTuple):
    """A line's encrypted values, the length of its plain-ASCII start, and its UTF-8 offsets."""

    spans: _Spans
    plain: int
    # The UTF-8 offset of each character, for a line that is not all plain; None for one that is
    byte_starts: list[int] | None


def _plain_length(line: str) -> int:
    """How long the start of ``line`` is that every scanner counts columns in alike.

    It ends at a NUL, which the native scanner drops before it counts, or at a character outside
    ASCII, which gitleaks counts in bytes.
    """
    nul = line.find("\x00")
    start = line if nul < 0 else line[:nul]
    try:
        start.encode("ascii")
    except UnicodeEncodeError as outside_ascii:
        return outside_ascii.start
    return len(start)


def _line_values(line: str) -> _LineValues:
    """The encrypted values of ``line``, as :func:`_outside_encrypted_values` checks a column.

    ``line`` is decoded with ``surrogateescape``, so its UTF-8 encoding is the file's bytes.
    """
    spans = _Spans(_encrypted_value_spans(line))
    plain = _plain_length(line)
    if plain == len(line):
        return _LineValues(spans, plain, None)
    sizes = (len(char.encode("utf-8", "surrogateescape")) for char in line)
    return _LineValues(spans, plain, [0, *accumulate(sizes)][:-1])


def _outside_encrypted_values(
    values: _LineValues, column_number: int | None, *, in_bytes: bool = False
) -> bool:
    """True if a finding at 1-based ``column_number`` is in none of its line's encrypted ``values``.

    Without a column, only a line that holds no encrypted value qualifies. With one, a plaintext
    secret after an encrypted value on the same line does (#937).

    Past a NUL or a non-ASCII character, scanners count a column differently (#936). A column
    ``in_bytes``, as gitleaks counts it, is turned into the character it starts. Any other column
    there qualifies unchecked, so a plaintext secret is never dropped on a guess: the native
    scanner counts without the NULs it drops, and leaves out its own findings in encrypted values.
    """
    if column_number is None:
        return not values.spans
    start = column_number - 1
    if start > values.plain:
        if not in_bytes or values.byte_starts is None:
            return True
        start = bisect_right(values.byte_starts, start) - 1
    return not values.spans.overlaps(start, start + 1)


def _content_has_sops_markers(content: str) -> bool:
    """True if ``content`` carries canonical SOPS structural markers.

    Requires either an ``ENC[AES256_GCM,...]`` value envelope or a canonical SOPS
    metadata key (top-level ``sops:`` / ``"sops":`` / ``sops_version=`` /
    ``sops_mac=``), each on a non-comment line — not a loose substring match and
    not an arbitrary ``sops_*`` plaintext var. Comment lines are skipped so the
    SOPS path is consistent with the dotenvx path in ``_content_is_encrypted``.
    """
    for line in content.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if _SOPS_ENC_RE.search(line):
            return True
        if _line_is_sops_metadata(line):
            return True
    return False


def _content_is_encrypted(content: str) -> bool:
    """True if ``content`` is dotenvx- or SOPS-encrypted (structure-aware).

    Comment lines (stripped form starts with ``#``) never count on any path, so
    the dotenvx, SOPS-envelope, and SOPS-metadata checks stay consistent: a plain
    comment that merely *mentions* ``encrypted:`` / ``ENC[AES256_GCM,`` / ``sops:``
    does not suppress the unencrypted-file policy (#348). The dotenvx marker must
    sit in value position on an assignment line; SOPS detection (envelope or
    canonical metadata key) is delegated to ``_content_has_sops_markers``, which
    applies the same comment filter.
    """
    for line in content.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if _line_is_dotenvx_encrypted(line):
            return True
    return _content_has_sops_markers(content)

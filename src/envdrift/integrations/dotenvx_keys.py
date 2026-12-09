"""How dotenvx reads ``.env.keys`` and names its keys, reproduced for envdrift.

envdrift has to know which private key a folder holds for a file *exactly as the
dotenvx binary sees it*. If it reads a different key than dotenvx, it seeds,
compares or verifies one key while dotenvx uses another (#938). This module is
that single rule, ported from the pinned dotenvx 2.38.2 bundle and checked
against the real binary:

- :func:`parse_assignments` is dotenvx's ``.env`` scanner. A UTF-8 BOM,
  ``export``, spaces around ``=``, the ``KEY: value`` form, all three quote
  styles and inline comments read the same way here as in dotenvx. Repeated
  names keep every value, in file order, as dotenvx does.
- :func:`private_key_candidates` splits values on ``,`` the way dotenvx builds
  its key ring, so ``KEY=a,b`` holds two keys.
- :func:`dotenvx_key_names` derives ``DOTENV_PUBLIC_KEY*`` and
  ``DOTENV_PRIVATE_KEY*`` from a filename as dotenvx does
  (``.env.prod.eu.west`` gives ``PROD_EU``, ``secrets.env`` gives
  ``SECRETSDEVELOPMENT``).
- :func:`public_key_for` derives the compressed secp256k1 public key of a
  private key with plain integer arithmetic (no new dependency). It accepts a
  key exactly when dotenvx's ``new PrivateKey(Buffer.from(hex, "hex"))`` does.
- :func:`plan_key_reuse` and :func:`key_outcome_problem` are the checks the
  dotenvx wrapper runs before and after ``dotenvx encrypt``.

Everything here works on text. Reading and writing files, and turning a refusal
into a ``DotenvxError``, is left to the callers.
"""

from __future__ import annotations

import io
import os
import re
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

# JavaScript's ``\s`` and ``String.prototype.trim`` set. It differs from Python's
# ``str.isspace``: it includes the BOM (U+FEFF) and leaves out U+001C-U+001F and
# U+0085. dotenvx relies on it to read a BOM-prefixed first line.
_JS_SPACE_CLASS = "\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_JS_SPACE_CHARS = (
    "\t\n\v\f\r \u00a0\u1680"
    + "".join(chr(code) for code in range(0x2000, 0x200B))
    + "\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_S = f"[{_JS_SPACE_CLASS}]"
# JavaScript's multiline ``^`` and ``$``: a line starts after any of its line
# terminators, not only after ``\n``.
_BOL = r"(?:(?<=[\n\r\u2028\u2029])|\A)"
_EOL = r"(?=[\n\r\u2028\u2029]|\Z)"

# dotenvx's LINE regex, with JavaScript's ``\w`` (ASCII only), ``\s`` and ``.``.
_LINE_RE = re.compile(
    _BOL
    + _S
    + "*(?:export"
    + _S
    + "+)?([A-Za-z0-9_.-]+)(?:"
    + _S
    + "*="
    + _S
    + "*?|:"
    + _S
    + "+?)("
    + _S
    + r"*'(?:\\'|[^'])*'|"
    + _S
    + r'*"(?:\\"|[^"])*"|'
    + _S
    + r"*`(?:\\`|[^`])*`|[^#\r\n]+)?"
    + _S
    + r"*(?:#[^\n\r\u2028\u2029]*)?"
    + _EOL
)
_SURROUNDING_QUOTES_RE = re.compile(_BOL + r"(['\"`])([\s\S]*)\1" + _EOL)
# A line end in text with "\n" line ends, as ``_BOL`` and ``_EOL`` read one.
_LINE_END_RE = re.compile(r"[\n\u2028\u2029]")
_MULTILINE_BREAK_RE = re.compile(r"[\n\r\u2028\u2029]")
_LINE_SPLIT_RE = re.compile(r"(\r\n|[\n\r\u2028\u2029])")
# A value that is one token in a single pair of the quotes dotenvx reads.
_QUOTED_TOKEN_RE = re.compile(r"(['\"`])[\s\S]*\1")

PRIVATE_KEY_PREFIX = "DOTENV_PRIVATE_KEY"
PUBLIC_KEY_PREFIX = "DOTENV_PUBLIC_KEY"
ENCRYPTED_PREFIX = "encrypted:"
# dotenvx's encrypt leaves a key whose name ends with this as plaintext (#1048).
PLAIN_KEY_SUFFIX = "_PLAIN"
# The policy file dotenvx reads from its working directory when there is one.
ENVFILE_NAME = "Envfile"


def is_plain_key(name: str) -> bool:
    """Return True if dotenvx's encrypt leaves the key ``name`` as plaintext (#1048).

    dotenvx 2.38.2 tests the name with ``/_PLAIN$/``, case-sensitive: ``NOTE_PLAIN``
    and a bare ``_PLAIN`` stay plaintext, while ``note_plain``, ``NOTE_plain``,
    ``PLAIN`` and ``X_PLAIN_Y`` are encrypted, whatever the value's quotes or an
    ``export``. It skips them only when :func:`plain_keys_apply`.
    """
    return name.endswith(PLAIN_KEY_SUFFIX)


def plain_keys_apply(cwd: Path | str | None = None) -> bool:
    """Return True if dotenvx's encrypt, run in ``cwd``, leaves the ``_PLAIN`` keys plain.

    It does unless it reads an ``Envfile`` in that directory (the current one by
    default): then the Envfile's policy decides which keys are encrypted, and by
    default every key is, ``_PLAIN`` ones included. Any entry under that name
    counts, since dotenvx fails on one it cannot read instead of applying the rule.
    """
    folder = Path(cwd) if cwd else Path()
    return not os.path.lexists(folder / ENVFILE_NAME)


# secp256k1 domain parameters (SEC 2, section 2.4.1).
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_PUBLIC_KEY_HEX_RE = re.compile(r"(?:0[23][0-9a-f]{64}|04[0-9a-f]{128})")

# The banner dotenvx writes above a file's public key (prependPublicKey).
PUBLIC_KEY_BANNER = (
    "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/\n"
    "#/            public-key encryption for .env files          /\n"
    "#/       [how it works](https://dotenvx.com/encryption)     /\n"
    "#/----------------------------------------------------------/"
)


class KeyReuseError(ValueError):
    """The keys file cannot tell which key a file must be encrypted with."""


def _clean_value(raw: str | None) -> str:
    """Turn a matched raw value into the value dotenvx stores, quotes removed."""
    text = (raw or "").strip(_JS_SPACE_CHARS)
    quote = text[:1] if text[:1] in ("'", '"', "`") else ""
    text = _SURROUNDING_QUOTES_RE.sub(r"\2", text)
    if quote == "'":
        text = text.replace("\\'", "'")
    elif quote == '"':
        text = text.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
    return text


def parse_assignments(text: str) -> dict[str, list[str]]:
    """Parse dotenv text the way dotenvx does.

    Returns each name with all of its values in file order. dotenvx keeps
    every value of a repeated name and builds its key ring from all of them,
    so a second ``DOTENV_PRIVATE_KEY_PRODUCTION`` line is a second key, not a
    replacement of the first.
    """
    normalized = re.sub(r"\r\n?", "\n", text)
    parsed: dict[str, list[str]] = {}
    for match in _LINE_RE.finditer(normalized):
        parsed.setdefault(match.group(1), []).append(_clean_value(match.group(2)))
    return parsed


def _line_breaks(flat: str) -> list[int]:
    """Return the index of every ``\\n`` in ``flat``."""
    return [index for index, char in enumerate(flat) if char == "\n"]


def _value_bounds(flat: str, match: re.Match[str]) -> tuple[int, int]:
    """Return ``(start, end)`` of ``match``'s value token, or its delimiter end when empty."""
    raw = match.group(2) or ""
    if raw.strip(_JS_SPACE_CHARS):
        start = match.start(2) + len(raw) - len(raw.lstrip(_JS_SPACE_CHARS))
        return start, match.start(2) + len(raw.rstrip(_JS_SPACE_CHARS))
    end = match.end(1) + 1 if flat[match.end(1)] == ":" else flat.find("=", match.end(1)) + 1
    return end, end


def value_continuation_lines(text: str, name: str | None = None) -> set[int]:
    """Return the indices of the ``text.split("\\n")`` lines that continue a value.

    dotenvx reads a value across lines when it is quoted or starts on a line
    after its name (#1104). Those lines are the value's text, not comments or
    assignments of their own, so a writer that edits lines must leave them
    alone, or drop them with the value it replaces. With ``name``, only the
    lines of the values assigned to ``name`` are returned.
    """
    flat = text.replace("\r\n", "\n")
    breaks = _line_breaks(flat)
    inside: set[int] = set()
    for match in _LINE_RE.finditer(flat):
        if name not in (None, match.group(1)):
            continue
        first = bisect_left(breaks, match.end(1))
        _, end = _value_bounds(flat, match)
        inside.update(range(first + 1, bisect_left(breaks, end) + 1))
    return inside


def assignment_values(text: str, name: str) -> list[str]:
    """Return every value assigned to ``name`` in ``text``, in file order."""
    return list(parse_assignments(text).get(name, []))


_LINE_SPACE = f"[{_JS_SPACE_CLASS.replace(chr(10), '').replace(chr(13), '')}]"


def assignment_line_pattern(name: str) -> re.Pattern[str]:
    """Match the start of one line that dotenvx reads as an assignment to ``name``.

    The per-line form of :func:`parse_assignments`: optional whitespace (a BOM
    included), optional ``export``, the name, then ``=`` or ``: ``. Writers use
    it to find every line a reader would load for ``name``.
    """
    return re.compile(
        rf"^{_LINE_SPACE}*(?:export{_LINE_SPACE}+)?{re.escape(name)}{_LINE_SPACE}*(?:=|:{_LINE_SPACE})"
    )


def private_key_candidates(values: list[str]) -> list[str]:
    """Split private-key values on ``,`` like dotenvx's key ring does."""
    return [piece for value in values for piece in value.split(",")]


def private_keys(text: str) -> dict[str, list[str]]:
    """Return every ``DOTENV_PRIVATE_KEY*`` name in ``text`` with all its values."""
    return {
        name: values
        for name, values in parse_assignments(text).items()
        if name.startswith(PRIVATE_KEY_PREFIX)
    }


def public_key_values(text: str) -> list[str]:
    """Return the value of every ``DOTENV_PUBLIC_KEY*`` assignment in ``text``."""
    return [
        value
        for name, values in parse_assignments(text).items()
        if name.startswith(PUBLIC_KEY_PREFIX)
        for value in values
    ]


def has_encrypted_values(text: str) -> bool:
    """Return True if any non-public-key value in ``text`` is dotenvx ciphertext."""
    return any(
        value.startswith(ENCRYPTED_PREFIX)
        for name, values in parse_assignments(text).items()
        if not name.startswith(PUBLIC_KEY_PREFIX)
        for value in values
    )


# A name as dotenvx reads it before a line's ``=``: an optional ``export``, then ASCII letters,
# digits, ``_``, ``.`` and ``-`` only, as in ``_LINE_RE``.
_READABLE_NAME_RE = re.compile(_S + "*(?:export" + _S + "+)?[A-Za-z0-9_.-]+" + _S + "*")


def dotenvx_reads_name(name: str) -> bool:
    """Return True if dotenvx reads ``name``, the text before a line's ``=``, as a name.

    dotenvx skips a line whose name holds any other character, such as ``CAFÉ=x`` or
    ``MY KEY=x``: it neither loads nor encrypts the value (#1051).
    """
    return _READABLE_NAME_RE.fullmatch(name) is not None


def colon_assignments(text: str) -> list[tuple[str, str]]:
    """Return each ``KEY: value`` assignment dotenvx reads in ``text``, as its name and value.

    dotenvx loads such a line as it loads ``KEY=value``, but its encrypt rewrites only
    ``KEY=value`` lines, so the value stays plaintext (#1050). python-dotenv, which
    envdrift's parser follows, does not load it at all. The value is the one dotenvx stores.
    """
    flat = re.sub(r"\r\n?", "\n", text)
    return [
        (match.group(1), _clean_value(match.group(2)))
        for match in _LINE_RE.finditer(flat)
        if flat[match.end(1)] == ":"
    ]


@dataclass(frozen=True)
class WrittenAssignment:
    """One assignment dotenvx reads, with its value as written.

    ``value`` runs from the value's first character to the end of the line it ends on, so
    it keeps its quotes and any ``#`` text after it, as a ``KEY=value`` line shows them.
    """

    name: str
    value: str
    colon: bool  # written as ``KEY: value``
    split: bool  # the value starts on a later line than the name


def written_assignments(text: str) -> list[WrittenAssignment]:
    """Return each assignment with a value that dotenvx reads in ``text``, in file order.

    A check that reads one line at a time misreads two kinds: a ``KEY: value`` line, which
    python-dotenv does not load (#1050), and a value on a later line than its name, which
    dotenvx reads because the whitespace around its ``=``, or after its ``:``, can hold a
    line break, as in ``DB_PASSWORD:`` or ``KEY`` with the value on the next line.
    """
    flat = re.sub(r"\r\n?", "\n", text)
    found: list[WrittenAssignment] = []
    for match in _LINE_RE.finditer(flat):
        raw = match.group(2)
        if raw is None:
            continue
        start = match.start(2) + len(raw) - len(raw.lstrip(_JS_SPACE_CHARS))
        line_end = _LINE_END_RE.search(flat, match.end(2))
        value = flat[start : line_end.start() if line_end else len(flat)].rstrip(_JS_SPACE_CHARS)
        colon = flat[match.end(1)] == ":"
        split = _LINE_END_RE.search(flat, match.end(1), start) is not None
        found.append(WrittenAssignment(match.group(1), value, colon, split))
    return found


def comment_cut_names(text: str, *, colon_only: bool = False) -> list[str]:
    """Return the names whose unquoted value dotenvx ends at a ``#`` touching it (#947).

    dotenvx ends an unquoted value at its first ``#`` and reads the rest of the line
    as a comment, wherever that ``#`` is. python-dotenv, which envdrift follows,
    starts a comment only at a ``#`` after whitespace, so ``PASSWORD=hunter2#Spring``
    holds ``hunter2#Spring``: dotenvx would encrypt ``hunter2`` and leave ``#Spring``
    in the file as plaintext. A ``#`` right after ``=`` (``COLOR=#FF0000``) makes the
    whole value a comment to dotenvx. Inside quotes a ``#`` is value text to both.

    With ``colon_only``, only ``KEY: value`` lines count, so a ``KEY=value`` line under
    the same name does not: dotenvx stores such a value up to the ``#`` (what
    ``colon_assignments`` returns), and the rest of the line stays plaintext.
    """
    flat = re.sub(r"\r\n?", "\n", text)
    names: list[str] = []
    for match in _LINE_RE.finditer(flat):
        if colon_only and flat[match.end(1)] != ":":
            continue
        if _cut_at_a_hash(flat, match) and match.group(1) not in names:
            names.append(match.group(1))
    return names


def _cut_at_a_hash(flat: str, match: re.Match[str]) -> bool:
    """Whether dotenvx ends the unquoted value of ``match`` at a ``#`` that touches it."""
    value = match.group(2)
    if _QUOTED_TOKEN_RE.fullmatch((value or "").strip(_JS_SPACE_CHARS)):
        return False
    # The unquoted value runs to the first "#"; without a value, the "#" follows "=".
    hash_at = match.end(2) if value is not None else flat.find("#", match.end(1), match.end())
    if flat[hash_at : hash_at + 1] != "#":
        return False
    return hash_at > 0 and flat[hash_at - 1] not in _JS_SPACE_CHARS


@dataclass(frozen=True)
class CiphertextValue:
    """One dotenvx ciphertext value in a text: its name, and where the ciphertext is.

    ``start`` and ``end`` bound the ciphertext alone, inside any quotes around it,
    so replacing that span keeps the quotes the value has.
    """

    name: str
    start: int
    end: int
    ciphertext: str


def ciphertext_values(text: str) -> list[CiphertextValue]:
    """Return every value of ``text`` that dotenvx decrypts, in file order (#946).

    ``text`` must have ``\\n`` line ends: the spans are positions in it. dotenvx's
    own scanner finds the values, so a line inside a quoted multi-line value is
    never taken for an assignment of its own.
    """
    values: list[CiphertextValue] = []
    for match in _LINE_RE.finditer(text):
        raw = match.group(2)
        if raw is None:
            continue
        start = match.start(2) + len(raw) - len(raw.lstrip(_JS_SPACE_CHARS))
        token = raw.strip(_JS_SPACE_CHARS)
        if _QUOTED_TOKEN_RE.fullmatch(token):
            start, token = start + 1, token[1:-1]
        if token.startswith(ENCRYPTED_PREFIX):
            values.append(CiphertextValue(match.group(1), start, start + len(token), token))
    return values


def multiline_value_spans(text: str) -> list[tuple[int, int]]:
    """The ``(start, end)`` of each assignment of ``text`` whose value runs past its name's line.

    A quoted value can span lines, and dotenvx reads a line inside one, such as
    ``TOKEN=hello``, as part of the value, never as an assignment of its own (#1048). A
    value can also start on a later line than its name: the whitespace around dotenvx's
    ``=``, or after its ``:``, can hold a line break, so it reads ``DB_PASSWORD:`` and the
    line after it, or ``KEY`` and an ``=value`` line after it, as one assignment (#1050).
    Each span runs from the end of the name to the end of the value, quotes included, so
    every line of the value after the name's own line starts inside it. ``text`` is read
    with ``\\n`` line ends, as dotenvx reads it: with ``\\r\\n`` ones, a colon would take
    the ``\\r`` alone and miss the value on the next line. The positions are in ``text``.
    """
    flat = text.replace("\r\n", "\n")
    # Where ``flat`` holds a "\n" that was "\r\n": a position after it is one further in ``text``.
    joined = [match.start() - index for index, match in enumerate(re.finditer("\r\n", text))]
    spans: list[tuple[int, int]] = []
    for match in _LINE_RE.finditer(flat):
        start = match.end(1)
        _, end = _value_bounds(flat, match)
        if _MULTILINE_BREAK_RE.search(flat, start, end):
            spans.append((start + bisect_left(joined, start), end + bisect_left(joined, end)))
    return spans


@dataclass(frozen=True)
class MultilineAssignment:
    """One non-colon dotenvx assignment whose ``=`` or backtick value spans lines."""

    name: str
    start: int
    value: str
    cut: bool


def _needs_multiline_repair(flat: str, match: re.Match[str]) -> bool:
    """Whether ``EnvParser`` misses or truncates ``match``'s non-colon dotenvx value."""
    if flat[match.end(1)] == ":":
        return False
    val_start, val_end = _value_bounds(flat, match)
    if _MULTILINE_BREAK_RE.search(flat, match.end(1), val_start):
        return True
    return flat[val_start : val_start + 1] == "`" and bool(
        _MULTILINE_BREAK_RE.search(flat, val_start, val_end)
    )


def multiline_assignments(text: str) -> list[MultilineAssignment]:
    """Return non-colon dotenvx assignments in ``text`` whose ``=`` or backticks span lines."""
    flat = text.replace("\r\n", "\n")
    joined = [match.start() - index for index, match in enumerate(re.finditer("\r\n", text))]
    repaired: list[MultilineAssignment] = []
    for match in _LINE_RE.finditer(flat):
        if not _needs_multiline_repair(flat, match):
            continue
        pos = match.start(1)
        raw = (match.group(2) or "").replace("\r", "\n")
        repaired.append(
            MultilineAssignment(
                match.group(1),
                pos + bisect_left(joined, pos),
                _clean_value(raw),
                _cut_at_a_hash(flat, match),
            )
        )
    return repaired


def unverifiable_ciphertext(text: str) -> bool:
    """Whether ``text`` holds ciphertext but no public key to tie a private key to it.

    A file's public key is the only sign of which key its values were
    encrypted with, so without one no held key can be checked against them.
    """
    return has_encrypted_values(text) and not public_key_values(text)


def _canonical_env_filename(name: str) -> str:
    """dotenvx's canonicalEnvFilename: lowercase, ``.env*.txt`` loses ``.txt``."""
    base = name.lower()
    if base.startswith(".env") and base.endswith(".txt"):
        base = base[: -len(".txt")]
    return base


def dotenvx_environment(filename: str) -> str:
    """Return the environment name dotenvx derives from ``filename``.

    Mirrors dotenvx's ``environment()`` helper: the parts after ``.env.`` name
    it, joined with ``_``, and at most two of them count
    (``.env.prod.eu.west`` is ``prod_eu``). A name with no such part becomes
    ``development`` in place of its first ``.env`` (``secrets.env`` is
    ``secretsdevelopment``).
    """
    canonical = _canonical_env_filename(filename)
    parts = canonical.split(".")[2:]
    if not parts:
        return canonical.replace(".env", "development", 1)
    if len(parts) == 1:
        return parts[0]
    return "_".join(parts[:2])


def dotenvx_key_names(filename: str | Path) -> tuple[str, str]:
    """Return the ``(public, private)`` key names dotenvx gives ``filename``.

    This is the name dotenvx uses when the file has no public key of its own:
    ``DOTENV_PUBLIC_KEY``/``DOTENV_PRIVATE_KEY`` for ``.env``, otherwise
    ``DOTENV_*_KEY_<ENVIRONMENT>`` from :func:`dotenvx_environment`.
    """
    canonical = _canonical_env_filename(Path(filename).name)
    if canonical == ".env":
        return PUBLIC_KEY_PREFIX, PRIVATE_KEY_PREFIX
    suffix = dotenvx_environment(canonical).upper()
    return f"{PUBLIC_KEY_PREFIX}_{suffix}", f"{PRIVATE_KEY_PREFIX}_{suffix}"


def _node_hex_bytes(text: str) -> bytes:
    """Decode hex like Node's ``Buffer.from(text, "hex")``.

    Node decodes whole digit pairs from the start and stops at the first pair
    that is not hex, so ``<64 hex>zz`` still yields the 32-byte key and a
    trailing odd digit is dropped. dotenvx builds its private keys this way.
    """
    out = bytearray()
    for index in range(0, len(text) - 1, 2):
        pair = text[index : index + 2]
        if pair[0] not in _HEX_DIGITS or pair[1] not in _HEX_DIGITS:
            break
        out.append(int(pair, 16))
    return bytes(out)


def _point_add(
    left: tuple[int, int] | None, right: tuple[int, int] | None
) -> tuple[int, int] | None:
    """Add two points on secp256k1 (affine coordinates, ``None`` is infinity)."""
    if left is None:
        return right
    if right is None:
        return left
    if left[0] == right[0] and (left[1] + right[1]) % _P == 0:
        return None
    if left == right:
        slope = 3 * left[0] * left[0] * pow(2 * left[1], -1, _P) % _P
    else:
        slope = (right[1] - left[1]) * pow(right[0] - left[0], -1, _P) % _P
    x = (slope * slope - left[0] - right[0]) % _P
    return x, (slope * (left[0] - x) - left[1]) % _P


def _scalar_multiply(scalar: int) -> tuple[int, int]:
    """Return ``scalar * G`` by double-and-add.

    Not constant time. It only derives the public key of a key already on
    disk, to compare it with a file's header, so timing reveals nothing new.
    """
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = _G
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    if result is None:  # pragma: no cover - impossible for 0 < scalar < N
        raise ValueError("not a valid secp256k1 scalar")
    return result


def private_key_scalar(private_key: str) -> int | None:
    """Return the secp256k1 scalar dotenvx reads from ``private_key``, or None.

    ``None`` means dotenvx's key ring would silently skip the value.
    """
    secret = _node_hex_bytes(private_key)
    if len(secret) != 32:
        return None
    scalar = int.from_bytes(secret, "big")
    return scalar if 0 < scalar < _N else None


def public_key_for(private_key: str) -> str:
    """Return the compressed public key (lowercase hex) of a dotenvx private key.

    Raises:
        ValueError: dotenvx would not accept ``private_key`` as a key.
    """
    scalar = private_key_scalar(private_key)
    if scalar is None:
        raise ValueError("not a valid dotenvx private key")
    x, y = _scalar_multiply(scalar)
    return ("03" if y & 1 else "02") + format(x, "064x")


def normalize_public_key(value: str) -> str:
    """Return a public key in compressed lowercase form so two spellings compare equal.

    An uncompressed ``04<x><y>`` key becomes ``02<x>``/``03<x>``. Anything that
    is not a public key is returned lowercased, so it never matches a real key.
    """
    lowered = value.lower()
    if _PUBLIC_KEY_HEX_RE.fullmatch(lowered) and lowered.startswith("04"):
        x_hex, y_hex = lowered[2:66], lowered[66:]
        return ("03" if int(y_hex, 16) & 1 else "02") + x_hex
    return lowered


def key_identity(private_key: str) -> str:
    """Return a value that is equal for two spellings of the same key."""
    scalar = private_key_scalar(private_key)
    return format(scalar, "064x") if scalar is not None else private_key


def distinct_keys(values: list[str]) -> list[str]:
    """Return the distinct keys in ``values`` (first spelling kept, file order)."""
    seen: set[str] = set()
    distinct: list[str] = []
    for value in values:
        identity = key_identity(value)
        if identity not in seen:
            seen.add(identity)
            distinct.append(value)
    return distinct


def _keys_file_hint(env_file: Path, keys_file: Path) -> str:
    """Return the `` # -fk <path>`` suffix dotenvx adds for a non-default keys file."""
    try:
        relative = os.path.relpath(keys_file, Path(env_file).parent)
    except ValueError:  # another drive on Windows: Node's path.relative gives it absolute
        relative = str(Path(keys_file).absolute())
    return "" if relative == ".env.keys" else f" # -fk {relative}"


def seed_public_key(text: str, env_file: Path, keys_file: Path, public_key: str) -> str:
    """Prepend the public-key header dotenvx itself would write (mutateSrc).

    The block, its ``# <filename>`` line and the position after a ``#!`` first
    line all match dotenvx, so a seeded file looks exactly like one dotenvx
    encrypted. The name is the one dotenvx derives from the filename, which
    both dotenvx 1.x (looked up by name) and 2.x (first public key) then use.
    """
    public_name, _ = dotenvx_key_names(env_file)
    header = (
        f"{PUBLIC_KEY_BANNER}\n"
        f'{public_name}="{public_key}"{_keys_file_hint(env_file, keys_file)}\n'
        f"\n# {env_file.name}"
    )
    first, _, rest = text.partition("\n")
    if first.startswith("#!"):
        return f"{first}\n{header}\n{rest}"
    return f"{header}\n{text}"


_PUBLIC_KEY_LEAD_RE = re.compile(r"^[ \t\ufeff]*(?:export[ \t]+)?$")


def _public_key_separator(on_line: str) -> str:
    """Return the ``=`` or ``: `` delimiter to keep on a rewritten public-key line."""
    if "=" in on_line:
        return on_line
    if on_line.startswith(":"):
        return ": " if on_line == ":" else on_line
    return "="


def _line_bounds(flat: str, breaks: list[int], line_index: int) -> tuple[int, int]:
    """Return ``(start, end)`` character offsets of ``line_index`` in ``flat``."""
    start = 0 if line_index == 0 else breaks[line_index - 1] + 1
    end = breaks[line_index] if line_index < len(breaks) else len(flat)
    return start, end


def _all_line_breaks(flat: str) -> list[int]:
    """Return the index of every ``_LINE_RE`` line terminator in ``flat``."""
    return [index for index, char in enumerate(flat) if char in "\n\r\u2028\u2029"]


def _rewrite_public_key_match(
    flat: str, breaks: list[int], match: re.Match[str], public_key: str
) -> tuple[int, int, str] | None:
    """Return ``(start_line, end_line, replacement)`` for a ``DOTENV_PUBLIC_KEY*`` match."""
    name = match.group(1)
    if not name.startswith(PUBLIC_KEY_PREFIX):
        return None
    start_line = bisect_left(breaks, match.start(1))
    line_start, first_end = _line_bounds(flat, breaks, start_line)
    lead = flat[line_start : match.start(1)]
    val_start, val_end = _value_bounds(flat, match)
    end_line = bisect_left(breaks, val_end)
    _, end_limit = _line_bounds(flat, breaks, end_line)
    if not _PUBLIC_KEY_LEAD_RE.match(lead):
        return None
    sep = _public_key_separator(flat[match.end(1) : min(val_start, first_end)])
    tail = flat[val_end:end_limit]
    return start_line, end_line, f'{lead}{name}{sep}"{public_key}"{tail}'


def rewrite_public_keys(text: str, public_key: str) -> str:
    """Set every ``DOTENV_PUBLIC_KEY*`` value in ``text`` to ``public_key``.

    A line inside a quoted value that spans lines is that value's text, not a
    public key, so it stays as it is. A public key whose assignment or quoted
    value spans lines is replaced whole on its starting line: its continuation
    lines go with it.

    The rewrite is made only when it keeps every binding python-dotenv, which
    the app loads the file with, reads in it, so that nothing it loads changes,
    in any environment and with ``load_dotenv`` or ``dotenv_values`` alike
    (``_keeps_what_python_dotenv_loads``). Otherwise ``text`` is returned as it
    is, and the caller refuses the header it still holds. python-dotenv takes no
    backtick as a quote, so when a header's backtick-quoted value goes on to a
    second line that reads ``API_KEY=b``, that line is ``API_KEY`` to it, and
    dropping the line lost it (#1135). A line that holds a name alone hides an
    earlier value of the name, which dropping it brought back.
    """
    flat = text.replace("\r\n", "\n")
    breaks = _all_line_breaks(flat)
    parts = _LINE_SPLIT_RE.split(text)
    lines = parts[0::2]
    endings = [*parts[1::2], ""]
    replacements: dict[int, str] = {}
    dropped: set[int] = set()
    for match in _LINE_RE.finditer(flat):
        plan = _rewrite_public_key_match(flat, breaks, match, public_key)
        if plan is None:
            continue
        start_line, end_line, line_text = plan
        replacements[start_line] = line_text + endings[end_line]
        dropped.update(range(start_line + 1, end_line + 1))
    rewritten = "".join(
        replacements[index] if index in replacements else line + endings[index]
        for index, line in enumerate(lines)
        if index not in dropped
    )
    if not _keeps_what_python_dotenv_loads(text, rewritten):
        return text
    return rewritten


# A binding python-dotenv reads: where in the text its name starts, the name, and the value.
_Binding = tuple[int, str, str | None]
# What python-dotenv reads before a name: whitespace, line breaks included, and an export.
_BINDING_LEAD_RE = re.compile(r"\s*(?:export[^\S\r\n]+)?")


def _bindings(text: str) -> list[_Binding]:
    """Each binding python-dotenv reads in ``text``, in order: where its name starts in
    ``text``, the name, and the value as written.

    A name alone on a line has no value (None); python-dotenv reads it as unset. A BOM
    it reads as part of the name is not where the name starts, as dotenvx reads it.
    """
    from dotenv.parser import parse_stream

    found = list(parse_stream(io.StringIO(text)))
    # Together the bindings hold all the text python-dotenv reads: the text, but a BOM it
    # drops at the start.
    at = len(text) - sum(len(binding.original.string) for binding in found)
    bindings: list[_Binding] = []
    for binding in found:
        read, name = binding.original.string, binding.key
        if name is not None:
            lead = _BINDING_LEAD_RE.match(read)
            start = (lead.end() if lead else 0) + len(name) - len(name.lstrip("\ufeff"))
            bindings.append((at + start, name, binding.value))
        at += len(read)
    return bindings


def _header_names(text: str) -> dict[int, str]:
    """The name of each header ``rewrite_public_keys`` rewrites in ``text``, by where it starts.

    The places are in ``text`` itself, though dotenvx reads its ``\\r\\n`` line ends as ``\\n``.
    """
    flat = text.replace("\r\n", "\n")
    breaks = _all_line_breaks(flat)
    joined = [found.start() - index for index, found in enumerate(re.finditer("\r\n", text))]
    return {
        match.start(1) + bisect_left(joined, match.start(1)): match.group(1)
        for match in _LINE_RE.finditer(flat)
        if _rewrite_public_key_match(flat, breaks, match, "") is not None  # whatever the key
    }


def _keeps_what_python_dotenv_loads(text: str, rewritten: str) -> bool:
    """Whether python-dotenv loads the same from ``rewritten`` as from ``text``, but the
    headers' values.

    That holds in every environment, with ``load_dotenv`` and ``dotenv_values`` alike, when
    both texts hold the same bindings, in the same order and with the same values as
    written, each header's own binding aside, and no ``${...}`` expansion reads a header,
    whose value changes, by any name python-dotenv reads it under (``_names_at``). A
    header's own binding is the one python-dotenv reads where dotenvx reads the header: any
    other binding of its name is compared, such as a line of a backtick-quoted header
    value, which python-dotenv reads as an assignment of its own.
    Comparing what each text loads under one environment missed what depends on it: with
    ``B`` set in the environment, ``load_dotenv`` expands ``A=${B}`` to it, and a dropped
    ``A`` line that hid that value from ``C=${A}`` changed ``C``. A name alone on a line may
    be left out of both: when no other line binds it and no expansion reads it, it changes
    nothing python-dotenv loads.
    """
    before, after = _bindings(text), _bindings(rewritten)
    headers, rewritten_headers = _header_names(text), _header_names(rewritten)
    read = _expanded_names([*before, *after])
    if read & {
        *headers.values(),
        *_names_at(before, headers),
        *_names_at(after, rewritten_headers),
    }:
        return False
    unused = _unused_bare_names(before, read)
    return _compared(before, headers, unused) == _compared(after, rewritten_headers, unused)


def _names_at(bindings: list[_Binding], headers: dict[int, str]) -> set[str]:
    """The names of ``bindings`` where ``headers`` are, as python-dotenv reads them.

    It reads a BOM before a name as part of the name, in a ``${...}`` of it too, so such a
    name is not dotenvx's: an expansion that reads it reads the header all the same.
    """
    return {name for at, name, _ in bindings if at in headers}


def _expanded_names(bindings: list[_Binding]) -> set[str]:
    """The names a ``${...}`` expansion in a value of ``bindings`` reads."""
    from dotenv.variables import Variable, parse_variables

    return {
        atom.name
        for _, _, value in bindings
        if value is not None
        for atom in parse_variables(value)
        if isinstance(atom, Variable)
    }


def _unused_bare_names(bindings: list[_Binding], read: set[str]) -> set[str]:
    """The names alone on a line of ``bindings`` that no other line binds and none ``read``.

    python-dotenv reads such a name as unset, but nothing loads or expands it, so dropping
    its line changes nothing in any environment.
    """
    from collections import Counter

    bound = Counter(name for _, name, _ in bindings)
    return {
        name
        for _, name, value in bindings
        if value is None and bound[name] == 1 and name not in read
    }


def _compared(
    bindings: list[_Binding], headers: dict[int, str], unused: set[str]
) -> list[tuple[str, str | None, bool]]:
    """``bindings`` to compare: each header's own one marked, without the value it changes,
    and the ``unused`` names alone on a line left out.

    A header's own binding is the one where ``headers`` has a header of its name. It may
    have no value: python-dotenv reads the name alone on a line of a split header.
    """
    compared: list[tuple[str, str | None, bool]] = []
    for at, name, value in bindings:
        if headers.get(at) == name.lstrip("\ufeff"):
            compared.append((name, None, True))
        elif value is not None or name not in unused:
            compared.append((name, value, False))
    return compared


@dataclass(frozen=True)
class KeyReusePlan:
    """What the wrapper hands dotenvx, and what must hold afterwards.

    Attributes:
        key_name: The ``DOTENV_PRIVATE_KEY*`` name the folder holds for the file.
        held_key: The one key held under ``key_name``, or ``None`` when the
            folder holds none (dotenvx then creates one, as before).
        public_key: ``public_key_for(held_key)`` when a key is held.
        env_text: The env text to encrypt, with the header seeded or corrected.
    """

    key_name: str
    held_key: str | None
    public_key: str | None
    env_text: str


@dataclass(frozen=True)
class KeyTarget:
    """The env file to encrypt, its keys file, and the key name it is encrypted under."""

    env_file: Path
    keys_file: Path
    key_name: str


def plan_key_reuse(
    env_text: str, keys_text: str | None, target: KeyTarget, held_key: str | None = None
) -> KeyReusePlan:
    """Decide how to make dotenvx encrypt ``env_text`` with the key the folder holds.

    dotenvx 2.x encrypts with the file's first ``DOTENV_PUBLIC_KEY*`` value and,
    when the file has none, creates a brand-new key next to the existing one
    (#938). So when ``keys_text`` holds exactly one key under ``target.key_name``,
    the file must carry that key's public key: an absent header is seeded, a
    header for another key is corrected while nothing is encrypted yet, and a
    file already encrypted under another key is refused.

    ``held_key``, when given, is that key, and ``keys_text`` is not read for it:
    ephemeral mode encrypts with the vault key, which is never written to disk
    (#966). dotenvx needs only its public key, which goes into the header.

    Raises:
        KeyReuseError: the key name holds more than one key, holds a value
            dotenvx cannot use, or the file is encrypted under another key.
    """
    held = _held_key(keys_text, target) if held_key is None else held_key
    if held is None:
        return KeyReusePlan(target.key_name, None, None, env_text)
    public_key = _usable_public_key(held, target, given=held_key is not None)
    return KeyReusePlan(
        target.key_name, held, public_key, _with_public_key(env_text, public_key, target)
    )


def _held_key(keys_text: str | None, target: KeyTarget) -> str | None:
    """Return the one key ``target.key_name`` holds, None for none; refuse two."""
    values = assignment_values(keys_text, target.key_name) if keys_text else []
    held = distinct_keys(private_key_candidates(values))
    if len(held) > 1:
        raise KeyReuseError(
            f"{target.keys_file} holds {len(held)} different keys under {target.key_name}, "
            f"so envdrift cannot tell which one {target.env_file.name} must be encrypted "
            f"with. Keep the key your team uses (the vault key) and delete the other "
            f"{target.key_name} value."
        )
    return held[0] if held else None


def _usable_public_key(held: str, target: KeyTarget, *, given: bool = False) -> str:
    """Return the public key of ``held``; refuse a value dotenvx cannot use as a key.

    ``given`` says the key was handed over, not read from ``target.keys_file``.
    """
    try:
        return public_key_for(held)
    except ValueError:
        if given:
            raise KeyReuseError(
                f"The key given for {target.key_name} is not a valid dotenvx key, so "
                f"envdrift will not encrypt {target.env_file.name} with it."
            ) from None
        raise KeyReuseError(
            f"{target.key_name} in {target.keys_file} is not a valid dotenvx key, so "
            f"envdrift will not encrypt {target.env_file.name} with it. Restore the key "
            f"(envdrift sync or vault-pull) or delete the line."
        ) from None


def _with_public_key(env_text: str, public_key: str, target: KeyTarget) -> str:
    """Return ``env_text`` carrying ``public_key`` as its only public key, or refuse."""
    present = [normalize_public_key(value) for value in public_key_values(env_text)]
    if not present and has_encrypted_values(env_text):
        raise KeyReuseError(
            f"{target.env_file.name} holds encrypted values but no DOTENV_PUBLIC_KEY, so it "
            f"is not known whether they were encrypted with {target.key_name} in "
            f"{target.keys_file}. Restore the DOTENV_PUBLIC_KEY line of the key they were "
            f"encrypted with and re-run."
        )
    if not present:
        return seed_public_key(env_text, target.env_file, target.keys_file, public_key)
    if all(value == public_key for value in present):
        return env_text
    return _corrected_public_key(env_text, public_key, target)


def _corrected_public_key(env_text: str, public_key: str, target: KeyTarget) -> str:
    """Rewrite a header for another key while nothing is encrypted under it yet."""
    if has_encrypted_values(env_text):
        raise KeyReuseError(
            f"{target.env_file.name} is encrypted with another public key than the one of "
            f"{target.key_name} in {target.keys_file}, so values encrypted now could not be "
            f"decrypted together with the existing ones. Restore the key the file was "
            f"encrypted with, or decrypt the file with it first."
        )
    rewritten = rewrite_public_keys(env_text, public_key)
    if any(normalize_public_key(value) != public_key for value in public_key_values(rewritten)):
        raise KeyReuseError(
            f"{target.env_file.name} carries a public key for another key than "
            f"{target.key_name} in {target.keys_file}, and envdrift could not rewrite it "
            f"safely. Delete its DOTENV_PUBLIC_KEY lines and re-run."
        )
    return rewritten


def held_key_problem(env_text: str, keys_text: str | None, key_name: str) -> str | None:
    """Describe why an encrypted file does not match the key held for it, or None.

    The read-only form of :func:`plan_key_reuse` for a file that is already
    encrypted: ``key_name`` must hold one key that dotenvx can use, and every
    public key in the file must be that key's. No key held is not a problem:
    anyone may encrypt with the file's public key. A held key cannot be checked
    against ciphertext in a file without a public key, so that is one.
    """
    values = assignment_values(keys_text, key_name) if keys_text else []
    if not values:
        return None
    problem = held_values_problem(env_text, values, key_name)
    if problem is None and unverifiable_ciphertext(env_text):
        return (
            f"the file holds encrypted values but no DOTENV_PUBLIC_KEY to check {key_name} against"
        )
    return problem


def held_values_problem(env_text: str, values: list[str], key_name: str) -> str | None:
    """:func:`held_key_problem` for ``values``, the values held under ``key_name``."""
    held = distinct_keys(private_key_candidates(values))
    if len(held) > 1:
        return f"the keys file holds {len(held)} different keys under {key_name}"
    if not held:
        return None
    if private_key_scalar(held[0]) is None:
        # dotenvx's key ring skips such a value, so nothing could decrypt the file.
        return f"{key_name} in the keys file is not a valid dotenvx key"
    public_key = public_key_for(held[0])
    present = {normalize_public_key(value) for value in public_key_values(env_text)}
    if present - {public_key}:
        return f"the file is encrypted with another public key than the one of {key_name}"
    return None


def _changed_key_names(before: dict[str, list[str]], after: dict[str, list[str]]) -> list[str]:
    """Return the names that existed before and no longer hold the same values."""
    return [name for name, values in before.items() if after.get(name) != values]


def key_outcome_problem(
    plan: KeyReusePlan,
    keys_before: str | None,
    keys_after: str | None,
    env_after: str,
) -> str | None:
    """Describe how dotenvx broke the key plan, or return ``None`` when it held.

    Checks, in order: no key that existed before changed or gained a value; when
    a key was held, no new key name appeared and every public key in the file
    is the held key's. When none was held, a public key the file did not carry
    before must be its only one, and its private key must be saved in the keys
    file. A public key the file already carried is the team's and needs no
    local private key (anyone may encrypt with it).
    """
    before = private_keys(keys_before or "")
    after = private_keys(keys_after or "")
    changed = _changed_key_names(before, after)
    if changed:
        return f"dotenvx changed {', '.join(changed)} in the keys file"
    present = {normalize_public_key(value) for value in public_key_values(env_after)}
    if plan.held_key is not None:
        added = [name for name in after if name not in before]
        return _held_key_outcome(plan, added, present)
    return _created_key_outcome(plan, after, present)


def _held_key_outcome(plan: KeyReusePlan, added: list[str], present: set[str]) -> str | None:
    """With a key held: dotenvx added no key name and left only the held key's public key."""
    if added:
        return f"dotenvx created {', '.join(added)} instead of using {plan.key_name}"
    if not present:
        # The header envdrift seeded is gone, so nothing says the values are the held key's.
        return f"the file carries no public key after dotenvx ran, so it is not {plan.key_name}'s"
    if present - {plan.public_key}:
        return f"dotenvx encrypted the file with another key than {plan.key_name}"
    return None


def _created_key_outcome(
    plan: KeyReusePlan, after: dict[str, list[str]], present: set[str]
) -> str | None:
    """With no key held: a new public key is the file's only one, and its key was saved."""
    carried = {normalize_public_key(value) for value in public_key_values(plan.env_text)}
    new_public = present - carried
    if not new_public:
        return None
    if carried or len(new_public) > 1:
        return "the file now carries two different public keys"
    if new_public - _saved_public_keys(after):
        return "dotenvx encrypted the file with a key it did not save in the keys file"
    return None


def _saved_public_keys(keys: dict[str, list[str]]) -> set[str]:
    """The public keys of every usable private key in ``keys``."""
    return {
        public_key_for(candidate)
        for values in keys.values()
        for candidate in private_key_candidates(values)
        if private_key_scalar(candidate) is not None
    }

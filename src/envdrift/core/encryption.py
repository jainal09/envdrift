"""Encryption detection for .env files.

Supports multiple encryption backends:
- dotenvx: Uses "encrypted:" prefix and dotenvx file headers
- SOPS: Uses "ENC[AES256_GCM,..." format
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Container, Iterator
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

from envdrift.core.parser import (
    EncryptionStatus,
    EnvFile,
    EnvParser,
    EnvVar,
    strip_backtick_quotes,
)
from envdrift.core.partial_encryption import _is_sops_metadata_key
from envdrift.core.schema import SchemaMetadata
from envdrift.encryption.sops import SOPSEncryptionBackend
from envdrift.integrations.dotenvx_keys import (
    MultilineAssignment,
    colon_assignments,
    comment_cut_names,
    multiline_assignments,
    multiline_value_spans,
)
from envdrift.utils.shell import expansion_note, path_word

if TYPE_CHECKING:
    pass

# dotenvx writes its public key as ``DOTENV_PUBLIC_KEY`` (default env) or
# ``DOTENV_PUBLIC_KEY_<ENV>``. The public key is, by definition, public — never a
# secret to encrypt or flag. Shared so the scanner and encryption analysis agree
# on what the artifact looks like (single source of truth).
DOTENVX_PUBLIC_KEY_PREFIX = "DOTENV_PUBLIC_KEY"

# Decides what is ciphertext in a ``KEY: value`` line, as it does for ``KEY=value``.
_PARSER = EnvParser()

# The words that make a variable name sensitive when it is one, or ends in one after an
# underscore (#970), as the alternatives of one regex group.
_SENSITIVE_WORDS = "|".join(
    ("KEY", "SECRET", "TOKEN", "PASSWORD", "PASS", "PASSCODE", "PASSPHRASE", "PIN", "DSN")
)


def is_dotenvx_public_key_var(var_name: str) -> bool:
    """Return True if ``var_name`` is dotenvx's public-key artifact.

    Matches the exact ``DOTENV_PUBLIC_KEY`` default and the ``DOTENV_PUBLIC_KEY_<ENV>``
    per-environment form, but not an unrelated variable that merely shares the
    prefix (e.g. ``DOTENV_PUBLIC_KEYSTORE``).
    """
    return var_name == DOTENVX_PUBLIC_KEY_PREFIX or var_name.startswith(
        f"{DOTENVX_PUBLIC_KEY_PREFIX}_"
    )


def _colon_variables(text: str) -> Iterator[tuple[str, str, bool]]:
    """The ``KEY: value`` assignments dotenvx loads from ``text``, as variables (#1050).

    Each comes with whether dotenvx cut its unquoted value at a ``#`` that touches it,
    which leaves the rest of the line in the file as plaintext (#947). The dotenvx public
    key and SOPS metadata are skipped, as ``analyze`` skips them among the parsed
    variables, for the same reasons.
    """
    cut = set(comment_cut_names(text, colon_only=True))
    for name, value in colon_assignments(text):
        if not (is_dotenvx_public_key_var(name) or _is_sops_metadata_key(name)):
            yield name, value, name in cut


def _is_whole_ciphertext(value: str, cut: bool) -> bool:
    """Whether a ``KEY: value`` line holds ciphertext and nothing else, as dotenvx reads it.

    The parser's rule for ``KEY=value`` decides what is ciphertext. A value dotenvx cut at
    a ``#`` is not all there is: the rest of the line stays in the file as plaintext.
    """
    return not cut and _PARSER._detect_encryption_status(value)[0] is EncryptionStatus.ENCRYPTED


def _colon_warning(name: str, cut: bool, backend: str = "dotenvx") -> str:
    """How to write the ``KEY: value`` line of ``name`` so that ``backend`` encrypts all of it.

    sops refuses the whole file on such a line ("invalid dotenv input line") and keeps a
    ``#`` in a value, so dotenvx's behaviour and its ``#`` advice say nothing about it.
    """
    if backend == "sops":
        return (
            f"'{name}' is written as `{name}: value`, which sops rejects as an invalid "
            f"dotenv line, so it encrypts nothing in this file: write it as {name}=value"
        )
    warning = (
        f"'{name}' is written as `{name}: value`, which dotenvx loads but never "
        f"encrypts: write it as {name}=value"
    )
    if cut:
        warning += (
            ", in quotes: dotenvx ends an unquoted value at a `#` that touches it and keeps "
            "the rest of the line as a plaintext comment"
        )
    return warning


def _continuation_line_numbers(
    body: str, spans: list[tuple[int, int]]
) -> tuple[list[int], set[int]]:
    """Return 0-based line starts and 1-based continuation line numbers in ``body``."""
    starts = [0, *(match.end() for match in EnvParser.LINE_BOUNDARY_PATTERN.finditer(body))]
    inside = {
        index
        for index, pos in enumerate(starts, start=1)
        if any(start < pos <= end for start, end in spans)
    }
    return starts, inside


def _reclassified_var(item: MultilineAssignment, line_number: int, raw_line: str = "") -> EnvVar:
    """Build an ``EnvVar`` with its reconstructed dotenvx value and encryption status."""
    status, backend = (
        (EncryptionStatus.PLAINTEXT, None)
        if item.cut or any(ch.isspace() for ch in item.value)
        else _PARSER._detect_encryption_status(item.value)
    )
    return EnvVar(
        name=item.name,
        value=item.value,
        line_number=line_number,
        encryption_status=status,
        raw_line=raw_line,
        encryption_backend=backend,
    )


def _apply_multiline_repairs(
    kept: list[EnvVar], starts: list[int], repairs: list[MultilineAssignment]
) -> list[EnvVar]:
    """Reclassify split non-colon ``EnvVar`` entries in ``kept`` and add dropped ones."""
    by_site: dict[tuple[int, str], list[MultilineAssignment]] = {}
    for item in repairs:
        by_site.setdefault((bisect_right(starts, item.start), item.name), []).append(item)
    updated: list[EnvVar] = []
    for var in kept:
        queue = by_site.get((var.line_number, var.name))
        updated.append(
            _reclassified_var(queue.pop(0), var.line_number, var.raw_line) if queue else var
        )
    for (line_number, _), queue in by_site.items():
        for item in queue:
            updated.append(_reclassified_var(item, line_number))
    updated.sort(key=lambda var: var.line_number)
    return updated


def without_continuation_lines(env_file: EnvFile, text: str) -> EnvFile:
    """Return ``env_file`` without bindings whose line starts inside a dotenvx value (#1104).

    ``EnvParser`` follows python-dotenv, which drops ``KEY:`` and parses the next line as an
    assignment of its own when it contains ``=``, and leaves split ``KEY=`` or multiline
    backtick headers empty or truncated. Reconstructs non-colon split values as dotenvx reads
    them while ``add_colon_assignments`` continues handling ``KEY:`` lines.
    """
    body = text.removeprefix("\ufeff")
    spans = multiline_value_spans(body)
    if not spans:
        return env_file
    starts, inside = _continuation_line_numbers(body, spans)
    source = env_file.assignments or list(env_file.variables.values())
    dropped = [var for var in source if var.line_number in inside]
    repairs = multiline_assignments(body)
    kept = _apply_multiline_repairs(
        [var for var in source if var.line_number not in inside],
        starts,
        repairs,
    )
    return replace(
        env_file,
        variables={var.name: var for var in kept},
        assignments=kept if (env_file.assignments or repairs) else [],
        continuation_vars=dropped,
    )


class _SchemaSensitiveNames:
    """The variable names a schema marks sensitive, matched as pydantic-settings binds them.

    A variable is sensitive when it binds a sensitive field, by an alias or by its name
    after the ``env_prefix``, in the schema's case policy, as ``validate`` and ``diff``
    match it, or when it is a sensitive field's own name. Comparing it only with the
    field's name let ``DB_PW`` pass for a field ``db_pw`` (#951).
    """

    def __init__(self, schema: SchemaMetadata | None) -> None:
        # The validator imports this module, so its binding helpers are imported here.
        from envdrift.core.validator import (
            _field_lookup_keys,
            _normalize_env_name,
            _sensitive_nested_prefixes,
        )

        case_sensitive = schema.case_sensitive if schema else False
        self._lookup_key = partial(_normalize_env_name, case_sensitive=case_sensitive)
        self._field_names = set(schema.sensitive_fields) if schema else set()
        self._env_names = {
            key
            for field_meta in (schema.fields.values() if schema else ())
            if field_meta.sensitive
            for key in _field_lookup_keys(field_meta, case_sensitive)
        }
        self._nested_prefixes = _sensitive_nested_prefixes(schema) if schema else ()

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str):
            return False
        norm = self._lookup_key(name)
        return (
            name in self._field_names
            or norm in self._env_names
            or (bool(self._nested_prefixes) and norm.startswith(self._nested_prefixes))
        )


def _schema_sensitive_names(schema: SchemaMetadata | None) -> Container[str]:
    """The names that bind ``schema``'s sensitive fields: an empty set when it marks none.

    Without a schema, or with one that marks no field sensitive, the schema makes no name
    sensitive, and a set says so without a Python call for every variable checked.
    """
    if schema is None or not schema.sensitive_fields:
        return frozenset()
    return _SchemaSensitiveNames(schema)


@dataclass
class EncryptionReport:
    """Report on encryption status of an env file."""

    path: Path
    is_fully_encrypted: bool = False
    encrypted_vars: set[str] = field(default_factory=set)
    plaintext_vars: set[str] = field(default_factory=set)
    empty_vars: set[str] = field(default_factory=set)
    plaintext_secrets: set[str] = field(
        default_factory=set
    )  # Plaintext vars that look like secrets
    warnings: list[str] = field(default_factory=list)
    detected_backend: str | None = None  # Which encryption backend was detected

    @property
    def encryption_ratio(self) -> float:
        """
        Compute the fraction of non-empty variables that are encrypted.

        Returns:
            encryption_ratio (float): Fraction between 0.0 and 1.0 equal to encrypted_vars / (encrypted_vars + plaintext_vars). Returns 0.0 when there are no non-empty variables.
        """
        total = len(self.encrypted_vars) + len(self.plaintext_vars)
        if total == 0:
            return 0.0
        return len(self.encrypted_vars) / total

    @property
    def total_vars(self) -> int:
        """
        Total number of variables considered by the report.

        Returns:
            int: Count of encrypted, plaintext, and empty variables.
        """
        return len(self.encrypted_vars) + len(self.plaintext_vars) + len(self.empty_vars)


class EncryptionDetector:
    """Detect encryption status of .env files.

    Supports multiple encryption backends:
    - dotenvx: Values prefixed with "encrypted:", file has dotenvx headers
    - SOPS: Values in format "ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]"
    """

    # Patterns that indicate encrypted values (dotenvx format)
    DOTENVX_ENCRYPTED_PREFIXES = [
        "encrypted:",
    ]

    # Patterns that indicate encrypted values (SOPS format)
    SOPS_ENCRYPTED_PATTERN = re.compile(r"^ENC\[AES256_GCM,")

    # All encrypted prefixes for backward compatibility
    ENCRYPTED_PREFIXES = DOTENVX_ENCRYPTED_PREFIXES + ["ENC["]

    # Header patterns that indicate the file has been encrypted by dotenvx
    DOTENVX_FILE_MARKERS = [
        "#/---BEGIN DOTENV ENCRYPTED---/",
        "DOTENV_PUBLIC_KEY",
    ]

    # Canonical SOPS encrypted-value envelope (substring is specific enough to
    # match anywhere without false positives).
    SOPS_ENC_VALUE_MARKER = "ENC[AES256_GCM,"

    # Line-anchored SOPS metadata markers (YAML/JSON/dotenv), matched with
    # re.MULTILINE so a bare in-line ``sops:`` substring in a plaintext value
    # (e.g. ``VAULT_ADDR=https://sops:8200``) does NOT match, but a genuine SOPS
    # metadata block in any output format does (#413). Aliased directly to the
    # canonical set on ``SOPSEncryptionBackend`` (the single source of truth) so a
    # new SOPS format variant added there is automatically honoured here — the
    # scanner / ``is_file_encrypted`` / ``detect_backend_for_file`` paths can never
    # silently diverge and false-flag a real SOPS file as "unencrypted".
    SOPS_METADATA_PATTERNS = SOPSEncryptionBackend.SOPS_METADATA_PATTERNS

    # Patterns for suspicious plaintext secrets
    SECRET_VALUE_PATTERNS = [
        re.compile(r"^sk[-_]", re.IGNORECASE),  # Stripe, OpenAI keys
        re.compile(r"^pk[-_]", re.IGNORECASE),  # Public keys
        re.compile(r"^ghp_"),  # GitHub personal tokens
        re.compile(r"^gho_"),  # GitHub OAuth tokens
        re.compile(r"^xox[baprs]-"),  # Slack tokens
        re.compile(r"^AKIA[0-9A-Z]{16}$"),  # AWS access keys
        re.compile(r"^eyJ[A-Za-z0-9_-]+\.eyJ"),  # JWT tokens
        re.compile(r"^postgres(ql)?://[^:]+:[^@]+@"),  # DB URLs with creds
        re.compile(r"^mysql://[^:]+:[^@]+@"),
        re.compile(r"^redis://[^:]+:[^@]+@"),
        re.compile(r"^mongodb(\+srv)?://[^:]+:[^@]+@"),
    ]

    # Variable names that suggest sensitive content: a name that is a sensitive word, or
    # ends in one after an underscore, so ``PASSWORD`` and ``DB_PASSWORD`` match and
    # ``PASSWORDLESS`` does not (#970). ``Validator`` uses this same list, so
    # ``encrypt --check``, ``init`` and ``validate`` judge a name alike. The words share one
    # pattern, so a name is one call and one pass, not one of each for every word. A pattern
    # is the word or ``.*_`` and it, not an optional ``(?:.*_)?`` before it, which the regex
    # engine runs on its slow path.
    SENSITIVE_NAME_PATTERNS = [
        re.compile(rf"(?:{_SENSITIVE_WORDS}|.*_(?:{_SENSITIVE_WORDS}))$", re.IGNORECASE),
        re.compile(r"(?:CREDENTIAL|.*_CREDENTIAL).*", re.IGNORECASE),
        re.compile(r"^JWT_.*", re.IGNORECASE),
        re.compile(r"^AUTH_.*", re.IGNORECASE),
        re.compile(r"^PRIVATE_.*", re.IGNORECASE),
    ]

    def analyze(
        self,
        env_file: EnvFile,
        schema: SchemaMetadata | None = None,
        *,
        include_overridden_assignments: bool = False,
    ) -> EncryptionReport:
        """
        Analyze an EnvFile to determine which variables are encrypted, plaintext, empty, and which plaintext values appear to be secrets.

        Parameters:
            env_file (EnvFile): Parsed env file to analyze.
            schema (SchemaMetadata | None): Optional schema; a variable that binds one of its
                sensitive fields (by alias, or by name after the env_prefix, in its case policy)
                is treated as sensitive.
            include_overridden_assignments: Analyze every accepted assignment,
                including occurrences hidden by a later duplicate. This is for
                on-disk safety checks; normal config semantics remain
                last-assignment-wins.

        Returns:
            EncryptionReport: Report containing the file path, sets of encrypted/plaintext/empty variables, detected plaintext secrets, collected warnings, and the is_fully_encrypted flag.
        """
        report = EncryptionReport(path=env_file.path)

        # The names that bind the schema's sensitive fields, as pydantic-settings binds them
        schema_sensitive = _schema_sensitive_names(schema)

        assignments = env_file.variables.values()
        if include_overridden_assignments and env_file.assignments:
            assignments = env_file.assignments
        for env_var in assignments:
            var_name = env_var.name
            # dotenvx's DOTENV_PUBLIC_KEY* artifact is a public key: always
            # plaintext, safe to commit, and never a value to encrypt. Skip it so it
            # neither counts as a plaintext var (which would keep is_fully_encrypted
            # False for a correctly-encrypted file) nor trips the sensitive-name
            # heuristic — a partial-encryption ``.secret`` file's key is named
            # ``DOTENV_PUBLIC_KEY_<ENV>_SECRET``, which matches the ``*_SECRET``
            # pattern and would otherwise be reported as a plaintext secret.
            if is_dotenvx_public_key_var(var_name):
                continue
            # SOPS appends a flat metadata trailer to an encrypted dotenv file
            # (sops_version= / sops_lastmodified= / the recipient public key /
            # sops_mac=). It is bookkeeping, not user data: the plaintext entries
            # are not secrets and sops_mac's ciphertext is not a user variable, so
            # none of it may sway the encrypted/plaintext tallies — counting it
            # reported a fully SOPS-encrypted file as "partially encrypted" in
            # `encrypt --check`. Matches the EXACT metadata key family shared with
            # partial_encryption (#416) — the fixed scalars plus the
            # double-underscore-flattened key-group entries — so a user var merely
            # named sops_token=…, or even one literally named sops_age=…, is
            # still scanned.
            if _is_sops_metadata_key(var_name):
                continue
            if env_var.encryption_status == EncryptionStatus.ENCRYPTED:
                report.encrypted_vars.add(var_name)
            elif env_var.encryption_status == EncryptionStatus.EMPTY:
                report.empty_vars.add(var_name)
            else:
                report.plaintext_vars.add(var_name)
                self._flag_plaintext_secret(report, var_name, env_var.value, schema_sensitive)

        self._flag_continuation_secrets(
            report,
            env_file,
            schema_sensitive,
            include_overridden_assignments=include_overridden_assignments,
        )

        # Determine if fully encrypted
        non_empty_vars = report.encrypted_vars | report.plaintext_vars
        if non_empty_vars:
            report.is_fully_encrypted = len(report.plaintext_vars) == 0

        detected_backends = {
            env_var.encryption_backend for env_var in assignments if env_var.encryption_backend
        }
        if len(detected_backends) == 1:
            report.detected_backend = next(iter(detected_backends))

        return report

    def _flag_plaintext_secret(
        self,
        report: EncryptionReport,
        var_name: str,
        value: str,
        schema_sensitive: Container[str],
    ) -> None:
        """Record ``var_name`` in ``plaintext_secrets`` and ``warnings`` when secret-like."""
        is_suspicious = self.is_value_suspicious(value)
        is_name_sensitive = self.is_name_sensitive(var_name)
        is_schema_sensitive = var_name in schema_sensitive
        if not (is_suspicious or is_name_sensitive or is_schema_sensitive):
            return
        already_flagged = var_name in report.plaintext_secrets
        report.plaintext_secrets.add(var_name)
        if already_flagged:
            return
        if is_schema_sensitive:
            report.warnings.append(
                f"'{var_name}' is marked sensitive in schema but has plaintext value"
            )
        elif is_suspicious:
            report.warnings.append(f"'{var_name}' has a value that looks like a secret")
        elif is_name_sensitive:
            report.warnings.append(f"'{var_name}' has a name suggesting sensitive data")

    def _flag_continuation_secrets(
        self,
        report: EncryptionReport,
        env_file: EnvFile,
        schema_sensitive: Container[str],
        *,
        include_overridden_assignments: bool = False,
    ) -> None:
        """Flag plaintext secrets on dropped continuation bindings without altering counts."""
        continuation_vars = env_file.continuation_vars
        if not continuation_vars:
            return
        latest_line: dict[str, int] = {}
        if not include_overridden_assignments:
            for item in (*continuation_vars, *env_file.variables.values()):
                latest_line[item.name] = max(latest_line.get(item.name, -1), item.line_number)
        for env_var in continuation_vars:
            var_name = env_var.name
            if not include_overridden_assignments and env_var.line_number < latest_line.get(
                var_name, -1
            ):
                continue
            if is_dotenvx_public_key_var(var_name) or _is_sops_metadata_key(var_name):
                continue
            if env_var.encryption_status == EncryptionStatus.PLAINTEXT:
                self._flag_plaintext_secret(report, var_name, env_var.value, schema_sensitive)

    def add_colon_assignments(
        self,
        report: EncryptionReport,
        text: str,
        schema: SchemaMetadata | None = None,
        backend: str = "dotenvx",
    ) -> None:
        """Count each ``KEY: value`` line of ``text`` that dotenvx loads into ``report`` (#1050).

        The parser follows python-dotenv, which drops such a line, but dotenvx loads it, and
        its encrypt leaves the line as written. So the value is plaintext in the file, and the
        check called a file fully encrypted while a secret written that way stayed plaintext.
        It counts as any plaintext value does, and a warning says how to write it instead.
        """
        schema_sensitive = _schema_sensitive_names(schema)
        for name, value, cut in _colon_variables(text):
            if not value:
                report.empty_vars.add(name)
                continue
            if _is_whole_ciphertext(value, cut):
                report.encrypted_vars.add(name)
                continue
            report.plaintext_vars.add(name)
            report.warnings.append(_colon_warning(name, cut, backend))
            if self._is_secret(name, value, schema_sensitive):
                report.plaintext_secrets.add(name)
        # As ``analyze`` decides it, now over every value: a file whose only values are
        # ciphertext written as ``KEY: value`` is fully encrypted, as dotenvx decrypts them.
        if report.encrypted_vars or report.plaintext_vars:
            report.is_fully_encrypted = not report.plaintext_vars

    def _is_secret(self, name: str, value: str, schema_sensitive: Container[str]) -> bool:
        """Whether a plaintext ``name=value`` is a secret: by its value, its name or the schema."""
        if name in schema_sensitive:
            return True
        return self.is_value_suspicious(value) or self.is_name_sensitive(name)

    def should_block_commit(self, report: EncryptionReport) -> bool:
        """
        Decides whether a commit should be blocked due to plaintext secrets found in the report.

        Parameters:
            report (EncryptionReport): Analysis report to evaluate.

        Returns:
            `true` if the report contains any plaintext secrets, `false` otherwise.
        """
        return len(report.plaintext_secrets) > 0

    def has_encrypted_header(self, content: str) -> bool:
        """
        Determine whether the given file content contains encryption markers.

        Parameters:
            content (str): Raw file content to inspect for encryption markers.

        Returns:
            `true` if any encrypted-file marker is present in content, `false` otherwise.
        """
        return self.has_dotenvx_header(content) or self.has_sops_header(content)

    def has_dotenvx_header(self, content: str) -> bool:
        """
        Determine whether the given file content contains a dotenvx encryption header.

        Parameters:
            content (str): Raw file content to inspect for encryption markers.

        Returns:
            `true` if any dotenvx marker is present in content, `false` otherwise.
        """
        for marker in self.DOTENVX_FILE_MARKERS:
            if marker in content:
                return True
        return False

    def has_sops_header(self, content: str) -> bool:
        """
        Determine whether the given file content contains SOPS encryption markers.

        Parameters:
            content (str): Raw file content to inspect for encryption markers.

        Returns:
            `true` if any SOPS marker is present in content, `false` otherwise.

        Structure-aware: requires a canonical ``ENC[AES256_GCM,`` encrypted-value
        envelope or a line-anchored SOPS metadata key, not a bare ``sops:``
        substring. A plaintext value or comment that merely mentions ``sops:``
        (e.g. ``VAULT_ADDR=https://sops:8200``) is NOT treated as encrypted (#413).
        """
        if self.SOPS_ENC_VALUE_MARKER in content:
            return True
        return self._holds_sops_metadata(content)

    def _holds_sops_metadata(self, content: str) -> bool:
        """Whether ``content`` holds the metadata SOPS writes beside its ciphertext.

        A line inside a value that spans lines is that value's text, as dotenvx reads it,
        not metadata: ``CERT="...\\nsops_version=3.13.3\\n..."`` holds none. SOPS writes
        no such value: it escapes a value's line breaks.
        """
        from envdrift.integrations.dotenvx_keys import multiline_value_spans

        # Each pattern names "sops" in lower case: without it, none of them can match,
        # and the line-by-line search of a large file is skipped.
        if "sops" not in content:
            return False
        found = [m.start() for p in self.SOPS_METADATA_PATTERNS for m in p.finditer(content)]
        if not found:  # no scan of every value for a file without any
            return False
        spans = multiline_value_spans(content)
        return any(all(not start < at < end for start, end in spans) for at in found)

    def ciphertext_backends(self, content: str) -> set[str]:
        """
        Return the backends whose ciphertext the content holds.

        dotenvx counts only for a value that is dotenvx ciphertext, not for its
        header: ``dotenvx decrypt`` keeps the ``DOTENV_PUBLIC_KEY`` header, and SOPS
        keeps that key's name when it encrypts such a file (#949). Its values are found
        as dotenvx finds them, so ``KEY=encrypted:...#tail``, which dotenvx decrypts, is
        its ciphertext too. SOPS counts for a value in its ``ENC[AES256_GCM,`` envelope,
        or for the metadata SOPS writes only beside its ciphertext; a mention of the
        envelope in a comment is neither.

        Parameters:
            content (str): Raw file content to inspect.

        Returns:
            set[str]: A subset of ``{"dotenvx", "sops"}``.
        """
        backends: set[str] = set()
        if self._holds_dotenvx_ciphertext(content):
            backends.add("dotenvx")
        if self._holds_sops_ciphertext(content):
            backends.add("sops")
        return backends

    @staticmethod
    def _holds_dotenvx_ciphertext(content: str) -> bool:
        """Whether a value of ``content`` is dotenvx ciphertext, found as dotenvx finds them."""
        from envdrift.integrations.dotenvx_keys import ENCRYPTED_PREFIX, ciphertext_values

        if ENCRYPTED_PREFIX not in content:  # no scan of every value for a file without one
            return False
        return bool(ciphertext_values(content.replace("\r\n", "\n")))

    def _holds_sops_ciphertext(self, content: str) -> bool:
        """Whether a value of ``content`` is in SOPS's envelope, or SOPS's metadata is there."""
        if self.SOPS_ENC_VALUE_MARKER in content:  # no parse of a file without SOPS's envelope
            env = EnvParser().parse_string(content, lenient=True, interpolate=False)
            if any(var.encryption_backend == "sops" for var in env.assignments):
                return True
        return self._holds_sops_metadata(content)

    def detect_backend(self, content: str) -> str | None:
        """
        Detect which encryption backend was used for the content.

        The ciphertext decides when it is one backend's (``ciphertext_backends``),
        since a header can outlive it: the dotenvx header named dotenvx for a file
        SOPS had encrypted after a ``dotenvx decrypt`` (#949). The headers decide
        only when the content holds no ciphertext, or both backends'.

        Parameters:
            content (str): Raw file content to inspect.

        Returns:
            "dotenvx", "sops", or None if no encryption detected.
        """
        if self.SOPS_ENC_VALUE_MARKER not in content and "sops" not in content:
            # No SOPS marker at all: the file is dotenvx's or no backend's, and its header
            # tells which without a scan of every value.
            if self.has_dotenvx_header(content):
                return "dotenvx"
            return "dotenvx" if self._holds_dotenvx_ciphertext(content) else None
        backends = self.ciphertext_backends(content)
        if len(backends) == 1:
            return next(iter(backends))
        if self.has_dotenvx_header(content):
            return "dotenvx"
        return "sops" if self.has_sops_header(content) else None

    def _read_text(self, path: Path) -> str | None:
        """Return the file's UTF-8 text, or None for a missing or unreadable file."""
        if not path.exists():
            return None
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            # Not readable as UTF-8 text (binary blob, directory, ...): it is not a
            # dotenvx/sops-encrypted file, so no backend is detected. Returning
            # None (rather than crashing) lets decrypt auto-detect fall back to a
            # clean per-backend message instead of a raw traceback (#13).
            return None

    def detect_backend_for_file(self, path: Path) -> str | None:
        """
        Detect which encryption backend was used for a file.

        Parameters:
            path (Path): Filesystem path to the file to inspect.

        Returns:
            "dotenvx", "sops", or None if no encryption detected.
        """
        content = self._read_text(path)
        return None if content is None else self.detect_backend(content)

    def ciphertext_backends_for_file(self, path: Path) -> set[str]:
        """
        Return the backends whose ciphertext a file holds (see ``ciphertext_backends``).

        Parameters:
            path (Path): Filesystem path to the file to inspect.

        Returns:
            set[str]: A subset of ``{"dotenvx", "sops"}``; empty for an unreadable file.
        """
        content = self._read_text(path)
        return set() if content is None else self.ciphertext_backends(content)

    def is_file_encrypted(self, path: Path) -> bool:
        """
        Determine whether a file contains encryption markers.

        Parameters:
            path (Path): Filesystem path to the file to inspect.

        Returns:
            `true` if the file contains encryption markers, `false` otherwise.
        """
        if not path.exists():
            return False

        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            # A non-UTF-8/binary file or a directory holds no encryption markers.
            return False
        return self.has_encrypted_header(content)

    def is_value_encrypted(self, value: str) -> bool:
        """
        Determine whether a value is encrypted by any supported backend.

        Parameters:
            value (str): The value to check.

        Returns:
            True if the value appears encrypted, False otherwise.
        """
        if not value:
            return False

        # Check dotenvx format
        for prefix in self.DOTENVX_ENCRYPTED_PREFIXES:
            if value.startswith(prefix):
                return True

        # Check SOPS format
        return bool(self.SOPS_ENCRYPTED_PATTERN.match(value))

    def detect_value_backend(self, value: str) -> str | None:
        """
        Detect which encryption backend was used for a specific value.

        Parameters:
            value (str): The value to check.

        Returns:
            "dotenvx", "sops", or None if not encrypted.
        """
        if not value:
            return None

        # Check dotenvx format
        for prefix in self.DOTENVX_ENCRYPTED_PREFIXES:
            if value.startswith(prefix):
                return "dotenvx"

        # Check SOPS format
        if self.SOPS_ENCRYPTED_PATTERN.match(value):
            return "sops"

        return None

    def is_value_suspicious(self, value: str) -> bool:
        """
        Determine whether a plaintext value matches any configured secret patterns.

        The patterns match from the start of the value, so a backtick-quoted value
        is judged inside its backticks, the value dotenvx would encrypt (#964).

        Returns:
            `true` if the value appears to be a secret, `false` otherwise.
        """
        value = strip_backtick_quotes(value)
        for pattern in self.SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                return True
        return False

    def is_name_sensitive(self, name: str) -> bool:
        """
        Determine whether an environment variable name indicates sensitive data.

        Parameters:
            name (str): The environment variable name to test.

        Returns:
            True if the name matches any configured sensitive-name pattern, False otherwise.
        """
        for pattern in self.SENSITIVE_NAME_PATTERNS:
            if pattern.match(name):
                return True
        return False

    def get_recommendations(
        self,
        report: EncryptionReport,
        backend: str | None = None,
    ) -> list[str]:
        """
        Builds human-readable remediation recommendations derived from an EncryptionReport.

        Parameters:
            report (EncryptionReport): Analysis result for a single .env file used to derive recommendations.
            backend (str | None): Encryption backend to recommend ("dotenvx", "sops", or None for auto-detect).

        Returns:
            list[str]: Ordered list of recommendation strings; empty if no actions are suggested.
        """
        recommendations = []

        # Use detected backend if not specified
        if backend is None:
            backend = report.detected_backend or "dotenvx"

        if report.plaintext_secrets:
            recommendations.append(
                f"Encrypt the following variables before committing: "
                f"{', '.join(sorted(report.plaintext_secrets))}"
            )

            # One shell word, so the command runs as printed for a path with a space (#1000).
            word = path_word(report.path)
            if backend == "sops":
                recommendations.append(f"Run: envdrift encrypt --backend sops {word}")
            else:
                recommendations.append(f"Run: envdrift encrypt {word}")
            # A Windows shell still changes `%NAME%` or `$NAME` in a double-quoted word.
            note = expansion_note(word)
            if note:
                recommendations.append(f"Note:{note}")

        if not report.is_fully_encrypted and report.encrypted_vars:
            recommendations.append(
                "File is partially encrypted. Consider encrypting all sensitive values."
            )

        return recommendations

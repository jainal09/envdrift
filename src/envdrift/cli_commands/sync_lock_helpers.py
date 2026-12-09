"""Execution phases for the high-level sync lock command."""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.panel import Panel
from rich.text import Text

from envdrift.env_files import resolve_mapping_env_file
from envdrift.output.rich import console, print_message, print_success, print_warning
from envdrift.utils.text import styled_text

from .sync_helpers import (
    SyncCommandContext,
    _EncryptionRuntime,
    _load_command_context,
    _load_encryption_runtime,
)
from .sync_lock_keys import EphemeralKeyId, _verify_or_sync_lock_keys, ephemeral_key_id
from .sync_lock_partial import _LockPartialState, _process_lock_partial_encryption
from .sync_lock_relabel import RelabelOutcome

if TYPE_CHECKING:
    from envdrift.encryption import EncryptionProvider
    from envdrift.sync.config import ServiceMapping, SyncConfig


@dataclass(frozen=True)
class LockRequest:
    """User-selected options for ``envdrift lock``."""

    config_file: Path | None
    provider: str | None
    vault_url: str | None
    region: str | None
    project_id: str | None
    force: bool
    profile: str | None
    verify_vault: bool
    sync_keys: bool
    check_only: bool
    all_files: bool


@dataclass(frozen=True)
class LockRuntime:
    """Patchable sync-module seams used by the lock workflow."""

    load_sync: Callable[..., tuple[SyncConfig, Any, str, str | None, str | None, str | None]]
    run_tasks: Callable[..., Any]
    normalize_metadata: Callable[..., None]
    load_partial_paths: Callable[[Path | None], tuple[set[Path], set[Path], set[Path]]]
    find_config_path: Callable[[Path | None], Path | None]
    relabel_key: Callable[..., RelabelOutcome]
    verify_summary: Callable[[int, int], str]
    sops_missing_recipients: Callable[[Any, EncryptionProvider, dict[str, Any], str], list[str]]
    lock_factory: Callable[[], Any]


@dataclass(frozen=True)
class _Rewrite:
    """A file's bytes before and after lock renamed its dotenvx metadata (#1026)."""

    path: Path
    before: bytes = field(repr=False)
    after: bytes = field(repr=False)


@dataclass(frozen=True)
class _EncryptTask:
    mapping: ServiceMapping
    env_file: Path
    env_keys_file: Path
    effective_environment: str
    # The vault key of an ephemeral mapping, kept in memory only (#966).
    vault_key: str | None = field(default=None, repr=False)
    # The header rename to undo if the encryption fails (#1026).
    rewrites: tuple[_Rewrite, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class _EncryptTaskOutcome:
    task: _EncryptTask
    result: Any
    error: Any


@dataclass
class _LockState:
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tasks: list[_EncryptTask] = field(default_factory=list)
    dotenvx_locks: dict[Path, Any] = field(default_factory=dict)
    encrypted: int = 0
    skipped: int = 0
    error_count: int = 0
    already_encrypted: int = 0
    verification_issues: int = 0
    unusable_keys: int = 0
    relabeled: int = 0
    # Files left in plaintext because encrypting them was declined at the prompt (#969).
    declined: list[Path] = field(default_factory=list)
    # The vault key ``--sync-keys`` fetched for each ephemeral mapping, never on disk (#966).
    ephemeral_keys: dict[EphemeralKeyId, str] = field(default_factory=dict, repr=False)
    # The keys files lock wrote or used, which git must ignore (#1091).
    keys_files: list[Path] = field(default_factory=list)


@dataclass(frozen=True)
class _LockEncryptContext:
    request: LockRequest
    command: SyncCommandContext
    encryption: _EncryptionRuntime
    sops_kwargs: dict[str, Any]
    partial_clear: set[Path]
    partial_combined: set[Path]
    runtime: LockRuntime


@dataclass(frozen=True)
class _LockFile:
    mapping: ServiceMapping
    env_file: Path
    keys_file: Path
    environment: str
    # The vault key of an ephemeral mapping: lock encrypts with it and checks the
    # file against it, in place of the keys file it never writes (#966).
    vault_key: str | None = field(default=None, repr=False)
    # What renaming a custom filename's dotenvx metadata changed, env file first,
    # put back if lock does not finish the file (#1026).
    rewrites: tuple[_Rewrite, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class _LockContent:
    file: _LockFile
    content: str
    encrypted: bool


def _print_line(template: str, *values: object) -> None:
    """Print one line of envdrift's markup, with each value shown as it is.

    A value can be an error that tells the user what to run: the command in it is never
    broken across lines (#1101).
    """
    print_message(styled_text(template, *values), console)


def _print_lock_header(request: LockRequest, context: SyncCommandContext) -> None:
    console.print()
    profile_info = f" (profile: {request.profile})" if request.profile else ""
    mode = "CHECK" if request.check_only else ("FORCE" if request.force else "Interactive")
    all_info = " | Including partial encryption" if request.all_files else ""
    _print_line("[bold]Lock[/bold] - Verifying keys and encrypting env files{}", profile_info)
    console.print(
        f"[dim]Provider: {context.effective_provider} | Mode: {mode} | "
        f"Services: {len(context.mappings)}{all_info}[/dim]"
    )
    console.print()


def _resolve_lock_mapping_file(
    mapping: ServiceMapping, state: _LockState
) -> tuple[Path, str] | None:
    try:
        detection = resolve_mapping_env_file(mapping)
    except ValueError as exc:
        _print_line("  [red]![/red] {} [red]- invalid env_file: {}[/red]", mapping.folder_path, exc)
        state.errors.append(f"{mapping.folder_path}: invalid env_file - {exc}")
        state.error_count += 1
        return None
    environment = detection.environment or mapping.effective_environment
    env_file = detection.path or mapping.folder_path / f".env.{environment}"
    if detection.status == "found" and detection.path is not None:
        return env_file, environment
    _record_missing_lock_mapping(mapping, env_file, detection.status, state)
    return None


def _record_missing_lock_mapping(
    mapping: ServiceMapping, env_file: Path, status: str, state: _LockState
) -> None:
    if status == "folder_not_found":
        _print_line(
            "  [red]![/red] {} [red]- error: folder does not exist or is not a directory "
            "(check folder_path in your sync config)[/red]",
            mapping.folder_path,
        )
        state.errors.append(
            f"{mapping.folder_path}: folder does not exist or is not a directory "
            "(check folder_path in your sync config)"
        )
        state.error_count += 1
    elif status == "multiple_found":
        _print_line(
            "  [yellow]?[/yellow] {} "
            "[yellow]- skipped (multiple .env.* files, specify environment)[/yellow]",
            mapping.folder_path,
        )
        state.warnings.append(f"{mapping.folder_path}: multiple .env files found")
        state.skipped += 1
    else:
        _print_line("  [dim]=[/dim] {} [dim]- skipped (not found)[/dim]", env_file)
        state.warnings.append(f"{env_file}: file not found")
        state.skipped += 1


def _skip_lock_partial_file(env_file: Path, context: _LockEncryptContext) -> bool:
    if context.request.all_files:
        return False
    resolved = env_file.resolve()
    if resolved in context.partial_combined:
        _print_line(
            "  [dim]=[/dim] {} "
            "[dim]- skipped (partial encryption combined file, use --all to include)[/dim]",
            env_file,
        )
        return True
    if resolved in context.partial_clear:
        _print_line(
            "  [dim]=[/dim] {} [dim]- skipped (partial encryption clear file)[/dim]", env_file
        )
        return True
    return False


def _read_lock_content(
    file: _LockFile,
    context: _LockEncryptContext,
    state: _LockState,
) -> str | None:
    from envdrift.integrations.dotenvx import DotenvxError

    try:
        context.runtime.normalize_metadata(
            file.env_file,
            _renamed_keys_file(file),
            file.environment,
            context.encryption.provider,
            check_only=context.request.check_only,
        )
        return file.env_file.read_text(encoding="utf-8")
    except DotenvxError as exc:
        _record_lock_key_error(file.env_file, exc, state)
        return None
    except (OSError, ValueError) as exc:
        _print_line("  [red]![/red] {} [red]- error reading file: {}[/red]", file.env_file, exc)
        state.errors.append(f"{file.env_file}: read failed - {exc}")
        state.error_count += 1
        return None


def _renamed_keys_file(file: _LockFile) -> Path | None:
    """The keys file whose key names lock renames with the header; None for an ephemeral mapping.

    An ephemeral mapping encrypts with the vault key, held in memory, so a keys file in its
    folder is not its key's. lock renamed the keys in it all the same, and an old generated
    key next to a different canonical one refused the file: the vault key never encrypted it.
    """
    return None if file.vault_key is not None else file.keys_file


def _record_lock_key_error(env_file: Path, error: object, state: _LockState) -> None:
    """Record a refused key change (an exception or a message) for ``env_file``."""
    _print_line("  [red]![/red] {} [red]- error: {}[/red]", env_file, error)
    state.errors.append(f"{env_file}: {error}")
    state.error_count += 1


def _normalize_after_encrypt(
    file: _LockFile, context: _LockEncryptContext, state: _LockState
) -> bool:
    """Canonicalize a custom filename's key after encryption; False when refused."""
    from envdrift.integrations.dotenvx import DotenvxError

    try:
        context.runtime.normalize_metadata(
            file.env_file, _renamed_keys_file(file), file.environment, context.encryption.provider
        )
    except (DotenvxError, OSError, ValueError) as exc:
        _record_lock_key_error(file.env_file, exc, state)
        return False
    return True


def _lock_encrypt_kwargs(
    context: _LockEncryptContext,
    keys_file: Path,
    environment: str,
    vault_key: str | None = None,
):
    """Per-file encrypt options: dotenvx gets the mapping's keys file and environment.

    SOPS gets only its own recipient options. dotenvx is pointed at the
    configured ``env_keys_filename`` (#943) and told the mapping environment,
    so it encrypts with the key the folder holds instead of creating one (#938).
    An ephemeral mapping's folder holds no key: dotenvx is given the vault key
    instead, and writes only its public key, into the file's header (#966).
    """
    from envdrift.encryption import EncryptionProvider

    if context.encryption.provider == EncryptionProvider.DOTENVX:
        kwargs: dict[str, Any] = {"keys_file": keys_file, "environment": environment}
        if vault_key is not None:
            kwargs["held_key"] = vault_key
        return kwargs
    return context.sops_kwargs


def _handle_lock_provider_mismatch(
    env_file: Path,
    context: _LockEncryptContext,
    state: _LockState,
) -> bool:
    from envdrift.encryption import EncryptionProvider, detect_encryption_provider

    detected = detect_encryption_provider(env_file)
    if not detected or detected == context.encryption.provider:
        return False
    if (
        detected == EncryptionProvider.DOTENVX
        and context.encryption.provider != EncryptionProvider.DOTENVX
    ):
        _print_line(
            "  [red]![/red] {} [red]- encrypted with dotenvx, but config uses {}[/red]",
            env_file,
            context.encryption.provider.value,
        )
        state.errors.append(
            f"{env_file}: encrypted with dotenvx, but config uses "
            f"{context.encryption.provider.value}"
        )
        state.error_count += 1
    else:
        _print_line(
            "  [dim]=[/dim] {} [dim]- skipped (encrypted with {}, config uses {})[/dim]",
            env_file,
            detected.value,
            context.encryption.provider.value,
        )
        state.warnings.append(
            f"{env_file}: encrypted with {detected.value}, "
            f"config uses {context.encryption.provider.value}"
        )
        state.skipped += 1
    return True


def _handle_non_relabel_outcome(
    file: _LockFile, outcome: RelabelOutcome, state: _LockState
) -> bool | None:
    """Handle ``"none"``, ``"no_key"``, or ``"failed"`` relabel outcomes like ``main``."""
    if outcome.action == "none":
        return False
    if outcome.action == "no_key":
        _print_line(
            "  [yellow]![/yellow] {} [yellow]- warning: {}[/yellow]", file.env_file, outcome.message
        )
        state.warnings.append(f"{file.env_file}: {outcome.message}")
        return False
    if outcome.action == "failed":
        _record_lock_key_error(file.env_file, f"cannot re-label its key: {outcome.message}", state)
        return True
    return None


def _relabel_candidate_key(
    file: _LockFile, preview: Any, state: _LockState
) -> tuple[str | None, bool]:
    """Return ``(key_value, failed)`` for a planned relabel outcome."""
    if preview.key_value is not None:
        return preview.key_value, False
    if not preview.old_name:
        return None, False
    keys_text, ok = _read_keys_text(file, state)
    if not ok:
        return None, True
    return _usable_held_key(keys_text, preview.old_name), False


def _handle_dotenvx_relabel(
    file: _LockFile,
    content: str,
    context: _LockEncryptContext,
    state: _LockState,
) -> bool:
    """Give the key of an encrypted file the name its mapping expects.

    Re-labels the same key instead of re-encrypting (see
    :mod:`envdrift.cli_commands.sync_lock_relabel`), verifying that the candidate
    key decrypts every ciphertext in the file before planning or writing, and
    reports success only once the expected key and header are confirmed on disk.
    """
    from envdrift.encryption import EncryptionProvider

    # An ephemeral mapping's key is the vault's, not a name in a local keys file.
    if context.encryption.provider != EncryptionProvider.DOTENVX or file.vault_key is not None:
        return False
    expected = f"DOTENV_PRIVATE_KEY_{file.environment.upper()}"
    preview = context.runtime.relabel_key(file.env_file, file.keys_file, expected, apply=False)
    non_relabel = _handle_non_relabel_outcome(file, preview, state)
    if non_relabel is not None:
        return non_relabel
    candidate_key, failed = _relabel_candidate_key(file, preview, state)
    if failed or (
        candidate_key is not None
        and _key_cannot_decrypt(
            file, candidate_key, content, state, key_name_override=preview.old_name
        )
    ):
        return True
    if context.request.check_only:
        _print_line(
            "  [cyan]?[/cyan] {} [dim]- would re-key ({} -> {}) by re-labeling the key[/dim]",
            file.env_file,
            preview.old_name,
            expected,
        )
        state.warnings.append(
            f"{file.env_file}: key name mismatch, would re-label {preview.old_name} as {expected}"
        )
        state.encrypted += 1
        return True
    outcome = context.runtime.relabel_key(file.env_file, file.keys_file, expected, apply=True)
    non_relabel = _handle_non_relabel_outcome(file, outcome, state)
    if non_relabel is not None:
        return non_relabel
    if outcome.action != "relabeled" or outcome.key_value != preview.key_value:
        _record_lock_key_error(
            file.env_file,
            "cannot re-label its key: key file changed during relabel",
            state,
        )
        return True
    if not _normalize_after_encrypt(file, context, state):
        return True
    _print_line(
        "  [green]+[/green] {} [dim]- key re-labeled ({} -> {}), not re-encrypted[/dim]",
        file.env_file,
        outcome.old_name,
        expected,
    )
    state.warnings.append(
        f"{file.env_file}: key name mismatch, re-labeled {outcome.old_name} as {expected}"
    )
    state.relabeled += 1
    return True


def _read_keys_text(file: _LockFile, state: _LockState) -> tuple[str | None, bool]:
    """Read ``file.keys_file`` as UTF-8; return ``(text, ok)``."""
    if not file.keys_file.exists():
        return None, True
    try:
        return file.keys_file.read_bytes().decode("utf-8"), True
    except (OSError, ValueError) as exc:
        _record_lock_key_error(file.env_file, f"cannot read {file.keys_file}: {exc}", state)
        return None, False


def _usable_held_key(keys_text: str | None, key_name: str) -> str | None:
    """Return the single valid dotenvx key held under ``key_name``, or ``None``."""
    from envdrift.integrations.dotenvx_keys import (
        assignment_values,
        distinct_keys,
        private_key_candidates,
        private_key_scalar,
    )

    values = assignment_values(keys_text, key_name) if keys_text else []
    held = distinct_keys(private_key_candidates(values))
    if len(held) == 1 and private_key_scalar(held[0]) is not None:
        return held[0]
    return None


def _handle_dotenvx_key_mismatch(
    file: _LockFile,
    content: str,
    context: _LockEncryptContext,
    state: _LockState,
) -> bool:
    """Fail an encrypted file that is not encrypted with the key held for it.

    dotenvx 2.x decrypts with any key in the keys file, so a file encrypted
    with a second, locally created key passed every check (#938). The held
    key must be a single key whose public key is the file's, and every
    ciphertext value must decrypt under that key (#1116). An ephemeral mapping
    holds its key in memory, not in a keys file: the file must be the vault
    key's (#967).
    """
    from envdrift.encryption import EncryptionProvider
    from envdrift.integrations.dotenvx_keys import held_key_problem

    if context.encryption.provider != EncryptionProvider.DOTENVX:
        return False
    key_name = f"DOTENV_PRIVATE_KEY_{file.environment.upper()}"
    if file.vault_key is not None:
        return _vault_key_mismatch(file, file.vault_key, content, state)
    keys_text, ok = _read_keys_text(file, state)
    if not ok:
        return True
    problem = held_key_problem(content, keys_text, key_name)
    if problem is not None:
        _record_lock_key_error(
            file.env_file,
            f"{problem} ({file.keys_file}), so the key your team holds may not decrypt it. "
            f"Restore the key it was encrypted with, or decrypt it with that key and lock again",
            state,
        )
        return True
    held_key = _usable_held_key(keys_text, key_name)
    return held_key is not None and _key_cannot_decrypt(file, held_key, content, state)


def _vault_key_problem(content: str, vault_key: str, key_name: str) -> str | None:
    """Describe why ``content`` does not match the ephemeral ``vault_key``, or ``None``."""
    from envdrift.integrations.dotenvx_keys import held_values_problem, unverifiable_ciphertext

    problem = held_values_problem(content, [vault_key], key_name)
    if problem is None and unverifiable_ciphertext(content):
        return (
            f"the file holds encrypted values but no DOTENV_PUBLIC_KEY to check {key_name} against"
        )
    return problem


def _vault_key_mismatch(file: _LockFile, vault_key: str, content: str, state: _LockState) -> bool:
    """Fail an ephemeral mapping's encrypted file that its vault key cannot decrypt.

    With no keys file to compare, lock used to report any encrypted file as
    "already encrypted", whatever key its header names, and exit 0 (#967). A
    header that names the vault key does not make the values its, so they are
    decrypted with it too.
    """
    key_name = f"DOTENV_PRIVATE_KEY_{file.environment.upper()}"
    problem = _vault_key_problem(content, vault_key, key_name)
    if problem is None:
        return _key_cannot_decrypt(file, vault_key, content, state)
    _record_lock_key_error(
        file.env_file,
        f"{problem} (the vault key, kept off disk by ephemeral_keys), so the vault key "
        f"cannot decrypt it. Decrypt it with the key it was encrypted with, then lock again",
        state,
    )
    return True


def _key_cannot_decrypt(
    file: _LockFile,
    held_key: str,
    content: str,
    state: _LockState,
    *,
    key_name_override: str | None = None,
) -> bool:
    """Fail a file that holds a ciphertext value its held key does not decrypt (#967, #1116).

    Each value keeps the key it was encrypted with, whatever the header says: one
    copied in from another environment's file passed as "already encrypted". So
    dotenvx decrypts every ciphertext with ``held_key`` alone and discards it:
    the key goes in dotenvx's environment, never on disk (#968), with every other
    ``DOTENV_PRIVATE_KEY*`` and ``DOTENV_KEY`` taken out, and the file is copied
    alone into a temporary directory, so no keys file beside it is read. A check
    dotenvx cannot make fails the file too.
    """
    from envdrift.integrations.dotenvx import DotenvxError, DotenvxNotFoundError, DotenvxWrapper
    from envdrift.integrations.dotenvx_keys import ciphertext_values, dotenvx_key_names

    if not ciphertext_values(content):
        return False
    key_name = key_name_override or f"DOTENV_PRIVATE_KEY_{file.environment.upper()}"
    held = (
        f"{key_name} (the vault key, kept off disk by ephemeral_keys)"
        if file.vault_key is not None
        else f"{key_name} in {file.keys_file}"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_PRIVATE_KEY")}
    env.pop("DOTENV_KEY", None)
    env[key_name] = held_key
    env[dotenvx_key_names(file.env_file.name)[1]] = held_key
    try:
        with tempfile.TemporaryDirectory(prefix=".envdrift-lock-check-") as folder:
            copy = Path(folder) / file.env_file.name
            shutil.copyfile(file.env_file, copy)
            DotenvxWrapper().check_decryption(
                copy, env_keys_file=Path(folder) / ".env.keys", env=env, cwd=folder
            )
    except DotenvxError as exc:
        if isinstance(exc.__cause__, (TimeoutError, subprocess.TimeoutExpired)) or (
            "timed out" in str(exc)
        ):
            problem = (
                f"could not check that {held} decrypts every value in it: {exc}. Fix that, "
                "then lock again"
            )
        else:
            problem = (
                f"{held} cannot decrypt every value in it: {exc}. Replace each value it "
                "cannot decrypt with its plaintext, then lock again"
            )
    except (DotenvxNotFoundError, OSError) as exc:
        problem = (
            f"could not check that {held} decrypts every value in it: {exc}. Fix that, "
            "then lock again"
        )
    else:
        return False
    _record_lock_key_error(file.env_file, problem, state)
    return True


def _partial_decryption_key(
    file: _LockFile, content: str, state: _LockState
) -> tuple[str | None, bool]:
    """Return ``(held_key, failed)`` when a partial file's header matches; unreadable keys fail."""
    from envdrift.integrations.dotenvx_keys import held_key_problem

    key_name = f"DOTENV_PRIVATE_KEY_{file.environment.upper()}"
    if file.vault_key is not None:
        matches = _vault_key_problem(content, file.vault_key, key_name) is None
        return (file.vault_key if matches else None), False
    keys_text, ok = _read_keys_text(file, state)
    if not ok:
        return None, True
    if held_key_problem(content, keys_text, key_name) is not None:
        return None, False
    return _usable_held_key(keys_text, key_name), False


def _partial_ciphertexts_fail(
    file: _LockFile, content: str, context: _LockEncryptContext, state: _LockState
) -> bool:
    """Fail a partially encrypted file whose existing ciphertexts do not decrypt (#967, #1116).

    ``--check`` never calls ``encrypt``, so it validates the header and key store here too.
    Interactive and ``--force`` runs fail immediately on an unreadable keys file, deferring
    other header and key-store refusals to ``encrypt`` (after any ``(y/N)`` prompt) and
    checking decryption here only when the header matches.
    """
    from envdrift.encryption import EncryptionProvider

    if context.encryption.provider != EncryptionProvider.DOTENVX:
        return False
    if context.request.check_only:
        return _handle_dotenvx_key_mismatch(file, content, context, state)
    held_key, failed = _partial_decryption_key(file, content, state)
    return failed or (held_key is not None and _key_cannot_decrypt(file, held_key, content, state))


def _handle_sops_recipients(
    env_file: Path, content: str, context: _LockEncryptContext, state: _LockState
) -> bool:
    missing = context.runtime.sops_missing_recipients(
        context.encryption.backend,
        context.encryption.provider,
        context.sops_kwargs,
        content,
    )
    if not missing:
        return False
    recipients = ", ".join(missing)
    _print_line(
        "  [red]![/red] {} [red]- encrypted, but SOPS metadata is missing requested "
        "recipient(s): {}[/red]",
        env_file,
        recipients,
    )
    state.errors.append(
        f"{env_file}: SOPS metadata is missing requested recipient(s): {recipients} - "
        f"re-running encrypt cannot add recipients; use `sops rotate --add-age <recipient>` "
        f"or `sops updatekeys`, or decrypt and re-encrypt"
    )
    state.error_count += 1
    return True


def _plaintext_values_remain(env_file: Path, provider: EncryptionProvider) -> bool:
    """Whether an encrypted ``env_file`` still holds values ``provider`` would encrypt.

    dotenvx never encrypts a ``_PLAIN`` key, so for it that key is not left over
    (#1048). SOPS has no such rule, and keeps its own check.
    """
    from envdrift.core.partial_encryption import has_plaintext_secret_value
    from envdrift.encryption import EncryptionProvider
    from envdrift.integrations.dotenvx_keys import plain_keys_apply

    plain_keys = provider == EncryptionProvider.DOTENVX and plain_keys_apply()
    return has_plaintext_secret_value(env_file, plain_keys=plain_keys)


def _nothing_dotenvx_encrypts(content: str, provider: EncryptionProvider) -> bool:
    """Whether ``provider``, dotenvx, would leave ``content`` as it is: each key is ``_PLAIN``.

    Such a file holds no ciphertext, and never will, but has nothing left to encrypt: it is
    done, as push counts it (#1048). SOPS has no ``_PLAIN`` rule.
    """
    from envdrift.core.partial_encryption import holds_only_plain_keys
    from envdrift.encryption import EncryptionProvider
    from envdrift.integrations.dotenvx_keys import plain_keys_apply

    if provider != EncryptionProvider.DOTENVX or not plain_keys_apply():
        return False
    return holds_only_plain_keys(content)


def _handle_already_encrypted(
    file: _LockFile,
    content: str,
    context: _LockEncryptContext,
    state: _LockState,
) -> bool:
    if _plaintext_values_remain(file.env_file, context.encryption.provider):
        # Re-encrypting leaves the encrypted values as they are, so the held key
        # must decrypt them first (#967, #1116); encrypt checks the header.
        if _partial_ciphertexts_fail(file, content, context, state):
            return True
        state.warnings.append(f"{file.env_file}: partially encrypted, plaintext values remain")
        if context.request.check_only:
            _print_line(
                "  [cyan]?[/cyan] {} [dim]- would re-encrypt (plaintext values remain)[/dim]",
                file.env_file,
            )
            state.encrypted += 1
            return True
        _print_line(
            "  [yellow]~[/yellow] {} "
            "[dim]- partially encrypted (plaintext values remain), re-encrypting...[/dim]",
            file.env_file,
        )
        return False
    if _handle_dotenvx_relabel(file, content, context, state):
        return True
    if _handle_dotenvx_key_mismatch(file, content, context, state):
        return True
    if _handle_sops_recipients(file.env_file, content, context, state):
        return True
    _print_line("  [dim]=[/dim] {} [dim]- skipped (already encrypted)[/dim]", file.env_file)
    state.already_encrypted += 1
    return True


def _encrypt_interactive_file(
    file: _LockFile,
    context: _LockEncryptContext,
    state: _LockState,
) -> None:
    from envdrift.encryption import EncryptionBackendError, EncryptionNotFoundError

    try:
        result = context.encryption.backend.encrypt(
            file.env_file.resolve(),
            **_lock_encrypt_kwargs(context, file.keys_file, file.environment, file.vault_key),
        )
        if not result.success:
            _print_line("  [red]![/red] {} [red]- error: {}[/red]", file.env_file, result.message)
            state.errors.append(f"{file.env_file}: encryption failed - {result.message}")
            state.error_count += 1
            return
        if not _normalize_after_encrypt(file, context, state):
            return
        _print_line("  [green]+[/green] {} [dim]- encrypted[/dim]", file.env_file)
        state.encrypted += 1
    except (EncryptionNotFoundError, EncryptionBackendError) as exc:
        _print_line("  [red]![/red] {} [red]- error: {}[/red]", file.env_file, exc)
        state.errors.append(f"{file.env_file}: encryption failed - {exc}")
        state.error_count += 1


def _queue_or_encrypt_lock_file(
    file: _LockFile,
    context: _LockEncryptContext,
    state: _LockState,
) -> None:
    from envdrift.cli_commands import encryption_helpers
    from envdrift.encryption import EncryptionProvider

    if context.request.check_only:
        _print_line("  [cyan]?[/cyan] {} [dim]- would be encrypted[/dim]", file.env_file)
        state.encrypted += 1
        return
    smart = context.encryption.config.smart_encryption if context.encryption.config else False
    should_skip, reason = encryption_helpers.should_skip_reencryption(
        file.env_file, context.encryption.backend, enabled=smart
    )
    if should_skip:
        _print_line("  [dim]=[/dim] {} [dim]- skipped ({})[/dim]", file.env_file, reason)
        state.already_encrypted += 1
        return
    if not context.request.force:
        _encrypt_or_decline(file, context, state)
        return
    state.tasks.append(
        _EncryptTask(
            mapping=file.mapping,
            env_file=file.env_file,
            env_keys_file=file.keys_file,
            effective_environment=file.environment,
            vault_key=file.vault_key,
            rewrites=file.rewrites,
        )
    )
    if context.encryption.provider == EncryptionProvider.DOTENVX:
        lock_key = file.keys_file.resolve()
        if lock_key not in state.dotenvx_locks:
            state.dotenvx_locks[lock_key] = context.runtime.lock_factory()


def _encrypt_or_decline(file: _LockFile, context: _LockEncryptContext, state: _LockState) -> None:
    # Text, not a markup string: Console.input parses a str prompt as markup and
    # emoji codes whatever the console's defaults, and the prompt names the file.
    response = console.input(Text(f"  Encrypt {file.env_file}? (y/N): ")).strip().lower()
    if response not in ("y", "yes"):
        _print_line("  [dim]=[/dim] {} [dim]- skipped (user declined)[/dim]", file.env_file)
        state.skipped += 1
        # Named in the warnings too, so a run that ends on another file's error lists it.
        state.warnings.append(f"{file.env_file}: left in plaintext (encryption declined)")
        state.declined.append(file.env_file)
        return
    _encrypt_interactive_file(file, context, state)


def _process_lock_mapping(
    mapping: ServiceMapping, context: _LockEncryptContext, state: _LockState
) -> None:
    resolved = _resolve_lock_mapping_file(mapping, state)
    if resolved is None:
        return
    env_file, environment = resolved
    if _skip_lock_partial_file(env_file, context):
        state.warnings.append(
            f"{env_file}: use `envdrift lock --all` or `envdrift push` for partial encryption"
        )
        state.skipped += 1
        return
    vault_key = _ephemeral_vault_key(mapping, context, state)
    keys_file = _lock_keys_file(mapping, env_file, context, state, vault_key)
    file = _LockFile(
        mapping=mapping,
        env_file=env_file,
        keys_file=keys_file,
        environment=environment,
        vault_key=vault_key,
    )
    if _unusable_vault_key(file, state):
        return
    _note_keys_file(file, context, state)
    before = _metadata_bytes(file, context)
    content = _read_lock_content(file, context, state)
    file = replace(file, rewrites=_metadata_rewrites(file, before))
    settled = _settled_files(state)
    if content is not None:
        _lock_file_content(file, content, context, state)
    if _settled_files(state) == settled:
        # Refused, declined or failed: the header rename was not asked for (#1026).
        _put_back_metadata(file, state)


def _note_keys_file(file: _LockFile, context: _LockEncryptContext, state: _LockState) -> None:
    """Keep the keys file lock reads and dotenvx may write, to make git ignore it after."""
    from envdrift.encryption import EncryptionProvider

    if context.request.check_only or context.encryption.provider != EncryptionProvider.DOTENVX:
        return
    if file.keys_file not in state.keys_files:
        state.keys_files.append(file.keys_file)


def _protect_lock_keys_files(state: _LockState) -> None:
    """Make git ignore each keys file lock wrote or used; fail each git would still stage.

    dotenvx writes a new private key to the keys file when the folder holds none, and
    nothing gitignored it: the next `git add -A` staged the key while lock said the files
    were ready to commit (#1091). This is encrypt's check (``protect_keys_file``): an entry
    goes in .gitignore, and a file git still does not ignore (it tracks it, or a ``!`` rule
    re-includes it) is an error that names the file and the fix. It runs once lock is done
    with every file: ``--all`` encrypts each partial-encryption secret file after the
    mappings, and dotenvx writes a key beside it too. It runs as well when lock stops
    before that, for each keys file ``--sync-keys`` wrote.
    """
    from envdrift.cli_commands.encryption import protect_keys_file, unwritable_gitignore_message

    for keys_file in state.keys_files:
        try:
            problem = protect_keys_file(keys_file)
        except (OSError, UnicodeError) as exc:
            problem = unwritable_gitignore_message(keys_file, exc)
        if problem is not None:
            _record_lock_key_error(keys_file, problem, state)


def _lock_file_content(
    file: _LockFile, content: str, context: _LockEncryptContext, state: _LockState
) -> None:
    from envdrift.cli_commands import encryption_helpers

    encrypted = encryption_helpers.is_encrypted_content(
        context.encryption.provider, context.encryption.backend, content
    ) or _nothing_dotenvx_encrypts(content, context.encryption.provider)
    lock_content = _LockContent(file=file, content=content, encrypted=encrypted)
    if _lock_content_handled(lock_content, context, state):
        return
    _queue_or_encrypt_lock_file(file, context, state)


def _settled_files(state: _LockState) -> int:
    """Files lock is done with: encrypted, already encrypted, re-labeled or queued."""
    return state.encrypted + state.already_encrypted + state.relabeled + len(state.tasks)


def _bytes_or_none(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _metadata_bytes(
    file: _LockFile, context: _LockEncryptContext
) -> tuple[bytes | None, bytes | None] | None:
    """The env and keys file bytes before lock renames their dotenvx metadata.

    None when it does not rename anything: a dry run, or a backend other than dotenvx.
    """
    from envdrift.encryption import EncryptionProvider

    if context.request.check_only or context.encryption.provider != EncryptionProvider.DOTENVX:
        return None
    return _bytes_or_none(file.env_file), _bytes_or_none(file.keys_file)


def _metadata_rewrites(
    file: _LockFile, before: tuple[bytes | None, bytes | None] | None
) -> tuple[_Rewrite, ...]:
    """The files the rename changed, the env file first, with their bytes on each side."""
    if before is None:
        return ()
    rewrites: list[_Rewrite] = []
    for path, old in zip((file.env_file, file.keys_file), before, strict=True):
        new = _bytes_or_none(path)
        if old is not None and new is not None and new != old:
            rewrites.append(_Rewrite(path, old, new))
    return tuple(rewrites)


def _put_back_metadata(file: _LockFile, state: _LockState) -> None:
    """Undo lock's rename of a custom filename's dotenvx metadata in a file it did not finish.

    lock renames the header (and the key in the keys file) before it decides
    anything, so a refused, declined or failed file used to keep the rename while
    lock said nothing was changed (#1026). A file goes back only while it still holds
    the bytes the rename wrote, so nothing written since is lost: what dotenvx wrote,
    or another mapping's rename of a shared keys file. The env file goes first, and
    the keys file only once the env file is back.
    """
    from envdrift.sync.operations import atomic_write

    for rewrite in file.rewrites:
        try:
            if _bytes_or_none(rewrite.path) != rewrite.after:
                return
            atomic_write(rewrite.path.resolve(), rewrite.before)
        except OSError as exc:
            _record_lock_key_error(
                file.env_file,
                f"could not put back the dotenvx header envdrift renamed in {rewrite.path}: {exc}",
                state,
            )
            return


def _ephemeral_vault_key(
    mapping: ServiceMapping, context: _LockEncryptContext, state: _LockState
) -> str | None:
    """The vault key ``--sync-keys`` fetched for an ephemeral dotenvx mapping, else None."""
    from envdrift.encryption import EncryptionProvider

    if context.encryption.provider != EncryptionProvider.DOTENVX:
        return None
    return state.ephemeral_keys.get(
        ephemeral_key_id(mapping.secret_name, mapping.folder_path, mapping.effective_environment)
    )


def _unusable_vault_key(file: _LockFile, state: _LockState) -> bool:
    """Fail a file whose ephemeral vault key is not a key dotenvx can encrypt with."""
    from envdrift.integrations.dotenvx_keys import private_key_scalar

    if file.vault_key is None or private_key_scalar(file.vault_key) is not None:
        return False
    _record_lock_key_error(
        file.env_file,
        f"the vault key of {file.mapping.secret_name} is not a valid dotenvx key, so "
        f"nothing was encrypted with it. Fix the vault secret and lock again",
        state,
    )
    return True


def _lock_keys_file(
    mapping: ServiceMapping,
    env_file: Path,
    context: _LockEncryptContext,
    state: _LockState,
    vault_key: str | None = None,
) -> Path:
    """The mapping's keys file; warn when dotenvx will have to create a key in it.

    An ephemeral mapping encrypts with its vault key, so no key is created (#966).
    """
    from envdrift.encryption import EncryptionProvider

    keys_file = mapping.folder_path / (context.command.sync_config.env_keys_filename or ".env.keys")
    if (
        context.encryption.provider == EncryptionProvider.DOTENVX
        and vault_key is None
        and not keys_file.exists()
    ):
        _print_line(
            "  [yellow]![/yellow] {} [yellow]- warning: no {} file, will generate new key[/yellow]",
            env_file,
            keys_file.name,
        )
        state.warnings.append(
            f"{env_file}: no {keys_file.name} file found, new key will be generated"
        )
    return keys_file


def _lock_content_handled(
    content: _LockContent,
    context: _LockEncryptContext,
    state: _LockState,
) -> bool:
    if content.encrypted:
        return _handle_already_encrypted(content.file, content.content, context, state)
    return _handle_lock_provider_mismatch(content.file.env_file, context, state)


def _encrypt_one(task: _EncryptTask, context: _LockEncryptContext, state: _LockState):
    from envdrift.encryption import (
        EncryptionBackendError,
        EncryptionNotFoundError,
        EncryptionProvider,
    )

    kwargs = _lock_encrypt_kwargs(
        context, task.env_keys_file, task.effective_environment, task.vault_key
    )
    try:
        if context.encryption.provider == EncryptionProvider.DOTENVX:
            lock = state.dotenvx_locks.get(task.env_keys_file.resolve())
            if lock:
                with lock:
                    result = context.encryption.backend.encrypt(task.env_file.resolve(), **kwargs)
            else:
                result = context.encryption.backend.encrypt(task.env_file.resolve(), **kwargs)
        else:
            result = context.encryption.backend.encrypt(task.env_file.resolve(), **kwargs)
        return task, result, None
    except (EncryptionNotFoundError, EncryptionBackendError) as exc:
        return task, None, exc


def _run_lock_encrypt_tasks(context: _LockEncryptContext, state: _LockState) -> None:
    from envdrift.utils import normalize_max_workers

    worker = lambda task: _encrypt_one(task, context, state)  # noqa: E731
    max_workers = normalize_max_workers(context.command.sync_config.max_workers)
    results = context.runtime.run_tasks(state.tasks, worker, max_workers)
    for task, result, error in results:
        _record_lock_encrypt_result(
            _EncryptTaskOutcome(task=task, result=result, error=error), context, state
        )


def _record_lock_encrypt_result(
    outcome: _EncryptTaskOutcome, context: _LockEncryptContext, state: _LockState
) -> None:
    task = outcome.task
    file = _LockFile(
        mapping=task.mapping,
        env_file=task.env_file,
        keys_file=task.env_keys_file,
        environment=task.effective_environment,
        vault_key=task.vault_key,
        rewrites=task.rewrites,
    )
    failure = _lock_encrypt_failure(outcome)
    if failure is not None:
        _print_line("  [red]![/red] {} [red]- error: {}[/red]", task.env_file, failure)
        state.errors.append(f"{task.env_file}: encryption failed - {failure}")
        state.error_count += 1
        _put_back_metadata(file, state)
        return
    if not _normalize_after_encrypt(file, context, state):
        _put_back_metadata(file, state)
        return
    _print_line("  [green]+[/green] {} [dim]- encrypted[/dim]", task.env_file)
    state.encrypted += 1


def _lock_encrypt_failure(outcome: _EncryptTaskOutcome) -> object | None:
    """Why a queued file's encryption failed, or None when it succeeded."""
    if outcome.error is not None:
        return outcome.error
    if outcome.result is None:
        return "unknown error"
    if not outcome.result.success:
        return outcome.result.message
    return None


def _encrypt_lock_files(
    request: LockRequest,
    command: SyncCommandContext,
    state: _LockState,
    runtime: LockRuntime,
) -> None:
    from envdrift.cli_commands import encryption_helpers
    from envdrift.encryption import EncryptionProvider

    step = "Step 2" if request.verify_vault else "Step 1"
    console.print(f"[bold cyan]{step}:[/bold cyan] Encrypting environment files...")
    console.print()
    encryption = _load_encryption_runtime(request.config_file)
    sops_kwargs = (
        encryption_helpers.build_sops_encrypt_kwargs(encryption.config)
        if encryption.provider == EncryptionProvider.SOPS
        else {}
    )
    partial_clear, _, partial_combined = runtime.load_partial_paths(request.config_file)
    context = _LockEncryptContext(
        request=request,
        command=command,
        encryption=encryption,
        sops_kwargs=sops_kwargs,
        partial_clear=partial_clear,
        partial_combined=partial_combined,
        runtime=runtime,
    )
    for mapping in command.mappings:
        _process_lock_mapping(mapping, context, state)
    if request.force and state.tasks:
        _run_lock_encrypt_tasks(context, state)


def _print_lock_summary(
    request: LockRequest, state: _LockState, partial: _LockPartialState
) -> None:
    lines = [
        f"{'Would encrypt' if request.check_only else 'Encrypted'}: {state.encrypted}",
        f"Already encrypted: {state.already_encrypted}",
        f"Skipped: {state.skipped}",
        f"Errors: {state.error_count}",
    ]
    if state.relabeled:
        lines.append(f"Keys re-labeled: {state.relabeled}")
    if request.all_files:
        if request.check_only:
            lines.extend(
                [
                    f"Partial secrets to encrypt: {partial.encrypted}",
                    f"Combined files to delete: {partial.combined_deleted}",
                ]
            )
        else:
            lines.extend(
                [
                    f"Partial secrets encrypted: {partial.encrypted}",
                    f"Combined files deleted: {partial.combined_deleted}",
                ]
            )
        if partial.secrets_only_skipped:
            lines.append(f"Secrets-only environments skipped: {partial.secrets_only_skipped}")
    console.print()
    console.print(Panel("\n".join(lines), title="Lock Summary", expand=False))


def _print_lock_issues(state: _LockState) -> None:
    _print_lock_issue_group("Warnings", "yellow", state.warnings)
    _print_lock_issue_group("Errors", "red", state.errors)
    if state.error_count > 0 or state.errors:
        print_warning("Some files could not be encrypted or had issues")
        raise typer.Exit(code=1)


def _print_lock_issue_group(title: str, color: str, messages: list[str]) -> None:
    if not messages:
        return
    console.print()
    console.print(f"[bold {color}]{title}:[/bold {color}]")
    for message in messages:
        # The messages name files and quote errors: print them as they are, and never
        # break a command they give across lines (#1101).
        print_message(Text.assemble("  ", ("•", color), " ", message), console)


def _finish_lock(request: LockRequest, state: _LockState, partial: _LockPartialState) -> None:
    console.print()
    if partial.secrets_only_pending:
        pending_total = sum(count for _, count in partial.secrets_only_pending)
        pending_names = ", ".join(name for name, _ in partial.secrets_only_pending)
        print_warning(
            f"Skipped secrets-only environment(s) ({pending_names}) still have "
            f"{pending_total} file(s) needing encryption. Run 'envdrift push' to encrypt them."
        )
        raise typer.Exit(code=1)
    if request.check_only:
        pending = state.encrypted + partial.encrypted
        if pending:
            rerun = "envdrift lock --all" if request.all_files else "envdrift lock"
            print_warning(
                f"Found {pending} file(s) that need encryption. Run '{rerun}' to encrypt them."
            )
            raise typer.Exit(code=1)
        print_success("Check complete! All files are already encrypted.")
        return
    if state.declined:
        # A declined file is still plaintext: "encrypted and ready to commit" would
        # be false (#969), so name each one and fail, as --check would for it.
        print_warning(
            f"Not locked: {len(state.declined)} file(s) left in plaintext because "
            f"encrypting them was declined: {', '.join(map(str, state.declined))}. "
            f"Run 'envdrift lock' again to encrypt them."
        )
        raise typer.Exit(code=1)
    print_success("Lock complete! Your environment files are encrypted and ready to commit.")


def execute_lock(request: LockRequest, runtime: LockRuntime) -> None:
    """Run the lock workflow while keeping the Typer command as an adapter."""

    context = _load_command_context(request, runtime)
    _print_lock_header(request, context)
    state = _LockState()
    partial = _LockPartialState()
    try:
        _verify_or_sync_lock_keys(request, context, state, runtime)
        _encrypt_lock_files(request, context, state, runtime)
        _process_lock_partial_encryption(request, state, partial, runtime)
    finally:
        # After every step, and even when one stopped lock or crashed: the key sync,
        # the encryption and the partial step each write keys files (#1091).
        _protect_lock_keys_files(state)
    _print_lock_summary(request, state, partial)
    _print_lock_issues(state)
    _finish_lock(request, state, partial)

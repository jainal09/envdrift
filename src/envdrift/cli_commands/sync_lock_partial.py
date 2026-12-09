"""Partial-encryption phase for the high-level sync lock command."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from envdrift.output.rich import console, print_message, print_warning
from envdrift.utils.text import styled_text

if TYPE_CHECKING:
    from .sync_lock_helpers import LockRequest, LockRuntime, _LockState


@dataclass
class _LockPartialState:
    encrypted: int = 0
    combined_deleted: int = 0
    secrets_only_skipped: int = 0
    secrets_only_pending: list[tuple[str, int]] = field(default_factory=list)


@dataclass(frozen=True)
class _LockPartialContext:
    request: LockRequest
    state: _LockState
    partial: _LockPartialState
    runtime: LockRuntime


def _lock_secrets_only_environment(env_config: Any, context: _LockPartialContext) -> None:
    from envdrift.core.partial_encryption import PartialEncryptionError, push_secrets_only

    print_message(
        styled_text(
            "  [dim]=[/dim] {} [dim]- skipped (secrets-only, managed by 'envdrift push')[/dim]",
            env_config.secrets_dir,
        ),
        console,
    )
    context.partial.secrets_only_skipped += 1
    try:
        stats = push_secrets_only(env_config, check=True)
    except PartialEncryptionError as exc:
        context.state.warnings.append(
            f"{env_config.name}: skipped secrets-only environment could not be checked - {exc}"
        )
        return
    pending = int(stats["encrypted"])
    if pending:
        context.partial.secrets_only_pending.append((env_config.name, pending))


def _encrypt_partial_secret(
    env_config: Any, secret_file: Path, context: _LockPartialContext
) -> None:
    """Encrypt the secret file, and report a skip-worktree mark git keeps as an error.

    The file is encrypted then: run from a commit's hook, envdrift lifted the mark only in
    the index of the commit in progress, so git would not see the new ciphertext (#1092).
    Any other failure propagates.
    """
    from envdrift.core.partial_encryption import SkipWorktreeKeptError, encrypt_secret_file

    try:
        encrypt_secret_file(env_config)
    except SkipWorktreeKeptError as exc:
        # The error gives the command that lifts the mark: never broken across lines (#1101).
        print_message(styled_text("  [red]![/red] {} [red]- {}[/red]", secret_file, exc), console)
        context.state.errors.append(f"{secret_file}: {exc}")
        context.state.error_count += 1


def _lock_partial_secret(
    env_config: Any,
    secret_file: Path,
    context: _LockPartialContext,
) -> str:
    from envdrift.core.partial_encryption import PartialEncryptionError, is_fully_encrypted
    from envdrift.integrations.dotenvx_keys import plain_keys_apply

    if not secret_file.exists():
        console.print(
            styled_text("  [dim]=[/dim] {} [dim]- skipped (not found)[/dim]", secret_file)
        )
        return "missing"
    # Partial encryption encrypts with dotenvx, which leaves its _PLAIN keys plain (#1048).
    if is_fully_encrypted(secret_file, plain_keys=plain_keys_apply()):
        if not context.request.check_only:
            _encrypt_partial_secret(env_config, secret_file, context)
        console.print(
            styled_text("  [dim]=[/dim] {} [dim]- skipped (already encrypted)[/dim]", secret_file)
        )
        context.state.already_encrypted += 1
        return "already"
    if context.request.check_only:
        console.print(
            styled_text("  [cyan]?[/cyan] {} [dim]- would be encrypted[/dim]", secret_file)
        )
        context.partial.encrypted += 1
        return "encrypted"
    try:
        _encrypt_partial_secret(env_config, secret_file, context)
    except PartialEncryptionError as exc:
        # The error can tell the user what to run: never broken across lines (#1101).
        print_message(
            styled_text("  [red]![/red] {} [red]- error: {}[/red]", secret_file, exc), console
        )
        context.state.errors.append(f"{secret_file}: encryption failed - {exc}")
        context.state.error_count += 1
        return "failed"
    console.print(styled_text("  [green]+[/green] {} [dim]- encrypted[/dim]", secret_file))
    context.partial.encrypted += 1
    return "encrypted"


def _delete_lock_combined(
    combined_file: Path,
    encryption_state: str,
    context: _LockPartialContext,
) -> None:
    if not combined_file.exists():
        return
    if encryption_state not in ("encrypted", "already"):
        reason = "encryption failed" if encryption_state == "failed" else "no .secret source"
        console.print(
            styled_text("  [yellow]![/yellow] {} [dim]- kept ({})[/dim]", combined_file, reason)
        )
        return
    if context.request.check_only:
        console.print(
            styled_text("  [cyan]?[/cyan] {} [dim]- would be deleted[/dim]", combined_file)
        )
        context.partial.combined_deleted += 1
        return
    try:
        combined_file.unlink()
    except OSError as exc:
        console.print(
            styled_text("  [red]![/red] {} [red]- delete failed: {}[/red]", combined_file, exc)
        )
        context.state.errors.append(f"{combined_file}: delete failed - {exc}")
        context.state.error_count += 1
        return
    console.print(
        styled_text("  [yellow]-[/yellow] {} [dim]- deleted (combined file)[/dim]", combined_file)
    )
    context.partial.combined_deleted += 1


def _note_partial_keys_files(env_config: Any, context: _LockPartialContext) -> None:
    """Keep the keys file dotenvx writes beside the secret file, to make git ignore it after.

    dotenvx writes a new private key there when the folder holds none. lock made git
    ignore the keys files of its mappings only, before this step ran, so it said the
    files were ready to commit while `git add .` would stage that key (#1091).
    """
    from envdrift.core.partial_encryption import dotenvx_key_files

    if context.request.check_only:
        return
    for keys_file in dotenvx_key_files(env_config):
        if keys_file not in context.state.keys_files:
            context.state.keys_files.append(keys_file)


def _lock_partial_environment(env_config: Any, context: _LockPartialContext) -> None:
    if env_config.secrets_only:
        _lock_secrets_only_environment(env_config, context)
        return
    _note_partial_keys_files(env_config, context)
    secret_file = Path(env_config.secret_file)
    encryption_state = _lock_partial_secret(env_config, secret_file, context)
    _delete_lock_combined(Path(env_config.combined_file), encryption_state, context)


def _process_lock_partial_encryption(
    request: LockRequest,
    state: _LockState,
    partial: _LockPartialState,
    runtime: LockRuntime,
) -> None:
    from envdrift.config import (
        ConfigLoadError,
        ConfigNotFoundError,
        ConfigValidationError,
        checked_partial_environments,
        load_config,
        partial_encryption_enabled,
    )

    if not request.all_files:
        return
    step = "Step 3" if request.verify_vault else "Step 2"
    console.print()
    console.print(f"[bold cyan]{step}:[/bold cyan] Processing partial encryption files...")
    console.print()
    config_path = runtime.find_config_path(request.config_file)
    if not config_path:
        return
    try:
        config = load_config(config_path)
        # A quoted boolean (enabled = "false", secrets_only = "false") is refused
        # where it is read, before any environment is processed (#945).
        if not partial_encryption_enabled(config.partial_encryption):
            console.print("  [dim]Partial encryption not enabled in config[/dim]")
            return
        environments = checked_partial_environments(config.partial_encryption)
        context = _LockPartialContext(
            request=request,
            state=state,
            partial=partial,
            runtime=runtime,
        )
        for env_config in environments:
            _lock_partial_environment(env_config, context)
    except ConfigNotFoundError:
        print_warning("Could not find partial encryption config")
    except (ConfigLoadError, ConfigValidationError, OSError, AttributeError, KeyError) as exc:
        print_warning(f"Partial encryption step failed: {exc}")
        state.errors.append(f"partial encryption step failed: {exc}")
        state.error_count += 1

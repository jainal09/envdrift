"""Vault-key verification phase for the high-level sync lock command."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer

from envdrift.output.rich import console, print_error
from envdrift.utils.text import styled_text
from envdrift.vault.base import SecretNotFoundError, VaultError

from .sync_helpers import SyncCommandContext, _new_sync_engine

if TYPE_CHECKING:
    from envdrift.sync.config import ServiceMapping

    from .sync_lock_helpers import LockRequest, LockRuntime, _LockState


# One mapping: its secret, folder and environment, as the sync engine reports them.
EphemeralKeyId = tuple[str, Path, str | None]


def ephemeral_key_id(
    secret_name: str, folder_path: Path, environment: str | None
) -> EphemeralKeyId:
    """The id the vault key of an ephemeral mapping is kept under, for the encrypt step."""
    return (secret_name, folder_path, environment)


@dataclass(frozen=True)
class _LocalLockKey:
    mapping: ServiceMapping
    value: str
    environment: str
    # Every value the keys file holds under the key name: dotenvx loads all of
    # them, so each must be the vault key (#938).
    values: tuple[str, ...] = ()


def _sync_lock_keys(
    request: LockRequest, context: SyncCommandContext, state: _LockState
) -> dict[EphemeralKeyId, str]:
    """Sync the keys from the vault; return the vault key of each ephemeral mapping.

    An ephemeral mapping's key is fetched but never written to disk, so the encrypt
    step must use it from memory: without it dotenvx found no key and created one
    the vault does not hold (#966).
    """
    from envdrift.output.rich import print_service_sync_status, print_sync_result
    from envdrift.sync.config import SyncConfigError

    engine = _new_sync_engine(
        context,
        request.force,
        verify_only=request.check_only,
        verify_skipped_secrets=True,
    )
    before = _keys_file_contents(context)
    try:
        sync_result = engine.sync_all()
    except (VaultError, SyncConfigError, SecretNotFoundError) as exc:
        print_error(f"Key sync failed: {exc}")
        raise typer.Exit(code=1) from None
    finally:
        _note_changed_keys_files(before, state)
    _note_synced_keys_files(sync_result, context, state)
    for service_result in sync_result.services:
        print_service_sync_status(service_result)
    print_sync_result(sync_result)
    if sync_result.has_errors:
        if request.check_only:
            print_error(
                "Key verification failed. Run 'envdrift lock --sync-keys' to sync keys "
                "from vault, or publish local keys with 'envdrift vault-push'."
            )
        else:
            print_error(
                "Cannot proceed with encryption due to key sync errors. "
                "Nothing was encrypted. Fix the vault secrets (or publish "
                "local keys with 'envdrift vault-push') and rerun."
            )
        raise typer.Exit(code=1)
    _stop_on_declined_update(sync_result)
    return _ephemeral_vault_keys(sync_result)


def _note_synced_keys_files(
    sync_result: Any, context: SyncCommandContext, state: _LockState
) -> None:
    """Keep each keys file the sync wrote a vault key to, to make git ignore it after.

    lock kept only the keys files of the env files it went on to lock, so one the sync
    wrote stayed for `git add .` to stage when lock stopped first (a declined update, a
    key that failed to sync) or skipped the mapping's file (#1091).
    """
    from envdrift.sync.result import SyncAction

    name = context.sync_config.env_keys_filename or ".env.keys"
    for row in sync_result.services:
        if row.action not in (SyncAction.CREATED, SyncAction.UPDATED):
            continue
        keys_file = row.folder_path / name
        if keys_file not in state.keys_files:
            state.keys_files.append(keys_file)


def _keys_file_contents(context: SyncCommandContext) -> dict[Path, bytes | str | None]:
    """What each mapping's keys file holds before the key sync (``_file_state``), by path."""
    name = context.sync_config.env_keys_filename or ".env.keys"
    paths = dict.fromkeys(mapping.folder_path / name for mapping in context.sync_config.mappings)
    return {path: _file_state(path) for path in paths}


def _note_changed_keys_files(before: dict[Path, bytes | str | None], state: _LockState) -> None:
    """Keep each keys file the sync created or changed, whether or not it finished.

    ``_note_synced_keys_files`` reads them from the result the sync returns, which a sync
    that stops early, at a Ctrl-C while the vault answers, never does: the keys files it
    had written were left for ``git add .`` to stage (CodeRabbit, PR #1107). One whose
    content is the same as before is not the sync's, and gets no ``.gitignore`` entry.
    """
    for path, content in before.items():
        if _file_state(path) != content and path not in state.keys_files:
            state.keys_files.append(path)


def _file_state(path: Path) -> bytes | str | None:
    """The bytes of the file ``path``; None when there is none, why when it cannot be read."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"unreadable: {exc}"


def _ephemeral_vault_keys(sync_result: Any) -> dict[EphemeralKeyId, str]:
    """The fetched vault key of each ephemeral row, by its mapping."""
    from envdrift.sync.result import SyncAction

    return {
        ephemeral_key_id(row.secret_name, row.folder_path, row.environment): row.vault_key_value
        for row in sync_result.services
        if row.action == SyncAction.EPHEMERAL and row.vault_key_value
    }


def _stop_on_declined_update(sync_result: Any) -> None:
    """Fail before encrypting when a vault key update was declined at the prompt.

    A declined update keeps a local key that is not the vault's, and lock used to
    encrypt with it, exit 0 (#959). ``--sync-keys`` implies ``--verify-vault``, under
    which that mismatch fails before anything is encrypted, so it fails the same way.
    """
    declined = [row for row in sync_result.services if row.update_declined]
    if not declined:
        return
    names = ", ".join(f"{row.folder_path} ({row.secret_name})" for row in declined)
    print_error(
        f"The vault key update was declined for {names}: the local key differs from "
        "the vault key, so nothing was encrypted. Rerun 'envdrift lock --sync-keys' "
        "and accept the update, or publish the local key with 'envdrift vault-push' "
        "if it is the key your team should use."
    )
    raise typer.Exit(code=1)


def _read_local_lock_key(
    mapping: ServiceMapping, context: SyncCommandContext, state: _LockState
) -> _LocalLockKey | None:
    from envdrift.sync.operations import EnvKeysFile

    environment = mapping.effective_environment
    keys_file = mapping.folder_path / (context.sync_config.env_keys_filename or ".env.keys")
    key_name = f"DOTENV_PRIVATE_KEY_{environment.upper()}"
    if not keys_file.exists():
        console.print(
            styled_text(
                "  [red]✗[/red] {} [red]- cannot verify: {} not found[/red]",
                mapping.folder_path,
                keys_file.name,
            )
        )
        state.errors.append(
            f"{mapping.folder_path}: cannot verify - {keys_file.name} missing "
            f"(run 'envdrift lock --sync-keys' to fetch keys from vault)"
        )
        state.verification_issues += 1
        return None
    try:
        values = EnvKeysFile(keys_file).read_values(key_name)
    except (OSError, ValueError) as exc:
        console.print(
            styled_text(
                "  [red]✗[/red] {} [red]- cannot verify: cannot read {}: {}[/red]",
                mapping.folder_path,
                keys_file.name,
                exc,
            )
        )
        state.errors.append(
            f"{mapping.folder_path}: cannot verify - cannot read {keys_file}: {exc}"
        )
        state.verification_issues += 1
        return None
    if any(values):
        # Every value is compared below, an empty first line included: dotenvx
        # loads them all, so a later value must not hide behind "not found".
        first = next(value for value in values if value)
        return _LocalLockKey(
            mapping=mapping, value=first, environment=environment, values=tuple(values)
        )
    console.print(
        styled_text(
            "  [red]✗[/red] {} [red]- cannot verify: {} not found in {}[/red]",
            mapping.folder_path,
            key_name,
            keys_file.name,
        )
    )
    state.errors.append(
        f"{mapping.folder_path}: cannot verify - {key_name} missing from "
        f"{keys_file.name} (run 'envdrift lock --sync-keys' to fetch it)"
    )
    state.verification_issues += 1
    return None


def _compare_lock_vault_key(
    local: _LocalLockKey,
    context: SyncCommandContext,
    state: _LockState,
) -> None:
    from envdrift.vault.keymaterial import KeyMaterialError, extract_key_material

    try:
        context.vault_client.ensure_authenticated()
        secret = context.vault_client.get_secret(local.mapping.secret_name)
        if not _vault_secret_has_value(secret):
            _record_unavailable_vault_secret(local, "is empty", state)
            return
        vault_key, vault_suffix = extract_key_material(secret, local.environment)
        if all(
            _vault_key_matches(value, vault_key, vault_suffix, local.environment)
            for value in _held_keys(local)
        ):
            console.print(
                styled_text(
                    "  [green]✓[/green] {} [dim]- keys match vault[/dim]", local.mapping.folder_path
                )
            )
            return
        _record_lock_key_mismatch(local, state)
    except SecretNotFoundError:
        _record_unavailable_vault_secret(local, "not found", state)
    except KeyMaterialError as exc:
        _record_unusable_vault_key(local, exc, state)
    except VaultError as exc:
        _record_vault_access_error(local, exc, state)


def _record_unavailable_vault_secret(local: _LocalLockKey, reason: str, state: _LockState) -> None:
    console.print(
        styled_text(
            "  [red]✗[/red] {} [red]- cannot verify: vault secret '{}' {}[/red]",
            local.mapping.folder_path,
            local.mapping.secret_name,
            reason,
        )
    )
    state.errors.append(
        f"{local.mapping.folder_path}: cannot verify - vault secret "
        f"'{local.mapping.secret_name}' {reason} (push the key with 'envdrift vault-push')"
    )
    state.verification_issues += 1


def _held_keys(local: _LocalLockKey) -> list[str]:
    """Every key the keys file holds for ``local``, key rings (``a,b``) split as dotenvx does."""
    from envdrift.integrations.dotenvx_keys import private_key_candidates

    return private_key_candidates(list(local.values or (local.value,)))


def _record_lock_key_mismatch(local: _LocalLockKey, state: _LockState) -> None:
    detail = ""
    distinct = len(set(_held_keys(local)))
    if distinct > 1:
        # The first line can match the vault while a second, different key is
        # what dotenvx encrypted with (#938): name it instead of "differs".
        detail = f" (the keys file holds {distinct} different values for this key)"
    console.print(
        styled_text(
            "  [red]✗[/red] {} [red]- KEY MISMATCH: local key differs from vault!{}[/red]",
            local.mapping.folder_path,
            detail,
        )
    )
    state.errors.append(
        f"{local.mapping.folder_path}: local key does not match vault{detail} "
        f"(run 'envdrift lock --sync-keys' to fix)"
    )
    state.verification_issues += 1


def _record_unusable_vault_key(local: _LocalLockKey, error: Exception, state: _LockState) -> None:
    console.print(
        styled_text(
            "  [red]✗[/red] {} [red]- KEY UNUSABLE: {}[/red]", local.mapping.folder_path, error
        )
    )
    state.errors.append(f"{local.mapping.folder_path}: vault key material unusable - {error}")
    state.verification_issues += 1
    state.unusable_keys += 1


def _record_vault_access_error(local: _LocalLockKey, error: Exception, state: _LockState) -> None:
    console.print(
        styled_text(
            "  [red]![/red] {} [red]- error: vault access failed: {}[/red]",
            local.mapping.folder_path,
            error,
        )
    )
    state.errors.append(f"{local.mapping.folder_path}: vault error - {error}")
    state.verification_issues += 1


def _vault_secret_has_value(secret: Any) -> bool:
    return bool(secret and secret.value)


def _vault_key_matches(
    local_key: str, vault_key: str, vault_suffix: str | None, environment: str
) -> bool:
    if vault_suffix is not None and vault_suffix.upper() != environment.upper():
        return False
    return local_key == vault_key


def _verify_lock_keys(context: SyncCommandContext, state: _LockState, runtime: LockRuntime) -> None:
    for mapping in context.mappings:
        local = _read_local_lock_key(mapping, context, state)
        if local is not None:
            _compare_lock_vault_key(local, context, state)
    console.print()
    if state.verification_issues:
        print_error(
            runtime.verify_summary(
                state.verification_issues - state.unusable_keys, state.unusable_keys
            )
        )
        raise typer.Exit(code=1)


def _verify_or_sync_lock_keys(
    request: LockRequest,
    context: SyncCommandContext,
    state: _LockState,
    runtime: LockRuntime,
) -> None:
    if not request.verify_vault:
        return
    console.print("[bold cyan]Step 1:[/bold cyan] Verifying keys with vault...")
    console.print()
    if request.sync_keys:
        state.ephemeral_keys = _sync_lock_keys(request, context, state)
    else:
        _verify_lock_keys(context, state, runtime)

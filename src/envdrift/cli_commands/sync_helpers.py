"""Execution workflows for the high-level sync CLI commands."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.panel import Panel
from rich.text import Text

from envdrift.env_files import resolve_mapping_env_file
from envdrift.output.rich import console, print_error, print_success, print_warning
from envdrift.utils.text import styled_text
from envdrift.vault.base import SecretNotFoundError, VaultError

from .sync_config_helpers import require_profile_mappings

if TYPE_CHECKING:
    from envdrift.encryption import EncryptionProvider
    from envdrift.sync.config import ServiceMapping, SyncConfig


@dataclass(frozen=True)
class PullRequest:
    """User-selected options for ``envdrift pull``."""

    config_file: Path | None
    provider: str | None
    vault_url: str | None
    region: str | None
    project_id: str | None
    force: bool
    profile: str | None
    skip_sync: bool
    merge: bool


@dataclass(frozen=True)
class PullRuntime:
    """Patchable sync-module seams used by the pull workflow."""

    load_sync: Callable[..., tuple[SyncConfig, Any, str, str | None, str | None, str | None]]
    run_tasks: Callable[..., Any]
    normalize_metadata: Callable[..., None]
    load_partial_paths: Callable[[Path | None], tuple[set[Path], set[Path], set[Path]]]
    maybe_activate_profile: Callable[[ServiceMapping, Path, str | None], str]
    find_config_path: Callable[[Path | None], Path | None]
    write_merged_file: Callable[[Path, Path, Path], None]


@dataclass(frozen=True)
class SyncCommandContext:
    """Configuration shared by the phases of one sync command."""

    sync_config: SyncConfig
    vault_client: Any
    effective_provider: str
    mappings: list[ServiceMapping]
    filtered_config: SyncConfig


@dataclass(frozen=True)
class _EncryptionRuntime:
    backend: Any
    provider: EncryptionProvider
    config: Any


@dataclass(frozen=True)
class _DecryptTask:
    mapping: ServiceMapping
    env_file: Path
    ephemeral_key: str | None = None
    ephemeral_key_name: str | None = None
    # The file's bytes before pull rewrote its dotenvx header, put back if its decrypt fails
    original: bytes | None = None
    # The mapping's keys file ([vault.sync] env_keys_filename), handed to
    # dotenvx so pull decrypts with the file sync wrote (#943).
    keys_file: Path | None = None


@dataclass
class _PullDecryptState:
    tasks: list[_DecryptTask] = field(default_factory=list)
    decrypted: int = 0
    skipped: int = 0
    errors: int = 0
    activated: int = 0
    activation_errors: int = 0


@dataclass(frozen=True)
class _PullDecryptContext:
    request: PullRequest
    command: SyncCommandContext
    encryption: _EncryptionRuntime
    partial_clear: set[Path]
    partial_combined: set[Path]
    ephemeral_keys: dict[Path, tuple[str, str]]
    state: _PullDecryptState
    runtime: PullRuntime


@dataclass
class _PullPartialState:
    decrypted: int = 0
    merged: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    # Skip-worktree protection of the secret files this pull decrypted (#999).
    protected: int = 0
    unprotected: list[Path] = field(default_factory=list)


def _load_command_context(request: Any, runtime: Any) -> SyncCommandContext:
    from envdrift.integrations.hook_check import ensure_git_hook_setup
    from envdrift.sync.config import SyncConfig as SyncConfigClass

    sync_config, vault_client, effective_provider, _, _, _ = runtime.load_sync(
        config_file=request.config_file,
        provider=request.provider,
        vault_url=request.vault_url,
        region=request.region,
        project_id=request.project_id,
    )
    if getattr(request, "check_only", False):
        # lock --check changes nothing, git hooks included: it wrote the pre-commit config
        # (#942). It reports a missing hook, and its exit code stays the files' verdict.
        report_hook_problems(request.config_file, "lock", "--check")
    else:
        _raise_hook_errors(ensure_git_hook_setup(config_file=request.config_file))

    mappings = require_profile_mappings(sync_config, request.profile)
    filtered_config = SyncConfigClass(
        mappings=mappings,
        default_vault_name=sync_config.default_vault_name,
        env_keys_filename=sync_config.env_keys_filename,
        max_workers=sync_config.max_workers,
        ephemeral_keys=sync_config.ephemeral_keys,
    )
    return SyncCommandContext(
        sync_config=sync_config,
        vault_client=vault_client,
        effective_provider=effective_provider,
        mappings=mappings,
        filtered_config=filtered_config,
    )


def _raise_hook_errors(errors: list[str]) -> None:
    for error in errors:
        print_error(error)
    if errors:
        raise typer.Exit(code=1)


def report_hook_problems(config_file: Path | None, command: str, flag: str) -> None:
    """Report the git hook problems of ``envdrift <command> <flag>``, a check (#942).

    The check sets no hook up. A wrong ``[git_hook_check]`` setting fails it, exit 1, as it
    fails ``envdrift <command>``: it is wrong in every checkout. A problem with a hook is a
    warning that names the run that sets hooks up: the exit code is the verdict on what the
    check checks, and a CI clone has no local hooks. That run can fail on the problem too (a
    hook that is not a shell script, a folder that is not a git checkout), and says why.
    """
    from envdrift.integrations.hook_check import check_git_hook_config, check_git_hook_setup

    _raise_hook_errors(check_git_hook_config(config_file=config_file))
    for problem in check_git_hook_setup(config_file=config_file):
        print_warning(
            f"{problem.rstrip('.')}. `envdrift {command} {flag}` does not set up git hooks: "
            f"`envdrift {command}` does, or says why it cannot."
        )


def _new_sync_engine(
    context: SyncCommandContext,
    force: bool,
    *,
    verify_only: bool = False,
    verify_skipped_secrets: bool = False,
):
    from envdrift.sync.engine import SyncEngine, SyncMode

    def progress_callback(msg: str) -> None:
        # Progress text embeds user-controlled names (folders, secrets):
        # print it as Text so brackets render as they are instead of being
        # parsed as Rich markup, or raising MarkupError on a closing tag.
        console.print(Text(msg, style="dim"))

    def prompt_callback(msg: str) -> bool:
        if force:
            return True
        # Text, not a markup string: Console.input parses a str prompt as markup
        # and emoji codes whatever the console's defaults, and the message names
        # the secret (``kv/app[legacy]/key`` lost its bracketed segment).
        response = console.input(Text(f"{msg} (y/N): ")).strip().lower()
        return response in ("y", "yes")

    return SyncEngine(
        config=context.filtered_config,
        vault_client=context.vault_client,
        mode=SyncMode(
            verify_only=verify_only,
            force_update=force,
            verify_skipped_secrets=verify_skipped_secrets,
        ),
        prompt_callback=prompt_callback,
        progress_callback=progress_callback,
    )


def _print_pull_header(request: PullRequest, context: SyncCommandContext) -> None:
    console.print()
    profile_info = f" (profile: {request.profile})" if request.profile else ""
    action = (
        "Decrypting env files" if request.skip_sync else "Syncing keys and decrypting env files"
    )
    console.print(styled_text("[bold]Pull[/bold] - {}{}", action, profile_info))
    console.print(
        f"[dim]Provider: {context.effective_provider} | Services: {len(context.mappings)}[/dim]"
    )
    console.print()


def _ephemeral_keys_from_sync_result(sync_result: Any, mappings: list[ServiceMapping]):
    mappings_by_folder: dict[Path, ServiceMapping] = {}
    for mapping in mappings:
        mappings_by_folder.setdefault(mapping.folder_path.resolve(), mapping)

    ephemeral_keys: dict[Path, tuple[str, str]] = {}
    for service_result in sync_result.services:
        ephemeral_key = _ephemeral_key_from_service_result(service_result, mappings_by_folder)
        if ephemeral_key is not None:
            folder, key = ephemeral_key
            ephemeral_keys[folder] = key
    return ephemeral_keys


def _ephemeral_key_from_service_result(
    service_result: Any, mappings_by_folder: dict[Path, ServiceMapping]
) -> tuple[Path, tuple[str, str]] | None:
    from envdrift.sync.result import SyncAction

    action = getattr(service_result, "action", None)
    key_value = getattr(service_result, "vault_key_value", None)
    if action != SyncAction.EPHEMERAL or not key_value:
        return None
    folder = service_result.folder_path.resolve()
    matched = mappings_by_folder.get(folder)
    environment = matched.effective_environment if matched else service_result.folder_path.name
    return folder, (f"DOTENV_PRIVATE_KEY_{environment.upper()}", key_value)


def keys_file_states(config: SyncConfig) -> dict[Path, bytes | str | None]:
    """What each mapping's keys file holds before a key sync (``file_state``), by path."""
    name = config.env_keys_filename or ".env.keys"
    paths = dict.fromkeys(mapping.folder_path / name for mapping in config.mappings)
    return {path: file_state(path) for path in paths}


def file_state(path: Path) -> bytes | str | None:
    """The bytes of the file ``path``; None when there is none, why when it cannot be read."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"unreadable: {exc}"


def written_keys_files(before: dict[Path, bytes | str | None]) -> list[Path]:
    """The keys files of ``before`` (``keys_file_states``) that the key sync created or changed.

    Read from the files, not from the result the sync returns, which a sync that stops early,
    at a Ctrl-C while the vault answers, never does. One whose content is the same as before
    is not the sync's.
    """
    return [path for path, content in before.items() if file_state(path) != content]


def protect_written_keys_files(before: dict[Path, bytes | str | None]) -> bool:
    """Make git ignore each keys file a key sync wrote; False when git would still stage one.

    ``sync`` and ``pull`` write the vault key to the mapping's keys file, and nothing made
    git ignore it: the command said it succeeded, and the next `git add -A` staged the
    private key (#1096). This is encrypt's check (``protect_keys_file``), as lock runs it
    (#1091): an entry goes in .gitignore, and a file git still does not ignore (it tracks it,
    or a ``!`` rule re-includes it) is an error, printed here, that names the file and the
    fix. ``before`` is what the keys files held before the sync (``keys_file_states``).
    """
    from envdrift.cli_commands.encryption import protect_keys_file, unwritable_gitignore_message

    protected = True
    for keys_file in written_keys_files(before):
        try:
            problem = protect_keys_file(keys_file)
        except (OSError, UnicodeError) as exc:
            problem = unwritable_gitignore_message(keys_file, exc)
        if problem is not None:
            print_error(problem)
            protected = False
    return protected


def _run_pull_sync(engine: Any) -> Any:
    """Sync the keys from the vault, and print each mapping's row and the summary."""
    from envdrift.output.rich import print_service_sync_status, print_sync_result
    from envdrift.sync.config import SyncConfigError

    try:
        sync_result = engine.sync_all()
    except (VaultError, SyncConfigError, SecretNotFoundError) as exc:
        print_error(f"Sync failed: {exc}")
        raise typer.Exit(code=1) from None

    for service_result in sync_result.services:
        print_service_sync_status(service_result)
    print_sync_result(sync_result)
    return sync_result


def _sync_pull_keys(
    request: PullRequest, context: SyncCommandContext, engine: Any
) -> dict[Path, tuple[str, str]]:
    if request.skip_sync:
        console.print("[dim]Step 1: Skipped (--skip-sync)[/dim]")
        return {}

    console.print("[bold cyan]Step 1:[/bold cyan] Syncing keys from vault...")
    console.print()
    before = keys_file_states(context.filtered_config)
    try:
        sync_result = _run_pull_sync(engine)
    finally:
        # Even when the sync failed or was stopped part way: a keys file it wrote holds a
        # private key that `git add -A` would stage (#1096).
        protected = protect_written_keys_files(before)
    if not protected:
        print_error("Setup incomplete: git would stage a private key, so nothing was decrypted")
        raise typer.Exit(code=1)
    if sync_result.has_errors:
        print_error("Setup incomplete due to sync errors")
        raise typer.Exit(code=1)
    return _ephemeral_keys_from_sync_result(sync_result, context.mappings)


def _load_encryption_runtime(config_file: Path | None) -> _EncryptionRuntime:
    from envdrift.cli_commands import encryption_helpers
    from envdrift.config import ConfigLoadError, ConfigNotFoundError

    try:
        backend, provider, config = encryption_helpers.resolve_encryption_backend(config_file)
        if not backend.is_installed():
            print_error(f"{backend.name} is not installed")
            # Literal: the instructions quote TOML such as `[encryption.sops]`.
            console.print(Text(backend.install_instructions()))
            raise typer.Exit(code=1)
    except (ConfigNotFoundError, ConfigLoadError) as exc:
        print_error(str(exc))
        raise typer.Exit(code=1) from None
    except ValueError as exc:
        print_error(f"Unsupported encryption backend: {exc}")
        raise typer.Exit(code=1) from None
    return _EncryptionRuntime(backend=backend, provider=provider, config=config)


def _resolve_pull_mapping_file(
    mapping: ServiceMapping, context: _PullDecryptContext
) -> tuple[Path, str] | None:
    try:
        detection = resolve_mapping_env_file(mapping)
    except ValueError as exc:
        console.print(
            styled_text(
                "  [red]![/red] {} [red]- invalid env_file: {}[/red]", mapping.folder_path, exc
            )
        )
        context.state.errors += 1
        return None

    environment = detection.environment or mapping.effective_environment
    env_file = detection.path or mapping.folder_path / f".env.{environment}"
    if detection.status == "found" and detection.path is not None:
        return env_file, environment
    _record_missing_pull_mapping(mapping, env_file, detection.status, context.state)
    return None


def _record_missing_pull_mapping(
    mapping: ServiceMapping, env_file: Path, status: str, state: _PullDecryptState
) -> None:
    if status == "folder_not_found":
        console.print(
            styled_text(
                "  [red]![/red] {} [red]- error: folder does not exist or is not a directory "
                "(check folder_path in your sync config)[/red]",
                mapping.folder_path,
            )
        )
        state.errors += 1
    elif status == "multiple_found":
        console.print(
            styled_text(
                "  [yellow]?[/yellow] {} "
                "[yellow]- skipped (multiple .env.* files, specify environment)[/yellow]",
                mapping.folder_path,
            )
        )
        state.skipped += 1
    else:
        console.print(styled_text("  [dim]=[/dim] {} [dim]- skipped (not found)[/dim]", env_file))
        state.skipped += 1


def _skip_pull_partial_file(env_file: Path, context: _PullDecryptContext) -> bool:
    resolved = env_file.resolve()
    if resolved in context.partial_combined:
        console.print(
            styled_text(
                "  [dim]=[/dim] {} [dim]- skipped (partial encryption combined file)[/dim]",
                env_file,
            )
        )
        return True
    if resolved in context.partial_clear:
        console.print(
            styled_text(
                "  [dim]=[/dim] {} [dim]- skipped (partial encryption clear file)[/dim]", env_file
            )
        )
        return True
    return False


def _record_activation(
    mapping: ServiceMapping,
    env_file: Path,
    context: _PullDecryptContext,
) -> None:
    outcome = context.runtime.maybe_activate_profile(mapping, env_file, context.request.profile)
    if outcome == "activated":
        context.state.activated += 1
    elif outcome == "error":
        context.state.activation_errors += 1


def _should_queue_decryption(
    mapping: ServiceMapping,
    env_file: Path,
    environment: str,
    context: _PullDecryptContext,
) -> bool:
    from envdrift.cli_commands import encryption_helpers

    content = _read_pull_encrypted_file(mapping, env_file, environment, context)
    if content is None:
        return False

    if encryption_helpers.should_attempt_decryption(
        context.encryption.provider, context.encryption.backend, content
    ):
        return True

    if _record_pull_provider_mismatch(env_file, context):
        return False

    console.print(styled_text("  [dim]=[/dim] {} [dim]- skipped (not encrypted)[/dim]", env_file))
    context.state.skipped += 1
    _record_activation(mapping, env_file, context)
    return False


def _pull_keys_file(mapping: ServiceMapping, context: SyncCommandContext) -> Path:
    """The mapping's keys file: ``[vault.sync] env_keys_filename`` in its folder."""
    return mapping.folder_path / (context.sync_config.env_keys_filename or ".env.keys")


def _read_pull_encrypted_file(
    mapping: ServiceMapping,
    env_file: Path,
    environment: str,
    context: _PullDecryptContext,
) -> str | None:
    from envdrift.integrations.dotenvx import DotenvxError

    keys_file = _pull_keys_file(mapping, context.command)
    try:
        context.runtime.normalize_metadata(
            env_file, keys_file, environment, context.encryption.provider
        )
        return env_file.read_text(encoding="utf-8")
    except DotenvxError as exc:
        # The keys file holds two different keys for this file; nothing was
        # written and nothing is decrypted until one of them is removed.
        console.print(
            styled_text("  [red]![/red] {} [red]- not decrypted: {}[/red]", env_file, exc)
        )
        context.state.errors += 1
        return None
    except (OSError, ValueError) as exc:
        console.print(
            styled_text("  [red]![/red] {} [red]- error reading file: {}[/red]", env_file, exc)
        )
        context.state.errors += 1
        return None


def _record_pull_provider_mismatch(env_file: Path, context: _PullDecryptContext) -> bool:
    from envdrift.encryption import EncryptionProvider, detect_encryption_provider

    detected = detect_encryption_provider(env_file)
    if not detected or detected == context.encryption.provider:
        return False
    if (
        detected == EncryptionProvider.DOTENVX
        and context.encryption.provider != EncryptionProvider.DOTENVX
    ):
        console.print(
            styled_text(
                "  [red]![/red] {} [red]- encrypted with dotenvx, but config uses {}[/red]",
                env_file,
                context.encryption.provider.value,
            )
        )
        context.state.errors += 1
        return True
    console.print(
        styled_text(
            "  [dim]=[/dim] {} [dim]- skipped (encrypted with {}, config uses {})[/dim]",
            env_file,
            detected.value,
            context.encryption.provider.value,
        )
    )
    context.state.skipped += 1
    return True


def _queue_pull_mapping(mapping: ServiceMapping, context: _PullDecryptContext) -> None:
    from envdrift.encryption import EncryptionProvider

    resolved = _resolve_pull_mapping_file(mapping, context)
    if resolved is None:
        return
    env_file, environment = resolved
    if _skip_pull_partial_file(env_file, context):
        context.state.skipped += 1
        return
    # Read before the check below rewrites the header to the mapping's environment, so a
    # failed decrypt leaves the file as it was, not with that header (#962)
    try:
        original: bytes | None = env_file.read_bytes()
    except OSError:
        original = None  # the check below reports the file it cannot read
    if not _should_queue_decryption(mapping, env_file, environment, context):
        return
    key_name, key_value = context.ephemeral_keys.get(mapping.folder_path.resolve(), (None, None))
    keys_file = None
    if context.encryption.provider == EncryptionProvider.DOTENVX:
        keys_file = _pull_keys_file(mapping, context.command)
    context.state.tasks.append(
        _DecryptTask(
            mapping=mapping,
            env_file=env_file,
            ephemeral_key=key_value,
            ephemeral_key_name=key_name,
            original=original,
            keys_file=keys_file,
        )
    )


def _decrypt_one(task: _DecryptTask, backend: Any):
    from envdrift.encryption import EncryptionBackendError, EncryptionNotFoundError

    try:
        env_override = None
        if task.ephemeral_key and task.ephemeral_key_name:
            env_override = dict(os.environ)
            env_override[task.ephemeral_key_name] = task.ephemeral_key
        # dotenvx gets the mapping's keys file; SOPS gets only its own options.
        kwargs: dict[str, Any] = {"env": env_override}
        if task.keys_file is not None:
            kwargs["keys_file"] = task.keys_file.resolve()
        return task, backend.decrypt(task.env_file.resolve(), **kwargs), None
    except (EncryptionNotFoundError, EncryptionBackendError) as exc:
        return task, None, exc


def _run_pull_decrypt_tasks(context: _PullDecryptContext) -> None:
    from envdrift.utils import normalize_max_workers

    worker = lambda task: _decrypt_one(task, context.encryption.backend)  # noqa: E731
    max_workers = normalize_max_workers(context.command.sync_config.max_workers)
    results = context.runtime.run_tasks(context.state.tasks, worker, max_workers)
    for task, result, error in results:
        _record_pull_decrypt_result(task, result, error, context)


def _put_back_original(task: _DecryptTask) -> str:
    """Write back the bytes the file had before pull rewrote its header; say if that failed.

    The bytes go back whole or not at all (a temp file renamed over the file a write to
    ``env_file`` lands in, so a symlink stays a symlink): written in place, a write that
    failed part way left the file cut short.
    """
    from envdrift.sync.operations import atomic_write

    if task.original is None:
        return ""
    try:
        if task.env_file.read_bytes() != task.original:
            atomic_write(task.env_file.resolve(), task.original)
    except OSError as exc:
        return f" envdrift could not put back its dotenvx header: {exc}"
    return ""


def _pull_decrypt_failure(result: Any, error: Any) -> str | None:
    """Why one file's pull decrypt failed, or None when it succeeded."""
    if error is not None:
        return str(error)
    if result is None:
        return "unknown error"
    if result.success:
        return None
    return str(result.message)


def _record_pull_decrypt_result(
    task: _DecryptTask, result: Any, error: Any, context: _PullDecryptContext
) -> None:
    failure = _pull_decrypt_failure(result, error)
    if failure is not None:
        reason = f"{failure}{_put_back_original(task)}"
        console.print(
            styled_text("  [red]![/red] {} [red]- error: {}[/red]", task.env_file, reason)
        )
        context.state.errors += 1
        return
    console.print(styled_text("  [green]+[/green] {} [dim]- decrypted[/dim]", task.env_file))
    context.state.decrypted += 1
    _record_activation(task.mapping, task.env_file, context)


def _print_pull_decrypt_summary(state: _PullDecryptState) -> None:
    lines = _pull_decrypt_summary_lines(state)
    console.print()
    console.print(Panel("\n".join(lines), title="Decrypt Summary", expand=False))
    _raise_pull_decrypt_errors(state)


def _pull_decrypt_summary_lines(state: _PullDecryptState) -> list[str]:
    lines = [
        f"Decrypted: {state.decrypted}",
        f"Skipped: {state.skipped}",
        f"Errors: {state.errors}",
    ]
    if state.activated > 0:
        lines.append(f"Activated: {state.activated}")
    if state.activation_errors > 0:
        lines.append(f"Activation errors: {state.activation_errors}")
    return lines


def _raise_pull_decrypt_errors(state: _PullDecryptState) -> None:
    if state.errors > 0:
        print_warning("Some files could not be decrypted")
    if state.activation_errors > 0:
        print_warning("Some profile files could not be activated")
    if state.errors > 0 or state.activation_errors > 0:
        raise typer.Exit(code=1)


def _decrypt_pull_files(
    request: PullRequest,
    context: SyncCommandContext,
    ephemeral_keys: dict[Path, tuple[str, str]],
    runtime: PullRuntime,
) -> None:
    console.print()
    console.print("[bold cyan]Step 2:[/bold cyan] Decrypting environment files...")
    console.print()
    encryption = _load_encryption_runtime(request.config_file)
    partial_clear, _, partial_combined = runtime.load_partial_paths(request.config_file)
    state = _PullDecryptState()
    decrypt_context = _PullDecryptContext(
        request=request,
        command=context,
        encryption=encryption,
        partial_clear=partial_clear,
        partial_combined=partial_combined,
        ephemeral_keys=ephemeral_keys,
        state=state,
        runtime=runtime,
    )
    for mapping in context.mappings:
        _queue_pull_mapping(mapping, decrypt_context)
    _run_pull_decrypt_tasks(decrypt_context)
    _print_pull_decrypt_summary(state)


def _load_partial_config(config_file: Path | None, runtime: PullRuntime):
    from envdrift.config import ConfigLoadError, ConfigNotFoundError, load_config

    config_path = runtime.find_config_path(config_file)
    if not config_path:
        return None
    try:
        return load_config(config_path)
    except ConfigNotFoundError:
        return None
    except ConfigLoadError as exc:
        print_warning(f"Unable to read config for partial encryption: {exc}")
        return None


def _pull_secrets_only_environment(env_config: Any, state: _PullPartialState) -> None:
    from envdrift.core.partial_encryption import SecretsOnlyPullError, pull_secrets_only

    try:
        result = pull_secrets_only(env_config)
    except Exception as exc:
        # Any failure is this environment's error, as in pull-partial: a
        # traceback dropped the tally and the warning for what was decrypted.
        if isinstance(exc, SecretsOnlyPullError):
            # The files decrypted before the failing one are plaintext on
            # disk: count them in the summary (#948) and warn if unprotected.
            state.decrypted += exc.decrypted
            state.skipped += exc.already_decrypted
            state.protected += exc.protected
            state.unprotected.extend(exc.unprotected)
        console.print(
            styled_text("  [red]![/red] {} [red]- error: {}[/red]", env_config.secrets_dir, exc)
        )
        state.errors.append(f"{env_config.name}: {exc}")
        return
    if result["decrypted"]:
        console.print(
            styled_text(
                "  [green]+[/green] {} [dim]- {} file(s) decrypted[/dim]",
                env_config.secrets_dir,
                result["decrypted"],
            )
        )
        state.decrypted += result["decrypted"]
    else:
        console.print(
            styled_text(
                "  [dim]=[/dim] {} [dim]- skipped (already decrypted)[/dim]", env_config.secrets_dir
            )
        )
    state.skipped += result["already_decrypted"]
    state.protected += result.get("protected", 0)
    state.unprotected.extend(result.get("unprotected", []))


def _merge_pull_environment(
    env_config: Any,
    secret_file: Path,
    state: _PullPartialState,
    runtime: PullRuntime,
) -> None:
    combined_file = Path(env_config.combined_file)
    try:
        runtime.write_merged_file(Path(env_config.clear_file), secret_file, combined_file)
    except (OSError, UnicodeDecodeError) as exc:
        console.print(
            styled_text("  [red]![/red] {} [red]- merge failed: {}[/red]", combined_file, exc)
        )
        state.errors.append(f"{env_config.name}: {exc}")
        return
    console.print(styled_text("  [cyan]→[/cyan] {} [dim]- merged (decrypted)[/dim]", combined_file))
    state.merged += 1


def _pull_combined_environment(
    env_config: Any,
    merge: bool,
    state: _PullPartialState,
    runtime: PullRuntime,
) -> None:
    from envdrift.core.partial_encryption import pull_partial_encryption

    secret_file = Path(env_config.secret_file)
    if not secret_file.exists():
        console.print(
            styled_text("  [dim]=[/dim] {} [dim]- skipped (not found)[/dim]", secret_file)
        )
        state.skipped += 1
        return
    try:
        was_decrypted, protected = pull_partial_encryption(env_config)
    except Exception as exc:  # this environment's error, as in pull-partial
        console.print(styled_text("  [red]![/red] {} [red]- error: {}[/red]", secret_file, exc))
        state.errors.append(f"{env_config.name}: {exc}")
        return
    if was_decrypted:
        console.print(styled_text("  [green]+[/green] {} [dim]- decrypted[/dim]", secret_file))
        state.decrypted += 1
        # The result used to be dropped, so an unprotected plaintext secret
        # file got no warning at all (#999).
        if protected:
            state.protected += 1
        else:
            state.unprotected.append(secret_file)
    else:
        console.print(
            styled_text("  [dim]=[/dim] {} [dim]- skipped (already decrypted)[/dim]", secret_file)
        )
        state.skipped += 1
    if merge:
        _merge_pull_environment(env_config, secret_file, state, runtime)


def _print_partial_pull_summary(state: _PullPartialState, merge: bool) -> None:
    lines = [f"Decrypted: {state.decrypted}", f"Skipped: {state.skipped}"]
    if merge:
        lines.append(f"Merged: {state.merged}")
    if state.errors:
        lines.append(f"Errors: {len(state.errors)}")
    console.print()
    console.print(Panel("\n".join(lines), title="Partial Encryption Summary", expand=False))
    if state.errors:
        print_warning("Some partial encryption files had errors")
        for error in state.errors:
            console.print(Text(f"  • {error}"))
        # Files decrypted before an error are plaintext too.
        _warn_unprotected(state)
        raise typer.Exit(code=1)


def _warn_unprotected(state: _PullPartialState | None) -> None:
    """Give pull-partial's DANGER warning for decrypted files left unprotected (#999).

    Decrypting succeeded, so the exit code stays as it is; the warning names
    each file and why git skip-worktree could not protect it.
    """
    if state is None:
        return
    from envdrift.cli_commands.partial import _print_unprotected_warning

    _print_unprotected_warning(state.decrypted, state.protected, state.unprotected)


def _process_pull_partial_encryption(
    request: PullRequest, runtime: PullRuntime
) -> _PullPartialState | None:
    from envdrift.config import checked_partial_environments, partial_encryption_enabled

    partial_config = _load_partial_config(request.config_file, runtime)
    if not partial_config:
        return None
    try:
        # A quoted boolean (enabled = "false", secrets_only = "false") is refused
        # where it is read, before any environment is processed (#945).
        if not partial_encryption_enabled(partial_config.partial_encryption):
            return None
        environments = checked_partial_environments(partial_config.partial_encryption)
    except ValueError as exc:
        print_error(f"Invalid partial encryption config: {exc}")
        raise typer.Exit(code=1) from None
    console.print()
    console.print("[bold cyan]Step 3:[/bold cyan] Processing partial encryption files...")
    console.print()
    _prepare_pull_partial_merge(environments, request.merge)
    state = _PullPartialState()
    for env_config in environments:
        _pull_partial_environment(env_config, request.merge, state, runtime)
    _print_partial_pull_summary(state, request.merge)
    return state


def _prepare_pull_partial_merge(environments: list[Any], merge: bool) -> None:
    if not merge:
        return
    from envdrift.cli_commands.partial import _ensure_combined_gitignore

    _ensure_combined_gitignore(environments)


def _pull_partial_environment(
    env_config: Any, merge: bool, state: _PullPartialState, runtime: PullRuntime
) -> None:
    if env_config.secrets_only:
        _pull_secrets_only_environment(env_config, state)
        return
    _pull_combined_environment(env_config, merge, state, runtime)


def execute_pull(request: PullRequest, runtime: PullRuntime) -> None:
    """Run the pull workflow while keeping the Typer command as an adapter."""

    context = _load_command_context(request, runtime)
    engine = _new_sync_engine(context, request.force)
    _print_pull_header(request, context)
    ephemeral_keys = _sync_pull_keys(request, context, engine)
    _decrypt_pull_files(request, context, ephemeral_keys, runtime)
    partial_state = _process_pull_partial_encryption(request, runtime)
    console.print()
    print_success("Setup complete! Your environment files are ready to use.")
    # Last, where it is seen: the same warning pull-partial gives (#999).
    _warn_unprotected(partial_state)

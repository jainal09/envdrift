"""Execution workflow for the high-level sync command."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.text import Text

from envdrift.output.rich import console, print_error
from envdrift.utils.text import styled_text
from envdrift.vault.base import SecretNotFoundError, VaultError

from .sync_config_helpers import require_profile_mappings
from .sync_helpers import keys_file_states, protect_written_keys_files

if TYPE_CHECKING:
    from envdrift.sync.config import SyncConfig


@dataclass(frozen=True)
class SyncRequest:
    """User-selected options for one ``envdrift sync`` invocation."""

    config_file: Path | None
    provider: str | None
    vault_url: str | None
    region: str | None
    project_id: str | None
    verify: bool
    force: bool
    profile: str | None
    check_decryption: bool
    validate_schema: bool
    schema: str | None
    service_dir: Path | None
    ci: bool


@dataclass(frozen=True)
class SyncRuntime:
    """Patchable seams used by the sync command workflow."""

    load_sync: Callable[..., tuple[SyncConfig, Any, str, str | None, str | None, str | None]]
    find_binary: Callable[[str], str | None]


@dataclass(frozen=True)
class _SyncContext:
    config: SyncConfig
    vault_client: Any
    provider: str


def _require_decryption_tool(request: SyncRequest, runtime: SyncRuntime) -> None:
    if request.check_decryption and runtime.find_binary("dotenvx") is None:
        print_error("dotenvx is not installed - cannot verify decryption")
        raise typer.Exit(code=1)


def _require_schema(request: SyncRequest) -> None:
    # Without a schema nothing is validated, yet every mapping read "Schema: valid" (#958).
    if request.validate_schema and not request.schema:
        print_error("--validate-schema requires --schema: without a schema nothing is validated")
        raise typer.Exit(code=1)
    # The schema is read only for --validate-schema, so without it nothing was validated
    # and nothing said so: the check the command was handed was quietly skipped (#1088).
    # An empty --schema "" is a schema given too.
    if request.schema is not None and not request.validate_schema:
        print_error(
            "--schema is used only with --validate-schema: add --validate-schema to "
            "validate against it, or drop --schema"
        )
        raise typer.Exit(code=1)


def _raise_hook_errors(config_file: Path | None, *, verify: bool = False) -> None:
    from envdrift.integrations.hook_check import ensure_git_hook_setup

    if verify:
        # --verify modifies nothing, git hooks included: it wrote the pre-commit config
        # (#942). It reports a missing hook, and its exit code stays the drift verdict.
        from .sync_helpers import report_hook_problems

        report_hook_problems(config_file, "sync", "--verify")
        return
    errors = ensure_git_hook_setup(config_file=config_file)
    for error in errors:
        print_error(error)
    if errors:
        raise typer.Exit(code=1)


def _load_sync_context(request: SyncRequest, runtime: SyncRuntime) -> _SyncContext:
    sync_config, vault_client, provider, _, _, _ = runtime.load_sync(
        config_file=request.config_file,
        provider=request.provider,
        vault_url=request.vault_url,
        region=request.region,
        project_id=request.project_id,
    )
    _raise_hook_errors(request.config_file, verify=request.verify)
    mappings = require_profile_mappings(sync_config, request.profile)
    return _SyncContext(
        config=replace(sync_config, mappings=mappings),
        vault_client=vault_client,
        provider=provider,
    )


def _strict_extra(config_file: Path | None) -> bool:
    """``[validation].strict_extra`` from the config sync runs with, as ``validate`` reads it.

    That is the TOML file sync was given, else the one ``validate`` finds. With it false,
    validate skips the check for variables the schema does not declare, and sync's schema
    check failed a file that validate passed. A config that cannot be read keeps the check.
    """
    from envdrift.config import ConfigLoadError, ConfigNotFoundError, find_config, load_config

    is_toml = config_file is not None and config_file.suffix.lower() == ".toml"
    config_path = config_file if is_toml else find_config()
    if config_path is None:
        return True
    try:
        return load_config(config_path).validation.strict_extra
    except (ConfigLoadError, ConfigNotFoundError, OSError, ValueError):
        return True


def _new_sync_engine(request: SyncRequest, context: _SyncContext):
    from envdrift.sync.engine import SyncEngine, SyncMode

    mode = SyncMode(
        verify_only=request.verify,
        force_update=request.force,
        check_decryption=request.check_decryption,
        validate_schema=request.validate_schema,
        schema_path=request.schema,
        service_dir=request.service_dir,
        check_extra=_strict_extra(request.config_file) if request.validate_schema else True,
        # --ci cannot prompt: a key it would ask to update stays stale, an error (#944).
        interactive=not _prompting_disabled(request),
    )

    def progress_callback(message: str) -> None:
        if not request.ci:
            # Progress text embeds user-controlled names (folders, secrets):
            # print it as Text so brackets render as they are instead of being
            # parsed as Rich markup, or raising MarkupError on a closing tag.
            console.print(Text(message, style="dim"))

    def prompt_callback(message: str) -> bool:
        if _prompting_disabled(request):
            return request.force
        # Text, not a markup string: Console.input parses a str prompt as markup
        # and emoji codes whatever the console's defaults, and the message names
        # the secret (``kv/app[legacy]/key`` lost its bracketed segment).
        response = console.input(Text(f"{message} (y/N): ")).strip().lower()
        return response in ("y", "yes")

    return SyncEngine(
        config=context.config,
        vault_client=context.vault_client,
        mode=mode,
        prompt_callback=prompt_callback,
        progress_callback=progress_callback,
    )


def _prompting_disabled(request: SyncRequest) -> bool:
    return request.force or request.verify or request.ci


def _print_sync_header(request: SyncRequest, context: _SyncContext) -> None:
    console.print()
    mode = "VERIFY" if request.verify else ("FORCE" if request.force else "Interactive")
    if mode == "Interactive" and request.ci:
        mode = "CI"  # --ci never prompts: a key it would ask about is an error (#944)
    profile_info = f" | Profile: {request.profile}" if request.profile else ""
    console.print(styled_text("[bold]Vault Sync[/bold] - Mode: {}{}", mode, profile_info))
    console.print(
        f"[dim]Provider: {context.provider} | Services: {len(context.config.mappings)}[/dim]"
    )
    console.print()


def _run_sync_engine(engine: Any):
    from envdrift.sync.config import SyncConfigError

    try:
        return engine.sync_all()
    except (VaultError, SyncConfigError, SecretNotFoundError, OSError, UnicodeDecodeError) as exc:
        print_error(f"Sync failed: {exc}")
        raise typer.Exit(code=1) from None


def _print_sync_result(result: Any) -> None:
    from envdrift.output.rich import print_service_sync_status, print_sync_result

    for service_result in result.services:
        print_service_sync_status(service_result)
    print_sync_result(result)


def _raise_sync_result_errors(request: SyncRequest, result: Any) -> None:
    # --verify is a drift check: reporting error rows while still exiting 0
    # let CI pass on real drift (a deleted vault secret, a local/vault
    # mismatch), so verify implies the --ci error gate (#441).
    errors_gate_exit = request.ci or request.verify
    if errors_gate_exit and result.has_errors:
        raise typer.Exit(code=1)
    if request.check_decryption and result.decryption_failed > 0:
        raise typer.Exit(code=1)


def execute_sync(request: SyncRequest, runtime: SyncRuntime) -> None:
    """Run the sync workflow while keeping the Typer command as an adapter."""

    _require_decryption_tool(request, runtime)
    _require_schema(request)
    context = _load_sync_context(request, runtime)
    engine = _new_sync_engine(request, context)
    _print_sync_header(request, context)
    before = keys_file_states(context.config)
    try:
        result = _run_sync_engine(engine)
        _print_sync_result(result)
    finally:
        # Even when the sync was stopped part way: a keys file it wrote holds a private key
        # that `git add -A` would stage (#1096). --verify writes none, so this adds nothing.
        protected = protect_written_keys_files(before)
    if not protected:
        raise typer.Exit(code=1)
    _raise_sync_result_errors(request, result)

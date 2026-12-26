"""Rich console formatting for envdrift output."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from envdrift.core.diff import DiffResult, DiffType
from envdrift.core.encryption import EncryptionReport
from envdrift.core.schema import SchemaMetadata
from envdrift.core.validator import MODEL_ERROR_KEY, ValidationResult
from envdrift.utils.shell import expansion_note, path_word
from envdrift.utils.text import break_outside_commands, styled_text

if TYPE_CHECKING:
    from rich.console import ConsoleOptions, RenderResult

    from envdrift.core.schema import FieldMetadata
    from envdrift.sync.result import ServiceSyncResult, SyncResult

# Full command reports are stdout payloads; standalone diagnostics use stderr.
# emoji=False: paths, names and values are printed as they are, so a file named
# `:fire:.env` must not turn into an emoji. envdrift's own text uses no emoji codes.
console = Console(emoji=False)
diagnostic_console = Console(stderr=True, emoji=False)


class _CommandsKeptWhole:
    """``text``, broken at the console's width only outside the commands it holds.

    The width is read when Rich renders it, so any console prints it, a stand-in too.
    """

    def __init__(self, text: Text) -> None:
        self.text = text

    def __str__(self) -> str:
        return self.text.plain

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.text.plain!r})"

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        yield break_outside_commands(self.text, options.max_width)


def print_message(text: Text, target: Console) -> None:
    """Print ``text`` on the console ``target`` without breaking a command in it.

    Rich broke a line wider than the terminal by writing a newline, and a command copied
    across it ran without its tail, or with a newline in a quoted path (#1101). The text
    is broken at the console's width only outside its commands
    (:func:`~envdrift.utils.text.break_outside_commands`) and printed with
    ``soft_wrap=True``: a command wider than the terminal stays on one line, which the
    terminal wraps on screen without a newline, so it copies as one line.
    """
    target.print(_CommandsKeptWhole(text), soft_wrap=True)


def print_command(target: Console, template: str, *values: object) -> None:
    """Print one line of envdrift's markup that gives a command to run, never broken in two.

    The line is printed with ``soft_wrap=True``: wider than the terminal, it is wrapped on
    screen without a newline, so the command in it copies as one line (#1101). Each ``{}``
    in ``template`` is filled with a value as it is (:func:`styled_text`).
    """
    target.print(styled_text(template, *values), soft_wrap=True)


def print_success(message: str) -> None:
    """Print a message prefixed with a green "OK" badge.

    The message is literal text, like :func:`print_error`'s, and a command in it is
    never broken across lines (:func:`print_message`).
    """
    print_message(styled_text("[green][OK][/green] {}", message), console)


def print_error(message: str, *, soft_wrap: bool = False) -> None:
    """
    Print a message prefixed with a red "ERROR" badge to stderr.

    The message is treated as literal text: bracketed substrings (e.g. TOML
    table names like ``[vault.sync]`` or a path like ``cfg[/x]/.env``),
    backslashes and ``:emoji:`` codes are printed exactly as they are, never
    interpreted as console markup. A command in it in backticks is never
    broken across lines (:func:`print_message`). With ``soft_wrap``, no part
    of it is: for a message that names a command without backticks, as a usage
    line or an install hint does, so the command copies as one line (#1101).
    """
    text = styled_text("[red][ERROR][/red] {}", message)
    if soft_wrap:
        diagnostic_console.print(text, soft_wrap=True)
    else:
        print_message(text, diagnostic_console)


def print_warning(message: str) -> None:
    """
    Display a yellow "WARN" badge followed by the provided message on stderr.

    The message is treated as literal text, like :func:`print_error`'s, and a
    command in it is never broken across lines.
    """
    print_message(styled_text("[yellow][WARN][/yellow] {}", message), diagnostic_console)


def print_validation_result(
    result: ValidationResult,
    env_path: Path,
    schema: SchemaMetadata,
    verbose: bool = False,
    fix: bool = False,
) -> None:
    """
    Render a formatted validation report for an environment file against a schema using Rich console output.

    Prints a header with the environment path and schema, then a PASS or FAIL status. When validation fails, prints any of the following sections as applicable: missing required variables (with schema descriptions when available), extra variables, unencrypted secrets, type errors, warnings, and — when `verbose` is true — missing optional variables (with defaults when available). Finally prints a summary of error and warning counts. When the report failed, variables are missing, and `fix` is false, prints a short hint to run with --fix. `--fix` writes a template only in that case, so the hint is omitted once it has already been passed and when no variables are missing (for example only type errors, extra variables or unencrypted secrets).

    Parameters:
        result (ValidationResult): Validation outcome containing flags and lists of issues.
        env_path (Path): Filesystem path to the validated environment file.
        schema (SchemaMetadata): Schema metadata used for validation (fields, descriptions, defaults).
        verbose (bool): If true, include missing optional variables and their default information.
        fix (bool): If true, `--fix` already ran for this report, so do not offer it again.
    """
    # Header
    console.print()
    console.print(
        Panel(
            styled_text(
                "[bold]Validating:[/bold] {}\n[bold]Schema:[/bold] {}:{}",
                env_path,
                schema.module_path,
                schema.class_name,
            ),
            title="envdrift validate",
        )
    )

    if result.valid:
        console.print()
        console.print("[bold green]Validation PASSED[/bold green]")
    else:
        console.print()
        console.print("[bold red]Validation FAILED[/bold red]")
    console.print()

    # Missing required variables
    if result.missing_required:
        console.print("[bold red]MISSING REQUIRED VARIABLES:[/bold red]")
        for var in sorted(result.missing_required):
            field_meta = schema.fields.get(var)
            desc = f" - {field_meta.description}" if field_meta and field_meta.description else ""
            console.print(styled_text("  [red]*[/red] {}", var + desc))
        console.print()

    # Extra variables
    if result.extra_vars:
        console.print("[bold yellow]EXTRA VARIABLES (not in schema):[/bold yellow]")
        for var in sorted(result.extra_vars):
            console.print(styled_text("  [yellow]*[/yellow] {}", var))
        console.print()

    # Unencrypted secrets (warning, not error)
    if result.unencrypted_secrets:
        console.print("[bold yellow]UNENCRYPTED SECRETS (warning):[/bold yellow]")
        for var in sorted(result.unencrypted_secrets):
            console.print(
                styled_text("  [yellow]*[/yellow] {} (marked sensitive but not encrypted)", var)
            )
        print_message(
            styled_text("[dim]  Run 'envdrift encrypt --check' for strict enforcement[/dim]"),
            console,
        )
        console.print()

    # Type errors
    if result.type_errors:
        console.print("[bold red]TYPE ERRORS:[/bold red]")
        for var, error in sorted(result.type_errors.items()):
            label = "Model validation" if var == MODEL_ERROR_KEY else var
            console.print(styled_text("  [red]*[/red] {}: {}", label, error))
        console.print()

    # Warnings
    if result.warnings:
        console.print("[bold yellow]WARNINGS:[/bold yellow]")
        for warning in result.warnings:
            console.print(styled_text("  [yellow]*[/yellow] {}", warning))
        console.print()

    # Missing optional (verbose only)
    if verbose and result.missing_optional:
        console.print("[dim]MISSING OPTIONAL VARIABLES (have defaults):[/dim]")
        for var in sorted(result.missing_optional):
            label = var + _default_label(schema.fields.get(var))
            console.print(styled_text("  [dim]*[/dim] {}", label))
        console.print()

    # Summary (show if there are any issues)
    err_count = result.error_count
    warn_count = result.warning_count
    if err_count > 0 or warn_count > 0:
        console.print(f"[bold]Summary:[/bold] {err_count} error(s), {warn_count} warning(s)")
        console.print()
    # --fix writes a template only for a failed report that is missing variables.
    if _should_show_fix_hint(result, fix):
        console.print("[dim]Run with --fix to generate template for missing variables.[/dim]")


def _should_show_fix_hint(result: ValidationResult, fix: bool) -> bool:
    """Whether to show the ``--fix`` hint for this report."""
    if fix or result.valid:
        return False
    return bool(result.missing_required or result.missing_optional)


def _default_label(field_meta: FieldMetadata | None) -> str:
    """`` (default: ...)`` after a missing optional variable in ``-v``, or ``""`` for none.

    A default that a ``default_factory`` makes is named, not shown: showing it would mean
    calling the factory, which is the app's code (#1099).
    """
    if field_meta is None:
        return ""
    if field_meta.default is not None:
        return f" (default: {field_meta.default})"
    if field_meta.default_factory is not None:
        return " (default: from default_factory)"
    return ""


def print_diff_result(result: DiffResult, show_unchanged: bool = False) -> None:
    """
    Render a human-readable comparison of two environments to the shared console.

    Prints a header showing the two environment paths, a table of variable differences (optionally including unchanged entries), and a concise summary of added/removed/changed counts with a drift notice when differences exist.

    Parameters:
        result (DiffResult): The computed diff between two environments, including paths, per-variable differences, and aggregate counts.
        show_unchanged (bool): If True, include variables that are identical in both environments in the output; otherwise omit them.
    """
    console.print()
    console.print(
        Panel(
            styled_text("[bold]Comparing:[/bold] {} vs {}", result.env1_path, result.env2_path),
            title="envdrift diff",
        )
    )

    if not result.has_drift:
        console.print()
        console.print("[bold green]No drift detected - environments match[/bold green]")
        console.print()
        return

    # Create table
    table = Table(show_header=True, header_style="bold")
    table.add_column("Variable", style="cyan")
    # File names are literal headers: a name like `.env[prod]` is not markup.
    table.add_column(Text(result.env1_path.name), style="dim")
    table.add_column(Text(result.env2_path.name), style="dim")
    table.add_column("Status", justify="center")

    for diff in result.differences:
        if diff.diff_type == DiffType.UNCHANGED and not show_unchanged:
            continue

        # Format status
        if diff.diff_type == DiffType.ADDED:
            status = Text("added", style="green")
            value1 = Text("(missing)", style="dim")
            value2 = Text(str(diff.value2) if diff.value2 else "", style="green")
        elif diff.diff_type == DiffType.REMOVED:
            status = Text("removed", style="red")
            value1 = Text(str(diff.value1) if diff.value1 else "", style="red")
            value2 = Text("(missing)", style="dim")
        elif diff.diff_type == DiffType.CHANGED:
            status = Text("changed", style="yellow")
            value1 = Text(str(diff.value1) if diff.value1 else "", style="yellow")
            value2 = Text(str(diff.value2) if diff.value2 else "", style="yellow")
        else:
            status = Text("unchanged", style="dim")
            value1 = Text(str(diff.value1) if diff.value1 else "", style="dim")
            value2 = Text(str(diff.value2) if diff.value2 else "", style="dim")

        # Mark sensitive values
        if diff.is_sensitive:
            name_text = Text()
            name_text.append(diff.name)
            name_text.append(" (sensitive)", style="dim")
        else:
            name_text = Text(diff.name)

        table.add_row(name_text, value1, value2, status)

    console.print()
    console.print(table)
    console.print()

    # Summary
    summary_parts = []
    if result.changed_count:
        summary_parts.append(f"[yellow]{result.changed_count} changed[/yellow]")
    if result.added_count:
        summary_parts.append(f"[green]{result.added_count} added[/green]")
    if result.removed_count:
        summary_parts.append(f"[red]{result.removed_count} removed[/red]")

    console.print(f"[bold]Summary:[/bold] {', '.join(summary_parts)}")

    if result.has_drift:
        console.print()
        console.print("[yellow]Drift detected between environments[/yellow]")


def print_encryption_report(report: EncryptionReport) -> None:
    """
    Render a human-readable encryption summary for a file, including overall status, variable counts, detected plaintext secrets, warnings, and a remediation suggestion.

    Parameters:
        report (EncryptionReport): EncryptionReport for the inspected file (provides path, encryption ratios, lists of encrypted/plaintext/empty variables, plaintext secrets, and warnings).
    """
    console.print()
    console.print(
        Panel(
            styled_text("[bold]Encryption Status:[/bold] {}", report.path),
            title="envdrift encrypt --check",
        )
    )

    # Overall status
    if report.is_fully_encrypted:
        console.print()
        console.print("[bold green]File is fully encrypted[/bold green]")
    elif report.encrypted_vars and report.plaintext_vars:
        console.print()
        console.print("[bold yellow]File is partially encrypted[/bold yellow]")
    else:
        console.print()
        console.print("[bold red]File is not encrypted[/bold red]")

    console.print()

    # Statistics
    console.print("[bold]Variables:[/bold]")
    console.print(f"  Encrypted:  {len(report.encrypted_vars)}")
    console.print(f"  Plaintext:  {len(report.plaintext_vars)}")
    console.print(f"  Empty:      {len(report.empty_vars)}")
    console.print(f"  Encryption ratio: {report.encryption_ratio:.0%}")
    console.print()

    # Plaintext secrets (critical)
    if report.plaintext_secrets:
        console.print("[bold red]PLAINTEXT SECRETS DETECTED:[/bold red]")
        for var in sorted(report.plaintext_secrets):
            console.print(styled_text("  [red]*[/red] {}", var))
        console.print()

    # Warnings
    if report.warnings:
        console.print("[bold yellow]WARNINGS:[/bold yellow]")
        for warning in report.warnings:
            console.print(styled_text("  [yellow]*[/yellow] {}", warning))
        console.print()

    # Recommendation: the path is one shell word, so the command runs as printed (#1000).
    # The line is never broken at the terminal's width: copied in two, it ran without its
    # path, or with half of it.
    if report.plaintext_secrets:
        console.print("[bold]Recommendation:[/bold]")
        word = path_word(report.path)
        flags = " --backend sops" if report.detected_backend == "sops" else ""
        console.print(
            styled_text("  Run: [cyan]envdrift encrypt{}[/cyan] [dim]{}[/dim]", flags, word),
            soft_wrap=True,
        )
        # A Windows shell still changes `%NAME%` or `$NAME` in a double-quoted word.
        note = expansion_note(word)
        if note:
            console.print(styled_text("  [yellow]Note:[/yellow]{}", note))
        console.print()


def print_sync_summary(
    services_processed: int,
    created: int,
    updated: int,
    skipped: int,
    errors: int,
) -> None:
    """
    Prints a summary of vault synchronization results.

    Parameters:
        services_processed (int): Total number of services that were processed.
        created (int): Number of new keys created.
        updated (int): Number of keys updated.
        skipped (int): Number of keys skipped because no change was needed.
        errors (int): Number of services that failed during syncing.
    """
    console.print()
    console.print(
        Panel(
            f"[bold]Services processed:[/bold] {services_processed}\n"
            f"[green]Created:[/green] {created}\n"
            f"[yellow]Updated:[/yellow] {updated}\n"
            f"[dim]Skipped:[/dim] {skipped}\n"
            f"[red]Errors:[/red] {errors}",
            title="Sync Summary",
        )
    )

    if errors == 0:
        console.print("[bold green]All services synced successfully[/bold green]")
    else:
        console.print(f"[bold red]{errors} service(s) failed[/bold red]")


def _service_identity(result: ServiceSyncResult) -> Text:
    """The literal ``<folder> (<secret>, env: <env>)`` row prefix for sync output.

    Identifies the mapping, not just the folder: two mappings can share a
    folder_path (per-environment secrets for one service), and bare
    "<folder> - <status>" rows are indistinguishable (#441). Folder, secret
    name, and environment are user-controlled (config/vault values), so each
    is literal text: a bracketed segment like ``kv/app[legacy]/key`` must render
    as it is instead of being eaten as Rich markup, and a stray closing tag
    must not raise ``MarkupError``.
    """
    identity = str(result.secret_name)
    if result.environment:
        identity += f", env: {result.environment}"
    return styled_text("{} [dim]({})[/dim]", result.folder_path, identity)


def print_service_sync_status(result: ServiceSyncResult) -> None:
    """
    Print status for a single service sync operation.

    Parameters:
        result (ServiceSyncResult): Result of syncing a single service.
    """
    from envdrift.sync.result import SyncAction

    # Determine status icon and color
    if result.action == SyncAction.CREATED:
        icon = "[green]+[/green]"
        status = "[green]created[/green]"
    elif result.action == SyncAction.UPDATED:
        icon = "[yellow]~[/yellow]"
        status = "[yellow]updated[/yellow]"
    elif result.action == SyncAction.SKIPPED:
        icon = "[dim]=[/dim]"
        status = "[dim]skipped[/dim]"
    elif result.action == SyncAction.EPHEMERAL:
        # A successful ephemeral sync is not an error (#487): the key was
        # fetched and deliberately not stored locally.
        icon = "[cyan]*[/cyan]"
        status = "[cyan]ephemeral (key not stored locally)[/cyan]"
    else:  # ERROR
        icon = "[red]x[/red]"
        status = "[red]error[/red]"

    console.print(styled_text("  " + icon + " {} - " + status, _service_identity(result)))

    # Show error details. When the engine only set ``message`` (no ``error``),
    # fall back to it so an error row always carries its reason (#487).
    # Literal: error text embeds user-controlled names (secret, folder), so a
    # bracketed segment must render as it is, not crash or vanish as markup.
    if result.error:
        console.print(styled_text("    [red]Error: {}[/red]", result.error))
    elif result.action == SyncAction.ERROR and result.message:
        console.print(styled_text("    [red]Error: {}[/red]", result.message))
    elif result.action == SyncAction.SKIPPED and result.message:
        # Why it was skipped: a mapping whose key matched needed nothing, while one
        # with no env file was not checked at all, and both read "skipped" (#1087).
        console.print(styled_text("    [dim]{}[/dim]", result.message))

    # Show mismatch preview
    if result.local_value_preview and result.vault_value_preview:
        if result.local_value_preview != result.vault_value_preview:
            console.print(styled_text("    [dim]Local:  {}[/dim]", result.local_value_preview))
            console.print(styled_text("    [dim]Vault:  {}[/dim]", result.vault_value_preview))

    # Show backup path
    if result.backup_path:
        console.print(styled_text("    [dim]Backup: {}[/dim]", result.backup_path))

    _print_decryption_status(result)
    _print_schema_status(result)


def _print_decryption_status(result: ServiceSyncResult) -> None:
    """Print a service's ``--check-decryption`` result, when it was tested."""
    from envdrift.sync.result import DecryptionTestResult

    if result.decryption_result is None:
        return
    if result.decryption_result == DecryptionTestResult.PASSED:
        console.print("    [green]Decryption: PASSED[/green]")
    elif result.decryption_result == DecryptionTestResult.FAILED:
        console.print("    [red]Decryption: FAILED[/red]")
        if result.decryption_error:
            # Literal: the cause names the user's file and holds dotenvx's own brackets.
            console.print(styled_text("      [red]{}[/red]", result.decryption_error))
    else:
        console.print("    [dim]Decryption: skipped (no encrypted file)[/dim]")


def _print_schema_status(result: ServiceSyncResult) -> None:
    """Print a service's ``--validate-schema`` result: nothing validated is never valid (#958)."""
    if result.schema_valid is True:
        console.print("    [green]Schema: valid[/green]")
    elif result.schema_valid is False:
        console.print("    [red]Schema: invalid[/red]")
    elif result.schema_skip_reason:
        console.print(
            styled_text(
                "    [yellow]Schema: not validated ({})[/yellow]", result.schema_skip_reason
            )
        )


def _decryption_summary_lines(result: SyncResult) -> list[str]:
    """The summary panel's lines for the decryption tests, when any ran."""
    if result.decryption_tested == 0:
        return []
    lines = [
        "",
        "[bold]Decryption Tests:[/bold]",
        f"  [green]Passed:[/green] {result.decryption_passed}",
        f"  [red]Failed:[/red] {result.decryption_failed}",
    ]
    skipped = result.decryption_tested - result.decryption_passed - result.decryption_failed
    if skipped > 0:
        lines.append(f"  [dim]Skipped:[/dim] {skipped}")
    return lines


def _schema_summary_lines(result: SyncResult) -> list[str]:
    """The summary panel's lines for schema validation, when it ran for any service.

    A failed validation fails the run (#944), and a file that was not validated
    is counted apart from the valid ones (#958).
    """
    if result.schema_validated == 0 and result.schema_skipped == 0:
        return []
    lines = [
        "",
        "[bold]Schema Validation:[/bold]",
        f"  [green]Valid:[/green] {result.schema_passed}",
        f"  [red]Invalid:[/red] {result.schema_failed}",
    ]
    if result.schema_skipped > 0:
        lines.append(f"  [yellow]Not validated:[/yellow] {result.schema_skipped}")
    return lines


def print_sync_result(result: SyncResult) -> None:
    """
    Print complete sync results with summary.

    Parameters:
        result (SyncResult): Aggregate sync results.
    """

    console.print()

    # Build summary panel content
    lines = [
        f"[bold]Services processed:[/bold] {result.total_processed}",
        f"[green]Created:[/green] {result.created_count}",
        f"[yellow]Updated:[/yellow] {result.updated_count}",
        f"[dim]Skipped:[/dim] {result.skipped_count}",
    ]
    # Surface ephemeral services (#487) so the per-service rows and the
    # summary agree; omitted entirely when the mode is unused.
    if result.ephemeral_count:
        lines.append(f"[cyan]Ephemeral:[/cyan] {result.ephemeral_count} (not stored locally)")
    lines.append(f"[red]Errors:[/red] {result.error_count}")
    lines += _decryption_summary_lines(result)
    lines += _schema_summary_lines(result)

    console.print(Panel("\n".join(lines), title="Sync Summary"))

    # Final status message
    if result.has_errors:
        console.print("[bold red]Sync completed with errors[/bold red]")
    if result.declined_count:
        # A declined update kept a local key that differs from the vault: not
        # every service is in sync, so the success line would be false (#959).
        # The error line does not say so either: a run with both prints both.
        console.print(
            f"[bold yellow]{result.declined_count} update(s) declined: "
            "the local key was kept[/bold yellow]"
        )
    elif not result.has_errors:
        console.print("[bold green]All services synced successfully[/bold green]")


def print_mismatch_warning(
    service_name: str,
    local_preview: str,
    vault_preview: str,
) -> None:
    """
    Print a value mismatch diagnostic to stderr.

    Parameters:
        service_name (str): Name of the service with mismatched values.
        local_preview (str): Preview of local value (first N chars).
        vault_preview (str): Preview of vault value (first N chars).
    """
    diagnostic_console.print()
    diagnostic_console.print(
        styled_text("[bold yellow]VALUE MISMATCH: {}[/bold yellow]", service_name)
    )
    diagnostic_console.print(styled_text("  Local:  {}", local_preview))
    diagnostic_console.print(styled_text("  Vault:  {}", vault_preview))
    diagnostic_console.print()

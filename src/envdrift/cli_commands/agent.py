"""Agent CLI commands.

Commands for managing the envdrift-agent background daemon and project registration.

Commands:
    envdrift agent register [PATH]    - Register a project with the agent
    envdrift agent unregister [PATH]  - Unregister a project from the agent
    envdrift agent list               - List registered projects
    envdrift agent status             - Show agent status
"""

from __future__ import annotations

import platform
import shutil
import subprocess  # nosec B404 - subprocess needed for agent binary communication
import tomllib
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from envdrift.agent.registry import (
    RegistryLockError,
    get_registry,
    list_projects,
    register_project,
    unregister_project,
)
from envdrift.cli_commands.agent_utils import parse_agent_running_status, warn_registry_corruption
from envdrift.config import EnvdriftConfig, find_config, load_config
from envdrift.output.rich import print_command
from envdrift.utils.text import styled_text

# emoji=False so a `:fire:`-like project path is printed as it is.
console = Console(emoji=False)

# Create the agent CLI group
agent_app = typer.Typer(
    name="agent",
    help="Manage the envdrift background agent and project registration.",
    no_args_is_help=True,
)


def _find_agent_binary() -> Path | None:
    """Find the envdrift-agent binary."""
    # Check if in PATH
    agent_path = shutil.which("envdrift-agent")
    if agent_path:
        return Path(agent_path)

    # Check common install locations
    binary_name = (
        "envdrift-agent.exe" if platform.system().lower() == "windows" else "envdrift-agent"
    )
    common_paths = [
        Path.home() / ".envdrift" / "bin" / binary_name,
        Path.home() / ".local" / "bin" / binary_name,
        Path("/usr/local/bin/envdrift-agent"),
        Path("/opt/homebrew/bin/envdrift-agent"),
    ]
    for path in common_paths:
        if path.exists():
            return path

    return None


def _normalize_project_path(path: str | None) -> Path:
    """Normalize a project path for CLI operations."""
    project_path = Path(path) if path else Path.cwd()

    # Expand ~ to home directory
    if str(project_path).startswith("~"):
        project_path = project_path.expanduser()

    return project_path.resolve()


def _fetch_agent_version(agent_binary: Path) -> str | None:
    """Version of a confirmed-running agent, or None if the probe fails.

    Uses the ``version`` subcommand — the cobra CLI has no ``--version`` flag
    (see #482). The probe carries its own handler: a timeout or exec failure
    here must not override an already-confirmed "running" status with
    'error'/'broken' — the version merely stays unknown.
    """
    try:
        result = subprocess.run(  # nosec B603
            [str(agent_binary), "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _get_agent_status() -> tuple[str, str | None, str | None]:
    """Get the agent status.

    Returns:
        Tuple of (status, version, detail) where status is 'running', 'stopped',
        'not_installed', 'broken', or 'error'. ``detail`` carries the underlying
        OS error for the 'broken' state (binary present but unable to execute).
    """
    agent_binary = _find_agent_binary()
    if not agent_binary:
        return "not_installed", None, None

    try:
        result = subprocess.run(  # nosec B603 - trusted binary path
            [str(agent_binary), "status"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            running_state = parse_agent_running_status(result.stdout)

            if running_state is None:
                return "error", None, None

            if running_state:
                return "running", _fetch_agent_version(agent_binary), None

            return "stopped", None, None

        return "error", None, None
    except subprocess.TimeoutExpired:
        return "error", None, None
    except OSError as exc:
        # The binary exists but cannot execute (wrong arch, corrupt download,
        # lost permissions). Suggesting to run it would dead-end, so carry the
        # real reason to the status command instead (#441).
        return "broken", None, str(exc)


def _format_timestamp(iso_timestamp: str) -> str:
    """Format an ISO timestamp for display."""
    try:
        dt = datetime.fromisoformat(iso_timestamp.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso_timestamp


def _report_guardian_status(config: EnvdriftConfig) -> None:
    """Report guardian status after registering, validating it only if enabled.

    idle_timeout validation is deferred to here — the agent surface that
    consumes the ``[guardian]`` section — so an agent-only typo never crashes
    unrelated commands (#413). When guardian is disabled we skip validation
    entirely and just hint how to enable it. A non-boolean ``enabled`` (a quoted
    ``"false"`` was truthy) is reported as invalid, like a bad idle_timeout (#945).
    """
    try:
        if not config.guardian.is_enabled():
            console.print("\n[yellow]⚠[/yellow] Guardian is not enabled in envdrift.toml")
            console.print("  Add this to your envdrift.toml to enable auto-encryption:\n")
            # Escape the literal bracket so Rich renders [guardian] verbatim instead
            # of treating it as a markup tag and emitting invalid TOML (#418).
            console.print(r"  [dim]\[guardian][/dim]")
            console.print("  [dim]enabled = true[/dim]")
            return
        # Store the normalized timeout back so any later reader sees the
        # canonical value (e.g. "10M" -> "10m"), not the raw config string.
        config.guardian.idle_timeout = config.guardian.validate()
    except ValueError as exc:
        # Escape the literal "[guardian]" so Rich doesn't treat it as a style
        # tag and swallow it; the error itself is printed as it is.
        console.print(styled_text("\n[red]✗[/red] Invalid \\[guardian] config: {}", exc))


def _report_post_register_guidance(config_path: Path | None, auto_enable: bool) -> None:
    """Print follow-up guidance after a successful registration.

    Split out of :func:`register` so the command body stays a flat
    lock/corruption/outcome sequence (CodeScene complexity ceiling).
    """
    if config_path is None:
        console.print("\n[yellow]⚠[/yellow] No envdrift.toml found in this project.")
        print_command(console, "  Run [bold]envdrift init[/bold] to create one.")
        return
    if not auto_enable:
        return
    try:
        config = load_config(config_path)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        console.print(styled_text("\n[red]✗[/red] Failed to load envdrift config: {}", config_path))
        console.print(Text(f"  {exc}"))
    else:
        _report_guardian_status(config)


@agent_app.command("register")
def register(
    path: Annotated[
        str | None,
        typer.Argument(
            help="Path to the project directory. Defaults to current directory.",
        ),
    ] = None,
    auto_enable: Annotated[
        bool,
        typer.Option(
            "--auto-enable/--no-auto-enable",
            help=r"Print instructions to enable \[guardian] in envdrift.toml",
        ),
    ] = True,
) -> None:
    """Register a project with the envdrift background agent.

    The project will be added to ~/.envdrift/projects.json and the agent
    will start watching it for .env file changes.
    """
    project_path = _normalize_project_path(path)

    # Check if project has envdrift.toml
    config_path = find_config(project_path)

    # Register the project
    try:
        success, message = register_project(project_path)
    except RegistryLockError as exc:
        console.print(styled_text("[red]✗[/red] Could not lock the agent registry: {}", exc))
        raise typer.Exit(1) from exc

    warn_registry_corruption(get_registry(), console)

    # The message names the project path: print it as it is.
    if not success:
        if "already registered" in message.lower():
            console.print(styled_text("[yellow]⚠[/yellow] {}", message))
            return
        console.print(styled_text("[red]✗[/red] {}", message))
        raise typer.Exit(1)

    console.print(styled_text("[green]✓[/green] {}", message))
    _report_post_register_guidance(config_path, auto_enable)


@agent_app.command("unregister")
def unregister(
    path: Annotated[
        str | None,
        typer.Argument(
            help="Path to the project directory. Defaults to current directory.",
        ),
    ] = None,
) -> None:
    """Unregister a project from the envdrift background agent.

    The project will be removed from ~/.envdrift/projects.json and the
    agent will stop watching it.
    """
    project_path = _normalize_project_path(path)
    try:
        success, message = unregister_project(project_path)
    except RegistryLockError as exc:
        console.print(styled_text("[red]✗[/red] Could not lock the agent registry: {}", exc))
        raise typer.Exit(1) from exc

    warn_registry_corruption(get_registry(), console)

    if success:
        console.print(styled_text("[green]✓[/green] {}", message))
    else:
        console.print(styled_text("[yellow]⚠[/yellow] {}", message))


@agent_app.command("list")
def list_registered() -> None:
    """List all projects registered with the agent."""
    projects = list_projects()
    warn_registry_corruption(get_registry(), console)

    if not projects:
        console.print("[dim]No projects registered.[/dim]")
        console.print("\nTo register a project:")
        print_command(console, "  [bold]envdrift agent register[/bold] [PATH]")
        return

    table = Table(title="Registered Projects")
    table.add_column("Path", style="cyan")
    table.add_column("Registered", style="dim")
    table.add_column("Has Config", style="green")

    config_cache: dict[Path, bool] = {}
    status_context = (
        console.status("Checking project configs...") if len(projects) > 25 else nullcontext()
    )
    with status_context:
        for project in projects:
            # Check if project still exists and has config
            project_path = Path(project.path)
            exists = project_path.exists()
            if exists:
                if project_path not in config_cache:
                    config_cache[project_path] = find_config(project_path) is not None
                has_config = config_cache[project_path]
            else:
                has_config = False

            status = "✓" if has_config else "[yellow]✗[/yellow]"
            if not exists:
                status = "[red]✗ (missing)[/red]"

            # Paths and timestamps come from the registry file: Text cells.
            table.add_row(
                Text(project.path),
                Text(_format_timestamp(project.added)),
                status,
            )

    console.print(table)
    console.print(styled_text("\n[dim]Registry: {}[/dim]", get_registry().path))


def _report_agent_state(agent_status: str, version: str | None, detail: str | None) -> None:
    """Render the per-status message block for :func:`status`.

    Split out of :func:`status` so the command body stays a flat
    status/registry sequence (CodeScene complexity ceiling).
    """
    if agent_status == "running":
        console.print("[green]⚡ Agent is running[/green]")
        if version:
            console.print(Text(f"   Version: {version}"))
    elif agent_status == "stopped":
        console.print("[red]⭕ Agent is stopped[/red]")
        print_command(console, "   Run [bold]envdrift-agent start[/bold] to start it")
    elif agent_status == "not_installed":
        console.print("[yellow]⚠ Agent is not installed[/yellow]")
        print_command(console, "   Run [bold]envdrift install agent[/bold] to install it")
    elif agent_status == "broken":
        console.print("[red]✗ Agent binary is installed but cannot run[/red]")
        if detail:
            console.print(Text(f"   {detail}"))
        print_command(console, "   Run [bold]envdrift install agent --force[/bold] to reinstall it")
    elif agent_status == "error":
        console.print("[yellow]⚠ Agent status check failed[/yellow]")
        print_command(console, "   Run [bold]envdrift-agent status[/bold] for details")
    else:
        console.print("[yellow]⚠ Unable to determine agent status[/yellow]")


@agent_app.command("status")
def status() -> None:
    """Show the status of the envdrift background agent."""
    agent_status, version, detail = _get_agent_status()
    _report_agent_state(agent_status, version, detail)

    # Registry info
    registry = get_registry()
    projects = registry.projects
    console.print()
    warn_registry_corruption(registry, console)

    console.print(f"[bold]Registered Projects:[/bold] {len(projects)}")
    if projects:
        for project in projects[:5]:  # Show first 5
            console.print(Text(f"   • {project.path}"))
        if len(projects) > 5:
            console.print(f"   [dim]... and {len(projects) - 5} more[/dim]")

    console.print(styled_text("\n[dim]Registry: {}[/dim]", registry.path))


# Export the app
__all__ = ["agent_app"]

"""Install commands for envdrift components.

Commands for installing optional components like the background agent.

Commands:
    envdrift install agent  - Install the envdrift background agent
"""

from __future__ import annotations

import contextlib
import os
import platform
import shutil
import stat
import subprocess  # nosec B404 - subprocess needed for agent installation
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import Progress, ProgressColumn, SpinnerColumn, Task
from rich.text import Text

from envdrift.cli_commands.agent_utils import parse_agent_running_status, warn_registry_corruption
from envdrift.install_integrity import (
    INSECURE_SKIP_ENV,
    ChecksumVerificationError,
    fetch_checksums,
    sha256_file,
    verification_disabled,
)
from envdrift.output.rich import print_command
from envdrift.utils.shell import expansion_note, path_word
from envdrift.utils.text import styled_text

# emoji=False so a `:fire:`-like path is printed as it is.
console = Console(emoji=False)

# Create the install CLI group
install_app = typer.Typer(
    name="install",
    help="Install optional envdrift components.",
    no_args_is_help=True,
)


# GitHub repo for API queries
GITHUB_REPO = "jainal09/envdrift"
GITHUB_API_RELEASES_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=100"


def _resolve_agent_release_url() -> tuple[str, str]:
    """Find the latest agent-v* release via the GitHub API.

    Returns (binary_base_url, checksum_url) or raises if unavailable.
    /releases/latest may point to a non-agent release (e.g. vscode extension),
    so we filter for tags matching ``agent-v*``.
    """
    import json

    req = urllib.request.Request(
        GITHUB_API_RELEASES_URL,
        headers={"Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310
        releases = json.loads(resp.read())

    for release in releases:
        if release.get("prerelease") or release.get("draft"):
            continue
        tag = release.get("tag_name", "")
        if tag.startswith("agent-v"):
            base = f"https://github.com/{GITHUB_REPO}/releases/download/{tag}"
            return base, f"{base}/checksums.txt"

    msg = "No agent release found on GitHub"
    raise RuntimeError(msg)


def _detect_platform() -> str:
    """Detect the current platform for binary download.

    Returns:
        Platform string like 'darwin-arm64', 'linux-amd64', 'windows-amd64'
    """
    system = platform.system().lower()
    machine = platform.machine().lower()

    # Map system names
    if system == "darwin":
        os_name = "darwin"
    elif system == "linux":
        os_name = "linux"
    elif system == "windows":
        os_name = "windows"
    else:
        raise typer.BadParameter(f"Unsupported operating system: {system}")

    # Map architecture names
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("arm64", "aarch64"):
        arch = "arm64"
    elif machine in ("i386", "i686", "x86"):
        # 32-bit x86 is not supported by envdrift-agent
        raise typer.BadParameter(
            f"Unsupported 32-bit x86 architecture: {machine}. "
            "envdrift-agent is only available for 64-bit platforms (amd64, arm64)."
        )
    else:
        raise typer.BadParameter(f"Unsupported architecture: {machine}")

    return f"{os_name}-{arch}"


def _get_install_path() -> Path:
    """Get the installation path for the agent binary.

    Returns:
        Path to install the binary
    """
    system = platform.system().lower()

    if system == "windows":
        # Windows: Use AppData\Local\Programs
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        if local_app_data:
            install_dir = Path(local_app_data) / "Programs" / "envdrift"
        else:
            install_dir = Path.home() / "AppData" / "Local" / "Programs" / "envdrift"
        install_dir.mkdir(parents=True, exist_ok=True)
        return install_dir / "envdrift-agent.exe"
    else:
        # Unix: Prefer ~/.envdrift/bin, fall back to /usr/local/bin or ~/.local/bin
        preferred_paths = [
            Path.home() / ".envdrift" / "bin",
            Path("/usr/local/bin"),
            Path("/opt/homebrew/bin"),
            Path.home() / ".local" / "bin",
        ]

        for path in preferred_paths:
            # Only check write access on paths that actually exist
            if path.exists() and os.access(path, os.W_OK):
                return path / "envdrift-agent"

        # Create ~/.envdrift/bin if nothing else works
        envdrift_bin = Path.home() / ".envdrift" / "bin"
        envdrift_bin.mkdir(parents=True, exist_ok=True)
        return envdrift_bin / "envdrift-agent"


def _verify_checksum(file_path: Path, platform_name: str, checksum_url: str) -> bool:
    """Verify the SHA256 checksum of a downloaded binary (fail closed, #490).

    Args:
        file_path: Path to the downloaded file
        platform_name: Platform identifier (e.g., 'darwin-arm64')
        checksum_url: URL of the release checksums.txt

    Returns:
        True only when the published checksum was fetched and matches; False
        when the checksums file is unreachable, lacks this platform's entry,
        or the digest mismatches. Callers must abort the install on False.
    """
    binary_name = f"envdrift-agent-{platform_name}"
    if platform_name.startswith("windows"):
        binary_name += ".exe"

    try:
        checksums = fetch_checksums(checksum_url)
    except ChecksumVerificationError as e:
        console.print(Text(str(e), style="red"))
        return False

    expected_checksum = checksums.get(binary_name)
    if not expected_checksum:
        console.print(
            styled_text(
                "[red]No checksum entry for {} in {} — "
                "refusing to install an unverified binary[/red]",
                binary_name,
                checksum_url,
            )
        )
        return False

    try:
        actual_checksum = sha256_file(file_path)
    except ChecksumVerificationError as e:
        # An unreadable staging file (AV quarantine, filesystem error, or the
        # file vanishing mid-flight) must fail closed — refuse the install
        # rather than escape as an unhandled traceback.
        console.print(Text(str(e), style="red"))
        return False
    if actual_checksum != expected_checksum:
        console.print("[red]Checksum mismatch![/red]")
        console.print(Text(f"  Expected: {expected_checksum}"))
        console.print(Text(f"  Actual:   {actual_checksum}"))
        return False

    console.print("[dim]Checksum verified ✓[/dim]")
    return True


class _DescriptionColumn(ProgressColumn):
    """A task's description as literal text, in the style its ``style`` field names.

    A description quotes errors that name paths: Rich's ``TextColumn`` parses it
    for markup and emoji codes (a path holding ``[/x]`` raised ``MarkupError``
    while the spinner was drawn), and with ``markup=False`` it gives every
    description one style, so a failure could no longer be shown in red.
    """

    def render(self, task: Task) -> Text:
        return Text(task.description, style=task.fields.get("style", "progress.description"))


def _download_progress() -> Progress:
    """The spinner shown while the agent binary downloads."""
    return Progress(SpinnerColumn(), _DescriptionColumn(), console=console)


def _download_binary(url: str, dest: Path, progress: Progress) -> bool:
    """Download the agent binary from GitHub releases.

    Args:
        url: Download URL
        dest: Destination path
        progress: Rich progress bar

    Returns:
        True if successful, False otherwise
    """
    task = progress.add_task("Downloading agent binary...", total=None)
    tmp_path: Path | None = None

    try:
        # Download to temp file first
        with tempfile.NamedTemporaryFile(delete=False) as tmp_file:
            tmp_path = Path(tmp_file.name)

            # Download with urllib (increased timeout for slow connections)
            with urllib.request.urlopen(url, timeout=120) as response:  # nosec B310
                # Read in chunks
                chunk_size = 8192
                while True:
                    chunk = response.read(chunk_size)
                    if not chunk:
                        break
                    tmp_file.write(chunk)

            progress.update(task, completed=True)

        # Move to final destination
        shutil.move(str(tmp_path), str(dest))
        tmp_path = None  # Successfully moved, don't delete

        # Make executable on Unix (owner-only for security)
        if platform.system().lower() != "windows":
            dest.chmod(dest.stat().st_mode | stat.S_IXUSR)

        return True

    except urllib.error.HTTPError as e:
        # The progress column prints descriptions literally (they quote errors
        # that name paths), so a failure is styled by the task's style field.
        progress.update(task, description=f"Download failed: HTTP {e.code}", style="red")
        console.print(Text(f"HTTP Error {e.code}: {e.msg}", style="red"))
        return False
    except urllib.error.URLError as e:
        progress.update(task, description=f"Download failed: {e.reason}", style="red")
        console.print(Text(f"Network Error: {e.reason}", style="red"))
        return False
    except OSError as e:
        # shutil.move copies when it cannot rename, and a copy error on Windows
        # (CopyFile2) names no file, so the message says where the binary was going.
        reason = str(e) if e.filename else f"{e} (installing to {dest})"
        progress.update(task, description=f"Installation failed: {reason}", style="red")
        console.print(Text(f"File System Error: {reason}", style="red"))
        return False
    finally:
        # Clean up temp file if it exists
        if tmp_path is not None and tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def _print_agent_command(template: str, agent: Path | str) -> None:
    """Print ``template``, a command that runs the agent at ``agent``, to paste into a shell.

    The path is one shell word: unquoted, a folder with a space (a Windows user name, say)
    split it, and the pasted command ran a program that does not exist (#1175). cmd.exe
    runs a path in double quotes, but PowerShell reads one as a string and runs it only
    after ``&``, so the next line says so. A word a Windows shell still changes in double
    quotes is warned about there too.
    """
    word = path_word(agent)
    print_command(console, template, word)
    note = expansion_note(word)
    if word.startswith('"'):  # only a Windows word is put in double quotes
        note = " In PowerShell, put `& ` before the quoted path to run it." + note
    if note:
        console.print(styled_text("[yellow]Note:[/yellow]{}", note))


def _run_agent_install(binary_path: Path) -> bool:
    """Run the agent's install command to set up auto-start.

    Args:
        binary_path: Path to the agent binary

    Returns:
        True if successful, False otherwise
    """
    try:
        result = subprocess.run(  # nosec B603 - trusted binary path
            [str(binary_path), "install"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        console.print("[yellow]Agent installation command timed out after 30 seconds.[/yellow]")
        return False
    except OSError as e:
        console.print(Text(f"Failed to execute agent install command: {e}", style="yellow"))
        if not binary_path.exists():
            console.print(Text(f"Agent binary not found at: {binary_path}", style="red"))
        return False


def _register_current_project() -> None:
    """Register the cwd project with the agent after installing it.

    Mirrors ``envdrift agent register`` hardening (#492): a held registry lock
    exits 1 with a clean typed message instead of a raw RegistryLockError
    traceback, and a corrupt-registry recovery is surfaced, never silent.
    """
    from envdrift.config import find_config

    if find_config() is None:
        return
    console.print("\n[bold]Registering current project...[/bold]")
    # Use our own registry instead of calling the binary
    from envdrift.agent.registry import RegistryLockError, get_registry, register_project

    try:
        success, message = register_project()
    except RegistryLockError as exc:
        console.print(styled_text("[red]✗[/red] Could not lock the agent registry: {}", exc))
        print_command(
            console,
            "  The agent binary was installed; run "
            "[bold]envdrift agent register[/bold] to register this project.",
        )
        raise typer.Exit(1) from exc
    warn_registry_corruption(get_registry(), console)
    if success:
        console.print(styled_text("[green]✓[/green] {}", message))
    else:
        console.print(styled_text("[yellow]⚠[/yellow] {}", message))


@install_app.command("agent")
def install_agent(
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            "-f",
            help="Force reinstall even if already installed",
        ),
    ] = False,
    skip_autostart: Annotated[
        bool,
        typer.Option(
            "--skip-autostart",
            help="Skip setting up auto-start on login",
        ),
    ] = False,
    skip_register: Annotated[
        bool,
        typer.Option(
            "--skip-register",
            help="Skip registering current project with agent",
        ),
    ] = False,
    insecure_skip_checksum: Annotated[
        bool,
        typer.Option(
            "--insecure-skip-checksum",
            help="Skip SHA256 verification of the downloaded binary (unsafe)",
        ),
    ] = False,
) -> None:
    """Install the envdrift background agent.

    Downloads the latest envdrift-agent binary from GitHub releases,
    installs it to the system path, and optionally sets up auto-start.
    """
    # Check if already installed
    existing = shutil.which("envdrift-agent")
    if existing and not force:
        console.print(styled_text("[yellow]⚠[/yellow] Agent already installed at: {}", existing))
        console.print("  Use [bold]--force[/bold] to reinstall")
        return

    # If force reinstall, warn if agent is running
    if existing and force:
        try:
            result = subprocess.run(  # nosec B603 - checking installed binary
                [existing, "status"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            # Parse the "Running:" line value precisely; whitespace-fragile
            # substring matching previously warned even when the agent was stopped.
            is_running = (
                result.returncode == 0 and parse_agent_running_status(result.stdout) is True
            )
            if is_running:
                console.print(
                    "[yellow]⚠ Warning:[/yellow] Agent is currently running. "
                    "Consider stopping it before reinstalling."
                )
                _print_agent_command("  To stop: [bold]{} stop[/bold]", existing)
        except (subprocess.TimeoutExpired, OSError):
            # Unable to check status; proceed anyway
            pass

    # Detect platform
    try:
        plat = _detect_platform()
    except typer.BadParameter as e:
        console.print(styled_text("[red]✗[/red] {}", e))
        raise typer.Exit(1) from None

    console.print(f"[dim]Platform: {plat}[/dim]")

    # Get install path
    install_path = _get_install_path()
    console.print(styled_text("[dim]Install path: {}[/dim]", install_path))

    # Resolve latest agent release from GitHub API
    try:
        base_url, _checksum_url = _resolve_agent_release_url()
    except Exception as exc:
        console.print(styled_text("\n[red]✗[/red] {}", exc))
        console.print("\n  You can download manually from:")
        console.print(f"  https://github.com/{GITHUB_REPO}/releases")
        raise typer.Exit(code=1) from exc

    # Build download URL (add .exe for Windows)
    download_url = f"{base_url}/envdrift-agent-{plat}"
    if plat.startswith("windows"):
        download_url += ".exe"

    # Download to a staging path next to the final location, verify the
    # checksum, and only then move the binary into place. A tampered or
    # unverifiable download must never replace a previously working agent (#490).
    staging_path = install_path.parent / (install_path.name + ".download")
    try:
        with _download_progress() as progress:
            success = _download_binary(download_url, staging_path, progress)

        if not success:
            console.print("\n[red]✗[/red] Failed to download agent binary")
            console.print(Text(f"  URL: {download_url}"))
            console.print("\n  You can download manually from:")
            console.print("  https://github.com/jainal09/envdrift/releases")
            raise typer.Exit(1)

        # Verify checksum (fail closed) before the binary reaches install_path.
        if insecure_skip_checksum or verification_disabled():
            # Name whichever mechanism actually triggered the skip.
            reason = (
                "--insecure-skip-checksum"
                if insecure_skip_checksum
                else f"{INSECURE_SKIP_ENV} environment variable"
            )
            console.print(
                f"[yellow]⚠ Skipping checksum verification ({reason}) — "
                "installing an unverified binary[/yellow]"
            )
        elif not _verify_checksum(staging_path, plat, _checksum_url):
            console.print("\n[red]✗[/red] Checksum verification failed — refusing to install")
            console.print(
                "  The downloaded file was removed; any previously installed agent is untouched."
            )
            console.print("  Use [bold]--insecure-skip-checksum[/bold] to override (unsafe).")
            raise typer.Exit(1)

        try:
            staging_path.replace(install_path)
        except OSError as e:
            console.print(
                styled_text("\n[red]✗[/red] Failed to move verified binary into place: {}", e)
            )
            raise typer.Exit(1) from e
    finally:
        # Cleanup must not mask the real error (e.g. a verification failure): a
        # non-FileNotFound OSError from unlink would otherwise propagate over it.
        with contextlib.suppress(OSError):
            staging_path.unlink(missing_ok=True)

    console.print(styled_text("[green]✓[/green] Installed agent to: {}", install_path))

    # Verify installation (the agent exposes `version` as a subcommand, not a flag)
    try:
        result = subprocess.run(  # nosec B603 - just installed binary
            [str(install_path), "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode == 0:
            version = result.stdout.strip()
            console.print(Text(f"  Version: {version}"))
    except (subprocess.TimeoutExpired, OSError):
        # The agent was installed successfully; failure to get the version is non-critical,
        # so we intentionally ignore errors from this optional check.
        pass

    # Set up auto-start
    if not skip_autostart:
        console.print("\n[bold]Setting up auto-start...[/bold]")
        if _run_agent_install(install_path):
            console.print("[green]✓[/green] Auto-start configured")
        else:
            console.print("[yellow]⚠[/yellow] Could not configure auto-start")
            _print_agent_command("  Run manually: [bold]{} install[/bold]", install_path)

    # Register current project
    if not skip_register:
        _register_current_project()

    # Warn if install path is not in PATH
    install_dir = install_path.parent
    path_env = os.environ.get("PATH", "")
    user_local_dirs = {
        Path.home() / ".local" / "bin",
        Path.home() / ".envdrift" / "bin",
    }
    path_dirs = {Path(p).resolve() for p in path_env.split(os.pathsep) if p}
    if install_dir.resolve() not in path_dirs and install_dir in user_local_dirs:
        console.print(
            styled_text(
                "\n[yellow]⚠ Note:[/yellow] {} is not in your PATH environment variable.",
                install_dir,
            )
        )
        console.print("  Add it to your shell configuration (~/.bashrc, ~/.zshrc, etc.):")
        print_command(console, '  [bold]export PATH="{}:$PATH"[/bold]', install_dir)

    # Final instructions
    console.print("\n[bold green]✓ Installation complete![/bold green]")
    console.print("\nTo start the agent now:")
    _print_agent_command("  [bold]{} start[/bold]", install_path)
    console.print("\nTo check agent status:")
    print_command(console, "  [bold]envdrift agent status[/bold]")


def _probe_agent_binary(agent_path: str) -> tuple[str | None, str | None]:
    """Probe an on-PATH agent binary via its ``version`` subcommand.

    Args:
        agent_path: Path to the agent binary found on PATH

    Returns:
        ``(version, broken_reason)``. ``broken_reason`` is set when the binary
        cannot run or exits non-zero; both are ``None`` when the probe timed
        out (the binary executes but is slow/hung, so the version stays unknown).
    """
    try:
        # The cobra CLI only has a `version` subcommand — `--version` is an
        # unknown flag that exits 1 even on a healthy agent (see #482).
        result = subprocess.run(  # nosec B603 - checking installed binary
            [agent_path, "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return None, None
    except OSError as e:
        # Exec format error / permission denied — the binary cannot run.
        return None, str(e)
    if result.returncode == 0:
        return result.stdout.strip(), None
    # A working agent always answers `version` with exit 0.
    stderr_lines = (result.stderr or "").strip().splitlines()
    return None, f"'version' exited with code {result.returncode}" + (
        f": {stderr_lines[0]}" if stderr_lines else ""
    )


def _print_agent_check(agent_path: str) -> None:
    """Print the Background Agent section of ``install check`` for a found binary.

    Probes the binary before declaring it installed: a wrong-arch or corrupt
    file on PATH must not get a green checkmark (#441).
    """
    version, broken_reason = _probe_agent_binary(agent_path)
    if broken_reason is not None:
        console.print(styled_text("  [red]✗ Broken installation at: {}[/red]", agent_path))
        console.print(Text(f"  The binary cannot run: {broken_reason}"))
        print_command(console, "  Run: [bold]envdrift install agent --force[/bold] to reinstall")
        return

    console.print(Text(f"  ✓ Installed at: {agent_path}"))
    console.print(Text(f"  Version: {version}" if version else "  Version: unknown"))

    # Check if running
    try:
        result = subprocess.run(  # nosec B603 - checking installed binary
            [agent_path, "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode == 0 and parse_agent_running_status(result.stdout) is True:
            console.print("  [green]⚡ Running[/green]")
        else:
            console.print("  [dim]⭕ Not running[/dim]")
    except (subprocess.TimeoutExpired, OSError):
        console.print("  [dim]Status: unknown[/dim]")


@install_app.command("check")
def check_installation() -> None:
    """Check the installation status of envdrift components."""
    console.print("[bold]Checking envdrift installation...[/bold]\n")

    # Check Python CLI
    console.print("[bold]Python CLI:[/bold]")
    console.print(Text(f"  ✓ Installed at: {sys.executable}"))
    try:
        from envdrift._version import __version__

        console.print(f"  Version: {__version__}")
    except ImportError:
        console.print("  Version: unknown")

    # Check agent
    console.print("\n[bold]Background Agent:[/bold]")
    agent_path = shutil.which("envdrift-agent")
    if agent_path:
        _print_agent_check(agent_path)
    else:
        console.print("  [yellow]✗ Not installed[/yellow]")
        print_command(console, "  Run: [bold]envdrift install agent[/bold]")

    # Check registry
    console.print("\n[bold]Project Registry:[/bold]")
    from envdrift.agent.registry import get_registry

    registry = get_registry()
    if registry.path.exists():
        projects = registry.projects
        console.print(Text(f"  ✓ Registry at: {registry.path}"))
        console.print(f"  Registered projects: {len(projects)}")
    else:
        console.print(styled_text("  [dim]Not created yet: {}[/dim]", registry.path))


# Export the app
__all__ = ["install_app"]

"""Command-line interface for envdrift."""

from __future__ import annotations

import contextlib
import io
import sys
from typing import Annotated

import typer

from envdrift import __version__
from envdrift.cli_commands.agent import agent_app
from envdrift.cli_commands.diff import diff
from envdrift.cli_commands.encryption import ENCRYPT_HELP_EPILOG, decrypt_cmd, encrypt_cmd
from envdrift.cli_commands.guard import guard
from envdrift.cli_commands.hook import hook, pre_push_check
from envdrift.cli_commands.init_cmd import init as init_cmd
from envdrift.cli_commands.install import install_app
from envdrift.cli_commands.partial import pull_cmd as pull_partial_cmd
from envdrift.cli_commands.partial import push as push_cmd
from envdrift.cli_commands.sync import LOCK_HELP, PULL_HELP, lock, pull, sync
from envdrift.cli_commands.validate import validate
from envdrift.cli_commands.vault import VAULT_PULL_HELP, VAULT_PUSH_HELP, vault_pull, vault_push
from envdrift.cli_commands.version import version as version_cmd


def _force_utf8_output() -> None:
    """Make stdout/stderr write every character, so the CLI never crashes on output.

    Windows defaults stdout/stderr to cp1252, which cannot encode the glyphs
    envdrift prints (``→``, ``✓``, ``⚠``, the ``⠋`` progress spinner). When output
    is captured — a pipe, a subprocess, CI — Python raises ``UnicodeEncodeError``
    and the command dies mid-write. Reconfiguring the streams to UTF-8 (with
    ``errors="replace"`` as a final safety net) fixes that.

    Linux and macOS keep their encoding, see :func:`_escape_unencodable_output`.
    """
    if sys.platform != "win32":
        _escape_unencodable_output()
        return
    # Windows. The unit tests reach this body on any platform by standing in for
    # it; the Windows job in cross-platform-integration.yml runs it for real.
    for stream in (sys.stdout, sys.stderr):
        # A captured stream (pytest) may not be a TextIOWrapper; skip those.
        if isinstance(stream, io.TextIOWrapper):
            with contextlib.suppress(ValueError, OSError):
                stream.reconfigure(encoding="utf-8", errors="replace")


def _escape_unencodable_output() -> None:
    """Have a stream write a character it cannot encode as its escape, not raise.

    A file name can hold a byte that is not UTF-8, which Python reads as a lone
    surrogate (``\\udce9``). stdout raises on it in a UTF-8 locale
    (``errors="strict"``), so printing such a path raised ``UnicodeEncodeError``
    after the command had done its work: a traceback and exit 1 instead of the
    command's result (#1017). A strict stream now writes the backslash escape
    (``caf\\udce9``), as Python's stderr always does. A stream that already
    writes every such character, as ``surrogateescape`` does (the C and C.UTF-8
    locales), keeps its handler.
    """
    for stream in (sys.stdout, sys.stderr):
        # A captured stream (pytest) may not be a TextIOWrapper; skip those.
        if isinstance(stream, io.TextIOWrapper) and stream.errors == "strict":
            with contextlib.suppress(ValueError, OSError):
                stream.reconfigure(errors="backslashreplace")


_force_utf8_output()


def _version_callback(value: bool) -> None:
    """Print version and exit when --version is passed."""
    if value:
        typer.echo(f"envdrift {__version__}")
        raise typer.Exit()


app = typer.Typer(
    name="envdrift",
    help="Prevent environment variable drift with Pydantic schema validation.",
    no_args_is_help=True,
)


@app.callback()
def main(
    _version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            help="Show version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """Envdrift - Environment variable management and secret scanning."""
    pass


app.command()(validate)
app.command()(diff)
app.command("encrypt", epilog=ENCRYPT_HELP_EPILOG)(encrypt_cmd)
app.command("decrypt")(decrypt_cmd)
app.command("init")(init_cmd)
app.command()(guard)
app.command()(hook)
app.command("pre-push-check", hidden=True)(pre_push_check)
app.command()(sync)
app.command(help=PULL_HELP)(pull)
app.command(help=LOCK_HELP)(lock)
app.command("vault-push", help=VAULT_PUSH_HELP)(vault_push)
app.command("vault-pull", help=VAULT_PULL_HELP)(vault_pull)
app.command()(version_cmd)

# Partial encryption commands
app.command("push")(push_cmd)
app.command("pull-partial")(pull_partial_cmd)

# Agent commands
app.add_typer(agent_app, name="agent")

# Install commands
app.add_typer(install_app, name="install")

if __name__ == "__main__":
    app()

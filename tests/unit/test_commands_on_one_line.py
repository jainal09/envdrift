"""A command envdrift prints for the user to run is never broken across lines (#1101).

Rich breaks a line wider than the terminal by writing a newline at a space, and a command
copied from the terminal took that newline along: the shell ran its first half, or got a
quoted path with a newline in it. Each test runs the real CLI at a narrow width and reads
each command from the raw output, where a broken one holds a newline. ``shlex.split`` reads
the POSIX single quotes and the Windows double quotes the commands are printed in alike.
The integration twin, ``test_commands_on_one_line_e2e``, pastes such commands into a shell.
"""

from __future__ import annotations

import io
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console
from rich.text import Text
from typer.testing import CliRunner

import envdrift.agent.registry as registry_module
from envdrift.cli import app
from envdrift.cli_commands import agent as agent_command
from envdrift.core.schema import SchemaMetadata
from envdrift.core.validator import ValidationResult
from envdrift.output import rich as rich_output
from envdrift.scanner.base import EXIT_CRITICAL_FINDINGS, EXIT_OPERATIONAL_ERROR

runner = CliRunner()

NARROW = 40

_SOPS_FILE = (
    "DB_PASSWORD=ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n"
    "sops_age__list_0__map_recipient=age1abc\n"
    "sops_lastmodified=2026-06-01T00:00:00Z\n"
    "sops_mac=ENC[AES256_GCM,data:mac,iv:def,tag:ghi,type:str]\n"
    "sops_unencrypted_suffix=_unencrypted\n"
    "sops_version=3.13.1\n"
)

_GIT = ["git", "-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
_GIT += ["-c", "commit.gpgsign=false"]


def _invoke(*args: str):
    return runner.invoke(app, list(args), env={"COLUMNS": str(NARROW)})


def _commands(text: str) -> list[str]:
    """The commands written in backticks in ``text`` as printed: a broken one holds a newline.

    ``shlex.split`` reads a newline between two words as a space, so each test checks for
    the newline itself too.
    """
    return [command for command in re.findall(r"`([^`]+)`", text) if " " in command]


def _git(cwd: Path, *args: str) -> None:
    subprocess.run([*_GIT, *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The cwd, with a folder whose name holds a space."""
    (tmp_path / "my services dir").mkdir()
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_print_error_keeps_a_command_on_one_line(monkeypatch: pytest.MonkeyPatch) -> None:
    """The prose is still broken at the width, but never inside the command."""
    out = io.StringIO()
    narrow = Console(file=out, width=NARROW, color_system=None)
    monkeypatch.setattr(rich_output, "diagnostic_console", narrow)
    command = "envdrift decrypt 'my services dir/.env.production' --backend sops"

    rich_output.print_error(f"It is already encrypted. Decrypt it first with `{command}`.")

    lines = out.getvalue().splitlines()
    assert f"`{command}`." in lines, out.getvalue()
    assert all(len(line) <= NARROW for line in lines if command not in line), lines


@pytest.mark.parametrize(
    ("printer", "target"),
    [
        (rich_output.print_success, "console"),
        (rich_output.print_warning, "diagnostic_console"),
        (rich_output.print_error, "diagnostic_console"),
    ],
)
def test_a_stand_in_console_receives_the_message_as_text(
    monkeypatch: pytest.MonkeyPatch, printer, target: str
) -> None:
    """Width is read when Rich renders, so a stand-in console sees the message as text."""
    stand_in = MagicMock()
    monkeypatch.setattr(rich_output, target, stand_in)

    printer("run `git add .` now")

    (call,) = stand_in.print.call_args_list
    assert "run `git add .` now" in str(call.args[0])
    assert "run `git add .` now" in repr(call)
    assert call.kwargs == {"soft_wrap": True}


def test_the_cross_backend_refusal_prints_its_command_on_one_line(project: Path) -> None:
    env_file = Path("my services dir") / ".env.production"
    env_file.write_text(_SOPS_FILE, encoding="utf-8")

    result = _invoke("encrypt", str(env_file), "--backend", "dotenvx")

    assert result.exit_code == 1, result.output
    (decrypt,) = [c for c in _commands(result.output) if "decrypt" in c]
    assert "\n" not in decrypt, result.output
    assert shlex.split(decrypt) == ["envdrift", "decrypt", str(env_file), "--backend", "sops"]


def test_the_guard_fetch_hint_prints_its_command_on_one_line(project: Path) -> None:
    _git(project, "init", "-q")
    _git(project, "commit", "-q", "--allow-empty", "-m", "init")
    base = "feature/a-rather-long-branch-name"

    result = _invoke("guard", "--native-only", "--pr-base", base)

    assert result.exit_code == EXIT_OPERATIONAL_ERROR, result.output
    (fetch,) = [c for c in _commands(result.output) if "fetch" in c]
    assert "\n" not in fetch, result.output
    assert shlex.split(fetch) == ["git", "fetch", "origin", base]


def test_the_hook_install_advice_prints_its_command_on_one_line(project: Path) -> None:
    (project / ".pre-commit-config.yaml").write_text(
        "repos: [{repo: local, hooks: []}]\n", encoding="utf-8"
    )

    result = _invoke("hook", "--install")

    assert result.exit_code == 1, result.output
    commands = _commands(result.output)
    assert len(commands) == 2, result.output  # the error, and the hint after it
    assert all(command == "envdrift hook --config" for command in commands), commands


def test_guard_prints_each_suggested_command_on_one_line(project: Path) -> None:
    """The finding's untrack command and the remediation hints were broken at 40 columns."""
    _git(project, "init", "-q")
    keys = project / "my services dir" / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    _git(project, "add", "--force", "my services dir/.env.keys")

    result = _invoke("guard", "--native-only", ".")

    assert result.exit_code == EXIT_CRITICAL_FINDINGS, result.output
    (untrack,) = [c for c in _commands(result.output) if "rm --cached" in c]
    assert "\n" not in untrack, result.output
    assert shlex.split(untrack)[-1].endswith(".env.keys"), untrack
    lines = result.output.splitlines()
    assert "  - To scan git history: envdrift guard --history" in lines, result.output
    assert "  - For unencrypted .env files: envdrift encrypt <file>" in lines, result.output


def test_a_long_line_of_text_is_still_broken_at_the_width() -> None:
    """Only a command is kept whole: the prose of a message wraps as Rich wraps it."""
    out = io.StringIO()
    console = Console(file=out, width=NARROW, color_system=None)
    prose = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi"

    rich_output.print_message(Text(prose), console)

    lines = out.getvalue().splitlines()
    assert len(lines) > 1
    assert all(len(line) <= NARROW for line in lines), lines
    assert " ".join(lines) == prose


def test_the_agent_install_commands_print_on_one_line(tmp_path: Path) -> None:
    """``Run manually: <agent> install`` and ``<agent> start`` were broken at the path.

    The download, checksum and auto-start are stood in for, as in the install tests; the
    printing is real.
    """
    binary = tmp_path / ("a-long-folder-name-" * 3) / "envdrift-agent"
    binary.parent.mkdir()
    binary.write_bytes(b"bin")
    (binary.parent / "envdrift-agent.download").write_bytes(b"bin")
    version = MagicMock(returncode=0, stdout="v1.0.0")
    install = "envdrift.cli_commands.install"
    with (
        patch("shutil.which", return_value=None),
        patch(f"{install}._detect_platform", return_value="linux-amd64"),
        patch(f"{install}._get_install_path", return_value=binary),
        patch(f"{install}._download_binary", return_value=True),
        patch(f"{install}._resolve_agent_release_url", return_value=("https://b", "https://b/c")),
        patch(f"{install}._verify_checksum", return_value=True),
        patch("subprocess.run", return_value=version),
        patch(f"{install}._run_agent_install", return_value=False),
        patch("envdrift.config.find_config", return_value=None),
    ):
        result = _invoke("install", "agent", "--skip-register")

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert f"  Run manually: {binary} install" in lines, result.output
    assert f"  {binary} start" in lines, result.output


def test_lock_prints_the_command_in_an_error_on_one_line(monkeypatch: pytest.MonkeyPatch) -> None:
    """lock names each refused file on its line, then again in its list of errors."""
    from envdrift.cli_commands import sync_lock_helpers as lock

    out = io.StringIO()
    monkeypatch.setattr(lock, "console", Console(file=out, width=NARROW, color_system=None))
    command = "git -C 'my services dir' rm --cached -- .env.keys"
    error = f"git tracks .env.keys, so `git add .` would stage it. Run `{command}` now."

    lock._print_line("  [red]![/red] {} [red]- error: {}[/red]", "my services dir", error)
    lock._print_lock_issue_group("Errors", "red", [f"my services dir: {error}"])

    commands = _commands(out.getvalue())
    assert commands == ["git add .", command, "git add .", command], out.getvalue()


def test_guard_json_carries_each_command_whole_at_any_width(project: Path) -> None:
    """--json is not laid out for a terminal: narrow or not, it parses and holds the command."""
    _git(project, "init", "-q")
    _git(project, "commit", "-q", "--allow-empty", "-m", "init")
    keys = project / "my services dir" / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    _git(project, "add", "--force", "my services dir/.env.keys")

    found = _invoke("guard", "--native-only", "--json", ".")
    refused = _invoke("guard", "--native-only", "--json", "--pr-base", "feature/a-long-name")

    assert found.exit_code == EXIT_CRITICAL_FINDINGS, found.output
    (finding,) = json.loads(found.stdout)["findings"]
    (untrack,) = _commands(finding["description"])
    assert "\n" not in untrack, finding["description"]
    assert shlex.split(untrack)[-1].endswith(".env.keys"), untrack
    assert refused.exit_code == EXIT_OPERATIONAL_ERROR, refused.output
    assert _commands(json.loads(refused.stdout)["error"]) == [
        "git fetch origin feature/a-long-name"
    ]


def test_a_backtick_in_the_path_does_not_break_the_command(project: Path) -> None:
    """The command ended at the backtick in its quoted path, and the rest was broken."""
    env_file = Path("my` services dir") / ".env.production"
    env_file.parent.mkdir()
    env_file.write_text(_SOPS_FILE, encoding="utf-8")

    result = _invoke("encrypt", str(env_file), "--backend", "dotenvx")

    assert result.exit_code == 1, result.output
    # Read up to the closing backtick by its words, which a broken command splits too.
    found = re.search(r"`(envdrift\s+decrypt\s.*?--backend\s+sops)`", result.output, re.S)
    assert found, result.output
    decrypt = found[1]
    assert "\n" not in decrypt, result.output
    assert shlex.split(decrypt) == ["envdrift", "decrypt", str(env_file), "--backend", "sops"]


def test_the_hook_install_advice_without_pyyaml_prints_its_command_on_one_line(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without PyYAML, ``hook --install`` stops and points to ``envdrift hook --config``."""
    monkeypatch.setitem(sys.modules, "yaml", None)  # how Python marks a module it cannot import

    result = _invoke("hook", "--install")

    assert result.exit_code == 1, result.output
    assert "Pre-commit integration not available" in " ".join(result.output.split())
    assert _commands(result.output) == ["envdrift hook --config"], result.output


@pytest.fixture
def no_projects(tmp_path: Path):
    """An empty agent registry, in place of the user's own."""
    registry_module._registry = registry_module.ProjectRegistry(tmp_path / "projects.json")
    yield
    registry_module._registry = None


@pytest.fixture
def broken_agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An ``envdrift-agent`` on PATH that is no program, so it cannot run."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("envdrift-agent", "envdrift-agent.exe"):
        agent = bin_dir / name
        agent.write_bytes(b"\x00 not a program \x00")
        agent.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


@pytest.mark.usefixtures("no_projects", "broken_agent")
@pytest.mark.parametrize(
    ("args", "line"),
    [
        (["agent", "status"], "   Run envdrift install agent --force to reinstall it"),
        (["install", "check"], "  Run: envdrift install agent --force to reinstall"),
    ],
    ids=["agent-status", "install-check"],
)
def test_the_reinstall_hint_for_a_broken_agent_prints_on_one_line(
    args: list[str], line: str
) -> None:
    """At 30 columns Rich broke the hint between ``agent`` and ``--force``."""
    result = runner.invoke(app, args, env={"COLUMNS": "30"})

    assert result.exit_code == 0, result.output
    assert line in result.output.splitlines(), result.output


@pytest.mark.usefixtures("no_projects")
def test_the_agent_register_hint_prints_on_one_line() -> None:
    result = runner.invoke(app, ["agent", "list"], env={"COLUMNS": "30"})

    assert result.exit_code == 0, result.output
    assert "  envdrift agent register [PATH]" in result.output.splitlines(), result.output


@pytest.mark.parametrize(
    ("state", "line"),
    [
        ("stopped", "   Run envdrift-agent start to start it"),
        ("not_installed", "   Run envdrift install agent to install it"),
        ("broken", "   Run envdrift install agent --force to reinstall it"),
        ("error", "   Run envdrift-agent status for details"),
    ],
)
def test_each_agent_status_hint_prints_on_one_line(
    monkeypatch: pytest.MonkeyPatch, state: str, line: str
) -> None:
    """At 18 columns Rich broke every one of these commands."""
    out = io.StringIO()
    monkeypatch.setattr(agent_command, "console", Console(file=out, width=18, color_system=None))

    agent_command._report_agent_state(state, None, None)

    assert line in out.getvalue().splitlines(), out.getvalue()


def test_validate_points_to_encrypt_check_on_one_line(monkeypatch: pytest.MonkeyPatch) -> None:
    """At 30 columns Rich broke ``'envdrift encrypt --check'`` in two."""
    out = io.StringIO()
    monkeypatch.setattr(rich_output, "console", Console(file=out, width=30, color_system=None))
    result = ValidationResult(valid=True, unencrypted_secrets={"API_KEY"})

    rich_output.print_validation_result(
        result, Path(".env"), SchemaMetadata(class_name="Settings", module_path="app")
    )

    lines = out.getvalue().splitlines()
    assert any("'envdrift encrypt --check'" in line for line in lines), out.getvalue()


@pytest.mark.parametrize(
    "notice",
    [
        lambda partial: partial._print_plaintext_notice(1, 1, []),
        lambda partial: partial._print_unprotected_warning(1, 0, []),
    ],
    ids=["plaintext-notice", "no-protection-warning"],
)
def test_the_pull_notice_keeps_envdrift_push_whole_at_19_columns(
    monkeypatch: pytest.MonkeyPatch, notice
) -> None:
    """A box fits its text to its own width: docs/cli/index.md names the width it needs."""
    from envdrift.cli_commands import partial

    out = io.StringIO()
    monkeypatch.setattr(partial, "console", Console(file=out, width=19, color_system=None))

    notice(partial)

    assert any("envdrift push" in line for line in out.getvalue().splitlines()), out.getvalue()


def _whole(output: str, command: str) -> bool:
    """Whether ``command`` is printed on one line of ``output``, whole."""
    return any(command in line for line in output.splitlines())


def _narrow(monkeypatch: pytest.MonkeyPatch, module: object, width: int) -> io.StringIO:
    """Point ``module``'s console at a real console ``width`` columns wide; return its output."""
    out = io.StringIO()
    monkeypatch.setattr(module, "console", Console(file=out, width=width, color_system=None))
    return out


_LOCK_CONFIG = """\
[vault]
provider = "azure"

[vault.azure]
vault_url = "https://dummy.vault.azure.net/"

[vault.sync]
default_vault_name = "dummy"

[[vault.sync.mappings]]
secret_name = "unused"
folder_path = "."
environment = "production"

[partial_encryption]
enabled = true

[[partial_encryption.environments]]
name = "production"
clear_file = ".env.production.clear"
secret_file = ".env.production.secret"
combined_file = ".env.production"
"""


def test_lock_check_names_the_partial_encryption_commands_whole(project: Path) -> None:
    """``lock --check`` skipped the combined file and broke ``envdrift lock --all`` in two."""
    _git(project, "init", "-q")
    (project / "envdrift.toml").write_text(_LOCK_CONFIG, encoding="utf-8")
    (project / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    (project / ".env.production.secret").write_text("API_KEY=x\n", encoding="utf-8")
    (project / ".env.production").write_text("DEBUG=false\nAPI_KEY=x\n", encoding="utf-8")

    result = runner.invoke(app, ["lock", "--check"], env={"COLUMNS": "40"})

    assert result.exit_code == 0, result.output
    assert "for partial encryption" in " ".join(result.output.split()), result.output
    assert _whole(result.output, "envdrift lock --all"), result.output
    assert _whole(result.output, "envdrift push"), result.output


def test_the_agent_register_hint_after_a_locked_registry_is_whole(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The registry was locked: the hint broke ``envdrift agent register`` at 20 columns."""
    import typer

    from envdrift.agent import registry
    from envdrift.cli_commands import install

    def locked() -> tuple[bool, str]:
        raise registry.RegistryLockError("the registry is locked by another envdrift process")

    monkeypatch.setattr(registry, "register_project", locked)
    (project / "envdrift.toml").write_text("[encryption]\n", encoding="utf-8")
    out = _narrow(monkeypatch, install, 20)

    with pytest.raises(typer.Exit) as exited:
        install._register_current_project()

    assert exited.value.exit_code == 1
    assert _whole(out.getvalue(), "envdrift agent register"), out.getvalue()


def test_push_points_to_pull_partial_whole(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """After a secrets-only push, the hint broke ``'envdrift pull-partial'`` at 20 columns.

    The configuration and the encryption are stood in for, as in ``test_partial_cli``.
    """
    from types import SimpleNamespace

    env_config = SimpleNamespace(
        name="production",
        secrets_only=True,
        secrets_dir=str(tmp_path / "secrets"),
        pattern=".env*",
        combined_file="",
    )
    config = SimpleNamespace(
        partial_encryption=SimpleNamespace(enabled=True, environments=[env_config])
    )
    partial = "envdrift.cli_commands.partial"
    monkeypatch.setattr(f"{partial}.load_config", lambda: config)
    monkeypatch.setattr(
        f"{partial}.push_secrets_only",
        lambda _env, check=False: {"encrypted": 3, "already_encrypted": 0, "in_sync": False},
    )
    monkeypatch.setattr(f"{partial}.ensure_gitignore_entries", lambda _paths: [])

    result = runner.invoke(app, ["push"], env={"COLUMNS": "20"})

    assert result.exit_code == 0, result.output
    assert _whole(result.output, "'envdrift pull-partial'"), result.output


def _lock_partial_context() -> Any:
    """A stand-in for lock's partial-encryption context: the counters the code under test sets."""
    from types import SimpleNamespace

    state = SimpleNamespace(errors=[], warnings=[], error_count=0)
    partial = SimpleNamespace(secrets_only_skipped=0, secrets_only_pending=[])
    return SimpleNamespace(state=state, partial=partial)


def test_lock_all_names_the_command_that_lifts_a_kept_mark_whole(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The error of a skip-worktree mark git kept broke its ``git update-index`` command."""
    from envdrift.cli_commands import sync_lock_partial
    from envdrift.core import partial_encryption

    secret = tmp_path / ".env.production.secret"
    error = partial_encryption.SkipWorktreeKeptError.for_file(secret, tmp_path / "index.lock")

    def kept(_env_config: object) -> None:
        raise error

    monkeypatch.setattr(partial_encryption, "encrypt_secret_file", kept)
    out = _narrow(monkeypatch, sync_lock_partial, 40)
    context = _lock_partial_context()

    sync_lock_partial._encrypt_partial_secret(object(), secret, context)

    (command,) = [c for c in _commands(str(error)) if "update-index" in c]
    assert _whole(out.getvalue(), command), out.getvalue()
    assert context.state.error_count == 1


def test_lock_all_names_envdrift_push_for_a_secrets_only_environment_whole(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A secrets-only environment's skip line broke ``'envdrift push'`` in two."""
    from types import SimpleNamespace

    from envdrift.cli_commands import sync_lock_partial
    from envdrift.core import partial_encryption

    monkeypatch.setattr(
        partial_encryption, "push_secrets_only", lambda _env, check=False: {"encrypted": 0}
    )
    # At 60 columns the line broke between 'envdrift and push'.
    out = _narrow(monkeypatch, sync_lock_partial, 60)
    env_config = SimpleNamespace(name="production", secrets_dir=Path("my-secrets"))

    sync_lock_partial._lock_secrets_only_environment(env_config, _lock_partial_context())

    assert _whole(out.getvalue(), "'envdrift push'"), out.getvalue()


def _vault_pull_refusal(monkeypatch: pytest.MonkeyPatch, width: int) -> str:
    import typer

    from envdrift.cli_commands import vault_keys

    out = _narrow(monkeypatch, vault_keys, width)
    with pytest.raises(typer.Exit):
        vault_keys._refuse_pull_overwrite(Path("my services dir") / ".env.keys", "KEY")
    return out.getvalue()


def _missing_dotenvx(monkeypatch: pytest.MonkeyPatch, width: int) -> str:
    from envdrift.cli_commands import encryption
    from envdrift.encryption.dotenvx import DotenvxEncryptionBackend

    out = _narrow(monkeypatch, encryption, width)
    monkeypatch.setattr(rich_output, "diagnostic_console", Console(file=io.StringIO(), width=width))
    encryption._report_not_installed(DotenvxEncryptionBackend())
    return out.getvalue()


def _missing_gitleaks(monkeypatch: pytest.MonkeyPatch, width: int) -> str:
    """guard's notice for a scanner that is not installed, with the command that installs it."""
    from envdrift.scanner import gitleaks
    from envdrift.scanner.base import AggregatedScanResult, ScanResult
    from envdrift.scanner.gitleaks import GitleaksNotFoundError, GitleaksScanner
    from envdrift.scanner.output import format_rich

    nowhere = Path(__file__).parent / "no-such-folder"
    monkeypatch.setenv("PATH", str(nowhere))
    monkeypatch.setattr(gitleaks, "get_gitleaks_path", lambda: nowhere / "gitleaks")
    with pytest.raises(GitleaksNotFoundError) as missing:
        GitleaksScanner(auto_install=False)._find_binary()
    message = str(missing.value)
    result = AggregatedScanResult(
        results=[ScanResult(scanner_name="gitleaks", error=message)],
        total_findings=0,
        unique_findings=[],
        scanners_used=["gitleaks"],
        total_duration_ms=1,
    )
    console = Console(record=True, force_terminal=False, color_system=None, width=width)
    format_rich(result, console)
    return console.export_text()


def _missing_boto3(monkeypatch: pytest.MonkeyPatch, width: int) -> str:
    from envdrift.vault import aws

    out = io.StringIO()
    monkeypatch.setattr(rich_output, "diagnostic_console", Console(file=out, width=width))
    monkeypatch.setattr(aws, "AWS_AVAILABLE", False)  # what the module records without boto3
    with pytest.raises(ImportError) as missing:
        aws._get_boto3()
    rich_output.print_error(str(missing.value))
    return out.getvalue()


@pytest.mark.parametrize(
    ("printer", "width", "command"),
    [
        (_vault_pull_refusal, 36, "envdrift vault-push"),
        (_missing_dotenvx, 60, 'curl -sfS "https://dotenvx.sh?directory=$HOME/.local/bin" | sh'),
        (_missing_gitleaks, 34, "brew install gitleaks"),
        (_missing_boto3, 30, "pip install envdrift[aws]"),
    ],
    ids=["vault-pull-refusal", "install-instructions", "guard-scanner-error", "vault-extra"],
)
def test_each_printed_install_or_recovery_command_is_whole(
    monkeypatch: pytest.MonkeyPatch, printer, width: int, command: str
) -> None:
    """The commands the sweep found printed through plain Rich, or unmarked, at a narrow width."""
    output = printer(monkeypatch, width)

    assert _whole(output, command), output

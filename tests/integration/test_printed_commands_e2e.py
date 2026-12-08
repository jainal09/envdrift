"""The commands envdrift prints run as printed, pasted into a shell (#1000).

Each test runs the real ``envdrift`` CLI as a subprocess in a folder whose name holds a
space, takes the command it suggests from its output, and runs that command with ``sh``
exactly as printed. ``envdrift`` there is a shim on ``PATH`` that runs the CLI under
test; dotenvx and git are the real binaries. The commands are printed for a POSIX shell
here, so the tests skip on Windows, where ``tests/unit/test_printed_command_words.py``
checks the double-quoted words that cmd.exe and PowerShell read.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.name == "nt" or shutil.which("sh") is None, reason="runs the commands in a POSIX shell"
    ),
]

needs_dotenvx = pytest.mark.skipif(shutil.which("dotenvx") is None, reason="needs dotenvx")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture
def shell_env(tmp_path: Path, integration_env: dict[str, str]) -> dict[str, str]:
    """The environment a pasted command runs in: ``envdrift`` is the CLI under test."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "envdrift"
    shim.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -m envdrift "$@"\n')
    shim.chmod(0o755)
    env = dict(integration_env)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    # Wide enough that no suggested command is wrapped onto a second line.
    env["COLUMNS"] = "500"
    return env


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "my project"
    (root / "my dir").mkdir(parents=True)
    return root


def _envdrift(env: dict[str, str], cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603
        [sys.executable, "-m", "envdrift", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _paste(command: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run ``command`` as a user who pastes it into a shell would."""
    return subprocess.run(  # nosec B603, B607
        ["sh", "-c", command],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    identity = ["-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
    return subprocess.run(  # nosec B603, B607
        ["git", *identity, "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def _line_after(text: str, label: str) -> str:
    for line in text.splitlines():
        if label in line:
            return line.split(label, 1)[1].strip()
    raise AssertionError(f"no line holds {label!r}:\n{text}")


def _between(text: str, start: str, end: str) -> str:
    """The command written between ``start`` and ``end``, without the quotes around it."""
    command = text.split(start, 1)[1].split(end, 1)[0]
    if len(command) > 1 and command[0] == command[-1] and command[0] in "`'":
        return command[1:-1]
    return command


def _write_secret(path: Path) -> None:
    path.write_text("API_KEY=" + "sk_" + "live_" + "abcdef1234567890\n", encoding="utf-8")


@needs_dotenvx
def test_encrypt_check_advice_encrypts_the_file_it_names(
    project: Path, shell_env: dict[str, str]
) -> None:
    """The #1000 repro: the advice ran ``envdrift encrypt my`` with ``dir/.env.production``."""
    env_file = project / "my dir" / ".env.production"
    _write_secret(env_file)

    check = _envdrift(shell_env, project, "encrypt", "my dir/.env.production", "--check")
    assert check.returncode == 1, check.stdout + check.stderr
    pasted = _paste(_line_after(check.stdout, "Run:"), shell_env, project)

    assert pasted.returncode == 0, pasted.stdout + pasted.stderr
    assert "encrypted:" in env_file.read_text(encoding="utf-8")


@needs_dotenvx
def test_encrypt_check_advice_runs_as_printed_in_a_narrow_terminal(
    project: Path, shell_env: dict[str, str]
) -> None:
    """At 80 columns Rich broke the ``Run:`` command inside its path, so it ran without it."""
    folder = "my " + "x" * 70
    env_file = project / folder / ".env.production"
    env_file.parent.mkdir()
    _write_secret(env_file)
    narrow = {**shell_env, "COLUMNS": "80"}

    check = _envdrift(narrow, project, "encrypt", f"{folder}/.env.production", "--check")
    assert check.returncode == 1, check.stdout + check.stderr
    pasted = _paste(_line_after(check.stdout, "Run:"), shell_env, project)

    assert pasted.returncode == 0, pasted.stdout + pasted.stderr
    assert "encrypted:" in env_file.read_text(encoding="utf-8")


@needs_dotenvx
@needs_git
def test_guard_advice_runs_on_the_files_it_names(project: Path, shell_env: dict[str, str]) -> None:
    """``git rm --cached .env.keys`` named no file for a key file in another folder."""
    _git(project, "init", "-q")
    env_file = project / "my dir" / ".env.production"
    _write_secret(env_file)
    (project / "my svc").mkdir()
    (project / "my svc" / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8"
    )
    _git(project, "add", "--force", "my svc/.env.keys")

    scan = _envdrift(shell_env, project, "guard", "--native-only", "--json", ".")
    assert scan.returncode == 1, scan.stdout + scan.stderr
    findings = {f["rule_id"]: f["description"] for f in json.loads(scan.stdout)["findings"]}
    encrypt = _between(findings["unencrypted-env-file"], "Run ", " before committing.")
    untrack = _between(findings["committed-private-key"], "remove it from git (", "),")

    encrypted = _paste(encrypt, shell_env, project)
    untracked = _paste(untrack, shell_env, project)

    assert encrypted.returncode == 0, encrypted.stdout + encrypted.stderr
    assert "encrypted:" in env_file.read_text(encoding="utf-8")
    assert untracked.returncode == 0, untracked.stdout + untracked.stderr
    assert _git(project, "ls-files").stdout == ""
    assert (project / "my svc" / ".env.keys").exists()


@needs_git
@pytest.mark.parametrize("through", ["link", "linked folder"])
def test_guard_untrack_advice_runs_through_a_symlink(
    project: Path, shell_env: dict[str, str], through: str
) -> None:
    """Through a symlink, the command named a path git does not track, and matched no file.

    Below a symlinked scan path, guard renamed the path in the command to the one it shows,
    through the link (#1122): the command runs git in the key file's own folder instead.
    """
    _git(project, "init", "-q")
    keys = project / "my svc" / ".env.keys"
    keys.parent.mkdir()
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    _git(project, "add", "--force", "my svc/.env.keys")
    if through == "link":
        (project / "alias").mkdir()
        (project / "alias" / ".env.keys").symlink_to(keys)
    else:
        (project / "alias").symlink_to(keys.parent, target_is_directory=True)

    scan = _envdrift(shell_env, project, "guard", "--native-only", "--json", "alias")
    assert scan.returncode == 1, scan.stdout + scan.stderr
    findings = {f["rule_id"]: f["description"] for f in json.loads(scan.stdout)["findings"]}
    untrack = _between(findings["committed-private-key"], "remove it from git (", "),")
    untracked = _paste(untrack, shell_env, project)

    assert untracked.returncode == 0, untracked.stdout + untracked.stderr
    assert _git(project, "ls-files").stdout == ""
    assert keys.exists()


@needs_git
def test_guard_untrack_advice_runs_in_a_submodule(
    project: Path, shell_env: dict[str, str], tmp_path: Path
) -> None:
    """#1122: git refused ``git rm --cached 'my sub/.env.keys'`` from the superproject."""
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    _git(upstream, "init", "-q")
    (upstream / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8"
    )
    _git(upstream, "add", "--force", ".env.keys")
    _git(upstream, "commit", "-q", "-m", "keys")
    _git(project, "init", "-q")
    # git refuses to clone a local submodule otherwise.
    _git(
        project,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(upstream),
        "my sub",
    )

    scan = _envdrift(shell_env, project, "guard", "--native-only", "--json", "my sub")
    assert scan.returncode == 1, scan.stdout + scan.stderr
    findings = {f["rule_id"]: f["description"] for f in json.loads(scan.stdout)["findings"]}
    untrack = _between(findings["committed-private-key"], "remove it from git (", "),")
    untracked = _paste(untrack, shell_env, project)

    assert untracked.returncode == 0, untracked.stdout + untracked.stderr
    assert _git(project / "my sub", "ls-files").stdout == ""
    assert (project / "my sub" / ".env.keys").exists()


@needs_git
def test_guard_staged_untrack_advice_runs_after_its_folder_is_deleted(
    project: Path, shell_env: dict[str, str]
) -> None:
    """The staged key file's folder is deleted since: ``git -C 'my svc'`` cannot enter it.

    The command runs git in the nearest folder that still exists, so the key leaves the index.
    """
    _git(project, "init", "-q")
    keys = project / "my svc" / ".env.keys"
    keys.parent.mkdir()
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    _git(project, "add", "--force", "--", "my svc/.env.keys")
    shutil.rmtree(keys.parent)

    scan = _envdrift(shell_env, project, "guard", "--native-only", "--json", "--staged")
    assert scan.returncode == 1, scan.stdout + scan.stderr
    findings = {f["rule_id"]: f["description"] for f in json.loads(scan.stdout)["findings"]}
    untrack = _between(findings["committed-private-key"], "remove it from git (", "),")
    untracked = _paste(untrack, shell_env, project)

    assert untracked.returncode == 0, untracked.stdout + untracked.stderr
    assert _git(project, "ls-files").stdout == ""


@needs_git
@pytest.mark.parametrize("folder", ["my svc", "."], ids=["in-a-folder", "at-the-root"])
def test_guard_staged_untrack_advice_runs_on_the_staged_file(
    project: Path, shell_env: dict[str, str], folder: str
) -> None:
    """``guard --staged`` scans a copy of the staged key file in a temporary folder.

    That folder is deleted after the scan, so the command runs git in the staged file's
    folder, never in the copy's (#1122).
    """
    _git(project, "init", "-q")
    keys = project / folder / ".env.keys"
    keys.parent.mkdir(exist_ok=True)
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    _git(project, "add", "--force", "--", (Path(folder) / ".env.keys").as_posix())

    scan = _envdrift(shell_env, project, "guard", "--native-only", "--json", "--staged")
    assert scan.returncode == 1, scan.stdout + scan.stderr
    findings = {f["rule_id"]: f["description"] for f in json.loads(scan.stdout)["findings"]}
    untrack = _between(findings["committed-private-key"], "remove it from git (", "),")
    untracked = _paste(untrack, shell_env, project)

    assert untracked.returncode == 0, untracked.stdout + untracked.stderr
    assert _git(project, "ls-files").stdout == ""
    assert keys.exists()


def test_init_next_command_validates_the_new_schema(
    project: Path, shell_env: dict[str, str]
) -> None:
    """``--schema my settings:Settings`` gave ``validate`` an extra argument, and it failed."""
    (project / "my app.env").write_text("APP_NAME=shop\n", encoding="utf-8")
    (project / "my out").mkdir()

    init = _envdrift(shell_env, project, "init", "my app.env", "-o", "my out/my settings.py")
    assert init.returncode == 0, init.stdout + init.stderr
    pasted = _paste(_line_after(init.stdout, "validate your .env against it —"), shell_env, project)

    assert pasted.returncode == 0, pasted.stdout + pasted.stderr
    assert "Validation PASSED" in pasted.stdout

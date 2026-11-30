"""The commands envdrift prints on Windows, pasted into cmd.exe and PowerShell (#1000).

``test_printed_commands_e2e.py`` pastes the commands into ``sh`` and skips on Windows.
Here the real ``envdrift`` CLI prints a command for cmd.exe and PowerShell, and each test
runs it as a user who pastes it into the shell would: cmd.exe reads it from a batch file
and PowerShell from an encoded command, so no command line of the shell's own changes it
on the way in. git is the real Git for Windows.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.name != "nt", reason="pastes the commands into cmd.exe and PowerShell"),
    pytest.mark.skipif(shutil.which("git") is None, reason="needs git"),
]

# A branch name git allows and a Windows file name does not, so a packed ref holds it.
_REF = 'release"blue'


def _git(cwd: Path, *args: str) -> str:
    identity = ["-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
    return subprocess.run(  # nosec B603, B607
        ["git", *identity, "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def clone(tmp_path: Path) -> tuple[Path, str]:
    """A repository whose ``origin`` has the branch ``release"blue``, and that branch's commit."""
    origin, repo = tmp_path / "origin.git", tmp_path / "clone"
    _git(tmp_path, "init", "-q", "--bare", str(origin))
    _git(tmp_path, "init", "-q", str(repo))
    (repo / "README").write_text("x\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "commit", "-q", "-m", "init")
    commit = _git(repo, "rev-parse", "HEAD")
    _git(repo, "push", "-q", str(origin), "HEAD:refs/heads/main")
    (origin / "packed-refs").write_bytes(f"{commit} refs/heads/{_REF}\n".encode())
    # A URL and no refspec: a fetch writes FETCH_HEAD alone, not a remote-tracking ref named
    # release"blue, which Windows cannot name either.
    _git(repo, "config", "remote.origin.url", str(origin))
    return repo, commit


def _printed_fetch(repo: Path, env: dict[str, str]) -> str:
    """The fetch guard suggests for a base it cannot diff: ``origin/release"blue`` is no ref."""
    result = subprocess.run(  # nosec B603
        [sys.executable, "-m", "envdrift", "guard", "--pr-base", f"origin/{_REF}", "--json"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert result.returncode == 6, result.stdout + result.stderr
    error = json.loads(result.stdout)["error"]
    assert "Windows PowerShell 5.1" in error, error
    return error.split("(e.g. `", 1)[1].split("`)", 1)[0]


def _fetch_as_pasted(shell: str, command: str, repo: Path) -> str:
    """Run the fetch ``command`` as typed into ``shell``: the commit it fetched, or ""."""
    fetch_head = repo / ".git" / "FETCH_HEAD"
    fetch_head.unlink(missing_ok=True)
    if shell == "cmd":
        script = repo.parent / "pasted.cmd"
        script.write_bytes(f"@{command}\r\n".encode())
        argv = ["cmd.exe", "/d", "/c", str(script)]
    else:
        encoded = base64.b64encode(command.encode("utf-16-le")).decode()
        argv = [shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    # FETCH_HEAD, not the shell's exit code, says which ref git was asked for: a shell can
    # report a fetch that wrote progress to stderr as failed.
    subprocess.run(  # nosec B603
        argv, cwd=repo, stdin=subprocess.DEVNULL, capture_output=True, timeout=120
    )
    fetched = fetch_head.read_text(encoding="utf-8") if fetch_head.exists() else ""
    return fetched.split("\t", 1)[0]


@pytest.mark.parametrize(
    "shell",
    [
        "cmd",
        pytest.param(
            "pwsh", marks=pytest.mark.skipif(shutil.which("pwsh") is None, reason="needs pwsh")
        ),
    ],
)
def test_guard_fetch_advice_fetches_the_ref_it_names(
    clone: tuple[Path, str], integration_env: dict[str, str], shell: str
) -> None:
    """cmd.exe and PowerShell 7 pass the doubled quote in ``"release""blue"`` on as one."""
    repo, commit = clone
    fetch = _printed_fetch(repo, integration_env)

    assert fetch == 'git fetch origin "release""blue"'
    assert _fetch_as_pasted(shell, fetch, repo) == commit


@pytest.mark.skipif(shutil.which("powershell") is None, reason="needs Windows PowerShell")
def test_in_windows_powershell_5_1_the_note_fetches_the_ref(
    clone: tuple[Path, str], integration_env: dict[str, str]
) -> None:
    """5.1 passes the quote on unescaped, so git read ``releaseblue`` and fetched nothing.
    What the note says to write there, ``'release\\"blue'``, fetches the ref."""
    repo, commit = clone
    fetch = _printed_fetch(repo, integration_env)

    assert _fetch_as_pasted("powershell", fetch, repo) == ""
    assert _fetch_as_pasted("powershell", r"git fetch origin 'release\"blue'", repo) == commit

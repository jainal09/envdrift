"""``encrypt`` through a symlinked env file encrypts the link's target and keeps the link (#1028).

Before dotenvx runs, envdrift writes the file with its line endings normalized to LF.
It renamed a temp file over the path it was given, so a symlink became a regular file:
dotenvx encrypted that file, the target kept its plaintext, and ``encrypt`` said
``[OK] Encrypted``. If git tracks the target, the point of the link, ``git add`` staged
the plaintext. A file with LF endings needs no such write, so it was encrypted through
the link all along.

The tests run the real ``envdrift`` CLI, the real dotenvx binary and real git.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    pytest.mark.skipif(
        sys.platform == "win32", reason="symlink creation needs privileges on Windows"
    ),
]

# Built by concatenation so push protection never sees a whole secret literal.
_SECRET = "super-" + "secret-" + "value"
_LINK_TARGET = "../shared/production.secret"


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


@pytest.mark.parametrize("newline", ["\r\n", "\r", "\n"], ids=["crlf", "cr", "lf"])
def test_encrypt_writes_the_target_of_a_symlinked_env_file(
    git_repo: Path, integration_env: dict[str, str], envdrift_cmd: list[str], newline: str
) -> None:
    (git_repo / "shared").mkdir()
    (git_repo / "config").mkdir()
    target = git_repo / "shared" / "production.secret"
    target.write_bytes(f"JWT_SECRET={_SECRET}{newline}API=abc{newline}".encode())
    link = git_repo / "config" / ".env.production"
    try:
        link.symlink_to(Path(_LINK_TARGET))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")

    result = _run([*envdrift_cmd, "encrypt", "config/.env.production"], git_repo, integration_env)

    out = _flat(result)
    assert result.returncode == 0, out
    assert link.is_symlink(), "the link was replaced by a regular file"
    assert link.readlink() == Path(_LINK_TARGET)
    encrypted = target.read_text(encoding="utf-8")
    assert "JWT_SECRET=encrypted:" in encrypted, encrypted
    assert _SECRET not in encrypted, encrypted
    # The plaintext is not what git would stage, under either name.
    assert _run(["git", "add", "-A"], git_repo, integration_env).returncode == 0
    staged = _run(["git", "show", ":shared/production.secret"], git_repo, integration_env)
    assert staged.returncode == 0, _flat(staged)
    assert _SECRET not in staged.stdout
    assert "JWT_SECRET=encrypted:" in staged.stdout

    decrypt = _run([*envdrift_cmd, "decrypt", "config/.env.production"], git_repo, integration_env)

    assert decrypt.returncode == 0, _flat(decrypt)
    assert link.is_symlink()
    assert f"JWT_SECRET={_SECRET}\n" in target.read_text(encoding="utf-8")

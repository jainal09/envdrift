"""guard judges each finding by the line its scanner means, in a file with a lone ``\\r`` (#1049).

gitleaks, trufflehog, trivy, Infisical and git-secrets count a file's lines at ``\\n`` only, as git
does. The native scanner and detect-secrets also break a line at a lone ``\\r``. guard read every
finding's line the native way, so in ``PAD=x\\rPAD=y  # envdrift:ignore\\nAWS_ACCESS_KEY_ID=...``
gitleaks' line 2, the key, was read as ``PAD=y  # envdrift:ignore``, and its finding was dropped.
An encrypted value on that other line dropped it too, and an ignore comment on the key's own
line was missed.

Each test runs the real ``envdrift guard`` CLI as a subprocess with one real scanner, which skips
when that scanner is not installed (CI installs them). Secret-shaped values are built by
concatenation (push protection).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import pytest

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]

_AWS_KEY = "AKIA" + "QYLPMN5HHHFPZAM2"
# trufflehog's AWS detector wants the secret key too; its GitHub detector reports a token alone.
_GITHUB_TOKEN = "ghp_" + "Q8xZ2mK9vL4nR7tY1wB5cF3hJ6pD0sGq" + "Ab12"
_CIPHERTEXT = "encrypted:BEj2" + "Zq9yKxw0Lr3VtP8sN1mD5cH7aG4fU6eB2oI9kJ3lQ0wR5tY8uA1sD4f=="

_AWS = f"AWS_ACCESS_KEY_ID={_AWS_KEY}"
_GITHUB = f"GITHUB_TOKEN={_GITHUB_TOKEN}"


def _installed(binary: str) -> bool:
    return shutil.which(binary) is not None


def _detect_secrets_installed() -> bool:
    return importlib.util.find_spec("detect_secrets") is not None


class _Scanner(NamedTuple):
    """A scanner as the tests drive it."""

    name: str
    flag: str | None  # its guard flag; the native scanner always runs
    installed: Callable[[], bool]
    secret: str  # an assignment it reports
    splits_at_cr: bool  # it breaks a line at a lone \r

    def line_of_the_secret(self) -> int:
        """The secret's line in this module's layouts, as the scanner counts it."""
        return 3 if self.splits_at_cr else 2


_SCANNERS = [
    pytest.param(scanner, id=scanner.name)
    for scanner in (
        _Scanner("native", None, lambda: True, _AWS, True),
        _Scanner("detect-secrets", "--detect-secrets", _detect_secrets_installed, _AWS, True),
        _Scanner("gitleaks", "--gitleaks", lambda: _installed("gitleaks"), _AWS, False),
        _Scanner("trufflehog", "--trufflehog", lambda: _installed("trufflehog"), _GITHUB, False),
        _Scanner("trivy", "--trivy", lambda: _installed("trivy"), _AWS, False),
        _Scanner("infisical", "--infisical", lambda: _installed("infisical"), _AWS, False),
        _Scanner("git-secrets", "--git-secrets", lambda: _installed("git-secrets"), _AWS, False),
    )
]


def _lines_found(tmp_path: Path, content: str, scanner: _Scanner) -> list[int]:
    """The lines of ``scanner``'s findings that guard reports for ``app.env`` holding ``content``."""
    if not scanner.installed():
        pytest.skip(f"{scanner.name} is not installed (CI installs it)")
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "app.env").write_bytes(content.encode())
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{REPO_ROOT / 'src'}{os.pathsep}{env.get('PYTHONPATH', '')}"
    flags = [scanner.flag] if scanner.flag else []
    if scanner.flag != "--gitleaks":
        flags.append("--no-gitleaks")
    result = subprocess.run(
        [sys.executable, "-m", "envdrift.cli", "guard", "--no-auto-install", "--json", *flags]
        + ["app.env"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    report = json.loads(result.stdout)
    errors = [r.get("error") for r in report["scanner_results"] if r.get("error")]
    assert not errors, errors
    return [
        int(finding["line_number"])
        for finding in report["findings"]
        if finding["scanner"] == scanner.name and finding["line_number"] is not None
    ]


@pytest.mark.parametrize("scanner", _SCANNERS)
def test_an_ignore_comment_on_another_line_drops_no_finding(
    tmp_path: Path, scanner: _Scanner
) -> None:
    content = f"PAD=x\rPAD=y  # envdrift:ignore\n{scanner.secret}\n"

    assert _lines_found(tmp_path, content, scanner) == [scanner.line_of_the_secret()]


@pytest.mark.parametrize("scanner", _SCANNERS)
def test_an_ignore_comment_on_the_secret_s_own_line_drops_its_finding(
    tmp_path: Path, scanner: _Scanner
) -> None:
    content = f"PAD=x\r{scanner.secret}  # envdrift:ignore\nPAD=y\n"

    assert _lines_found(tmp_path, content, scanner) == []


@pytest.mark.parametrize("scanner", _SCANNERS)
def test_an_encrypted_value_on_another_line_drops_no_finding(
    tmp_path: Path, scanner: _Scanner
) -> None:
    content = f"PAD=x\rDB_PASSWORD={_CIPHERTEXT}\n{scanner.secret}\n"

    assert _lines_found(tmp_path, content, scanner) == [scanner.line_of_the_secret()]

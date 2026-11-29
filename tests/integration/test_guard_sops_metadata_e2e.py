"""guard does not flag SOPS's own metadata as a high-entropy secret (#1055).

A file SOPS encrypts for an age recipient holds that recipient's public key in its metadata:
``sops_age__list_0__map_recipient=age1...`` in a dotenv file, ``recipient: age1...`` in the
``sops:`` block of a YAML file. guard skips its secret patterns on a SOPS file, whose metadata
yields only false positives, but its entropy check read the key as a MEDIUM
``high-entropy-string``, so guard exited 3 on every such file, fully encrypted as it was.

A value SOPS leaves unencrypted, under its ``unencrypted_suffix``, is no metadata: it is still
scanned.

Each test encrypts with the real, pinned sops and runs the real ``envdrift guard`` CLI as a
subprocess, native scanner only. The secret-shaped value is built by concatenation (push
protection).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]

# The public half of the test-only age keypair in test_sops_backend_e2e.py. Encrypting needs no
# private key.
AGE_RECIPIENT = "age1c89jtrvyl72y0muvdp5lm3jpemvc2gr303up4g37tuq4uftcku3q4svqau"

# A 32-character base62 value with no distinctive prefix, under a name with no secret keyword:
# only the entropy check can catch it.
_ENTROPY_SECRET = "Zx9Kq2Wm7" + "Lp4Rt8Nv6" + "Bs3Yd1Hf5Gj0Qc"


def _sops() -> str:
    sops = shutil.which("sops")
    if sops is None:
        pytest.skip("sops is not installed (CI installs the pinned version)")
    return sops


def _encrypt(path: Path, *formats: str) -> None:
    """Encrypt ``path`` in place with the real sops, for the test age recipient."""
    command = [_sops(), "--encrypt", "--age", AGE_RECIPIENT]
    for kind in formats:
        command += [f"--input-type={kind}", f"--output-type={kind}"]
    result = subprocess.run(
        [*command, str(path)], capture_output=True, text=True, cwd=path.parent, check=False
    )
    assert result.returncode == 0, result.stderr
    path.write_text(result.stdout)


def _guard(path: Path, *flags: str) -> tuple[int, list[dict], str]:
    """Run ``envdrift guard --native-only --json`` on ``path``: exit code, findings, output."""
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{REPO_ROOT / 'src'}{os.pathsep}{env.get('PYTHONPATH', '')}"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "envdrift.cli",
            "guard",
            "--native-only",
            "--no-auto-install",
            "--json",
            *flags,
            path.name,
        ],
        cwd=path.parent,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    report = json.loads(result.stdout)
    return result.returncode, report["findings"], result.stdout + result.stderr


@pytest.mark.parametrize(
    ("name", "plaintext", "formats", "flags"),
    [
        # Entropy runs on env files by default.
        pytest.param(
            ".env.production", "API_KEY=abc123\nPORT=8080\n", ("dotenv",), (), id="dotenv"
        ),
        # Entropy runs on every file with --entropy.
        pytest.param("app.yaml", "api_key: abc123\nport: 8080\n", (), ("--entropy",), id="yaml"),
        pytest.param(
            "app.json", '{"api_key": "abc123", "port": 8080}\n', (), ("--entropy",), id="json"
        ),
    ],
)
def test_guard_passes_a_file_sops_encrypted_for_an_age_recipient(
    tmp_path: Path, name: str, plaintext: str, formats: tuple[str, ...], flags: tuple[str, ...]
) -> None:
    """The recipient's public key, and the rest of SOPS's metadata, is not a secret."""
    path = tmp_path / name
    path.write_text(plaintext)
    _encrypt(path, *formats)
    assert AGE_RECIPIENT in path.read_text()  # the metadata the scan must leave out

    code, findings, output = _guard(path, *flags)

    assert findings == [], output
    assert code == 0, output


@pytest.mark.parametrize(
    ("name", "plaintext", "formats", "flags"),
    [
        pytest.param(
            ".env.production",
            f"API_KEY=abc123\nCACHE_SALT_unencrypted={_ENTROPY_SECRET}\n",
            ("dotenv",),
            (),
            id="dotenv",
        ),
        pytest.param(
            "app.yaml",
            f"api_key: abc123\ncache_salt_unencrypted: {_ENTROPY_SECRET}\n",
            (),
            ("--entropy",),
            id="yaml",
        ),
    ],
)
def test_guard_still_flags_a_value_sops_left_unencrypted(
    tmp_path: Path, name: str, plaintext: str, formats: tuple[str, ...], flags: tuple[str, ...]
) -> None:
    """A value under SOPS's ``unencrypted_suffix`` stays plaintext, so it is still scanned."""
    path = tmp_path / name
    path.write_text(plaintext)
    _encrypt(path, *formats)
    lines = path.read_text().splitlines()
    assert any(_ENTROPY_SECRET in line for line in lines)  # sops left it as it was
    secret_line = next(n for n, line in enumerate(lines, 1) if _ENTROPY_SECRET in line)

    code, findings, output = _guard(path, *flags)

    flagged = [f for f in findings if f["rule_id"] == "high-entropy-string"]
    assert [f["line_number"] for f in flagged] == [secret_line], output
    assert code != 0, output

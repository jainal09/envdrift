"""guard does not flag SOPS's own metadata as a high-entropy secret (#1055).

A file SOPS encrypts for an age recipient holds that recipient's public key in its metadata:
``sops_age__list_0__map_recipient=age1...`` in a dotenv file, ``recipient: age1...`` in the
``sops:`` block of a YAML file. guard skips its secret patterns on a SOPS file, whose metadata
yields only false positives, but its entropy check read the key as a MEDIUM
``high-entropy-string``, so guard exited 3 on every such file, fully encrypted as it was.

With Shamir key groups in ``.sops.yaml``, SOPS records each group's recipients one level deeper,
``sops_key_groups__list_N__map_age__...`` in a dotenv file. A comment after the ``sops:`` line of a
YAML file, which sops still reads, hid the block. Both still failed guard.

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
from typing import NamedTuple

import pytest

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]

# The public half of the test-only age keypair in test_sops_backend_e2e.py. Encrypting needs no
# private key.
AGE_RECIPIENT = "age1c89jtrvyl72y0muvdp5lm3jpemvc2gr303up4g37tuq4uftcku3q4svqau"
# The public half of the second test-only age keypair there.
SECOND_AGE_RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

# Two Shamir key groups, both needed to decrypt.
_KEY_GROUPS_CONFIG = (
    "creation_rules:\n"
    "  - shamir_threshold: 2\n"
    "    key_groups:\n"
    f"      - age: [{AGE_RECIPIENT}]\n"
    f"      - age: [{SECOND_AGE_RECIPIENT}]\n"
)

# A 32-character base62 value with no distinctive prefix, under a name with no secret keyword:
# only the entropy check can catch it.
_ENTROPY_SECRET = "Zx9Kq2Wm7" + "Lp4Rt8Nv6" + "Bs3Yd1Hf5Gj0Qc"


def _sops() -> str:
    sops = shutil.which("sops")
    if sops is None:
        pytest.skip("sops is not installed (CI installs the pinned version)")
    return sops


def _encrypt(path: Path, *formats: str, key_groups: bool = False) -> None:
    """Encrypt ``path`` in place with the real sops.

    For the test age recipient, or with ``key_groups`` for the two key groups of
    ``_KEY_GROUPS_CONFIG``, which sops reads from a ``.sops.yaml`` beside the file.
    """
    command = [_sops(), "--encrypt"]
    if key_groups:
        (path.parent / ".sops.yaml").write_text(_KEY_GROUPS_CONFIG)
    else:
        command += ["--age", AGE_RECIPIENT]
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


class _File(NamedTuple):
    """A file to encrypt with sops and run guard on."""

    name: str
    plaintext: str
    formats: tuple[str, ...]  # sops's --input-type/--output-type, where its extension does not say
    flags: tuple[str, ...]  # guard's flags: entropy runs on env files only, unless --entropy
    key_groups: bool = False  # encrypt for two Shamir key groups, not one recipient

    def encrypted(self, folder: Path) -> Path:
        """This file, written to ``folder`` and encrypted in place with the real sops."""
        path = folder / self.name
        path.write_text(self.plaintext)
        _encrypt(path, *self.formats, key_groups=self.key_groups)
        return path


@pytest.mark.parametrize(
    "file",
    [
        pytest.param(
            _File(".env.production", "API_KEY=abc123\nPORT=8080\n", ("dotenv",), ()), id="dotenv"
        ),
        pytest.param(
            _File("app.yaml", "api_key: abc123\nport: 8080\n", (), ("--entropy",)), id="yaml"
        ),
        pytest.param(
            _File("app.json", '{"api_key": "abc123", "port": 8080}\n', (), ("--entropy",)),
            id="json",
        ),
        pytest.param(
            _File(".env.production", "API_KEY=abc123\n", ("dotenv",), (), key_groups=True),
            id="dotenv-key-groups",
        ),
        pytest.param(
            _File("app.yaml", "api_key: abc123\n", (), ("--entropy",), key_groups=True),
            id="yaml-key-groups",
        ),
        pytest.param(
            _File("app.json", '{"api_key": "abc123"}\n', (), ("--entropy",), key_groups=True),
            id="json-key-groups",
        ),
    ],
)
def test_guard_passes_a_file_sops_encrypted_for_an_age_recipient(
    tmp_path: Path, file: _File
) -> None:
    """The recipient's public key, and the rest of SOPS's metadata, is not a secret."""
    path = file.encrypted(tmp_path)
    text = path.read_text()
    assert AGE_RECIPIENT in text  # the metadata the scan must leave out
    assert ("key_groups" in text) is file.key_groups

    code, findings, output = _guard(path, *file.flags)

    assert findings == [], output
    assert code == 0, output


def test_guard_passes_a_yaml_file_whose_sops_header_has_a_comment(tmp_path: Path) -> None:
    """A comment after ``sops:`` leaves the line the header of SOPS's metadata block."""
    path = _File("app.yaml", "api_key: abc123\n", (), ("--entropy",)).encrypted(tmp_path)
    text = path.read_text()
    assert "\nsops:\n" in text
    path.write_text(text.replace("\nsops:\n", "\nsops: # encryption metadata\n"))
    status = subprocess.run(
        [_sops(), "filestatus", path.name],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        check=False,
    )
    assert json.loads(status.stdout) == {"encrypted": True}, status.stderr  # sops still reads it

    code, findings, output = _guard(path, "--entropy")

    assert findings == [], output
    assert code == 0, output


@pytest.mark.parametrize(
    "file",
    [
        pytest.param(
            _File(
                ".env.production",
                f"API_KEY=abc123\nCACHE_SALT_unencrypted={_ENTROPY_SECRET}\n",
                ("dotenv",),
                (),
            ),
            id="dotenv",
        ),
        pytest.param(
            _File(
                "app.yaml",
                f"api_key: abc123\ncache_salt_unencrypted: {_ENTROPY_SECRET}\n",
                (),
                ("--entropy",),
            ),
            id="yaml",
        ),
    ],
)
def test_guard_still_flags_a_value_sops_left_unencrypted(tmp_path: Path, file: _File) -> None:
    """A value under SOPS's ``unencrypted_suffix`` stays plaintext, so it is still scanned."""
    path = file.encrypted(tmp_path)
    lines = path.read_text().splitlines()
    assert any(_ENTROPY_SECRET in line for line in lines)  # sops left it as it was
    secret_line = next(n for n, line in enumerate(lines, 1) if _ENTROPY_SECRET in line)

    code, findings, output = _guard(path, *file.flags)

    flagged = [f for f in findings if f["rule_id"] == "high-entropy-string"]
    assert [f["line_number"] for f in flagged] == [secret_line], output
    assert code != 0, output

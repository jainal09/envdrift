"""A path holding a byte that is not UTF-8 prints without a crash (#1017).

Linux lets a file name hold any byte. Python reads one that is not UTF-8 as a lone
surrogate (``\\udce9``), which a strict stdout cannot encode: strict is stdout's handler
in a UTF-8 locale, set here with ``PYTHONIOENCODING=utf-8:strict``. Printing such a path
raised ``UnicodeEncodeError``, so the command ended in a traceback and exit 1 after it
had done its work, instead of its result. Each test runs the real ``envdrift`` CLI as a
subprocess and requires its real exit code, its whole report, and valid UTF-8 output.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.name == "nt", reason="a Windows file name is Unicode, never undecodable"),
]

# The folder ``café`` written in Latin-1, as Python reads it: its last byte, 0xE9, is not
# UTF-8, so it is read as the lone surrogate U+DCE9 (``os.fsdecode(b"caf\xe9")``).
_FOLDER = "caf\udce9"
# How the CLI shows that byte: the backslash escape of the surrogate Python reads it as.
_SHOWN = "caf\\udce9"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    folder = tmp_path / _FOLDER
    try:
        folder.mkdir()
    except (OSError, UnicodeEncodeError):
        pytest.skip("this file system refuses a file name that is not UTF-8")
    return folder


def _envdrift(cwd: Path, *args: str) -> tuple[int, str]:
    """Run the CLI with a strict stdout; return its exit code and its output.

    The output is decoded as strict UTF-8, so a raw byte that is not UTF-8 fails the test.
    """
    env = {k: v for k, v in os.environ.items() if k != "FORCE_COLOR"}
    env.update(PYTHONIOENCODING="utf-8:strict", NO_COLOR="1", COLUMNS="200")
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")  # a source checkout
    result = subprocess.run(  # nosec B603
        [sys.executable, "-m", "envdrift", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=120,
    )
    output = result.stdout.decode("utf-8") + result.stderr.decode("utf-8")
    assert "UnicodeEncodeError" not in output, output
    assert "Traceback" not in output, output
    return result.returncode, output


def _write_secret(path: Path) -> None:
    path.write_text("API_KEY=" + "sk_" + "live_" + "abcdef1234567890abcd\n", encoding="utf-8")


def test_encrypt_check_reports_its_result_for_the_path(folder: Path) -> None:
    """The #1017 repro: ``encrypt --check`` crashed instead of reporting the plaintext."""
    _write_secret(folder / ".env.production")

    code, output = _envdrift(folder.parent, "encrypt", f"{_FOLDER}/.env.production", "--check")

    assert code == 1, output
    assert "PLAINTEXT SECRETS DETECTED" in output
    assert f"Encryption Status: {_SHOWN}/.env.production" in output
    assert f"Run: envdrift encrypt '{_SHOWN}/.env.production'" in output


def test_init_writes_the_module_and_exits_0(folder: Path) -> None:
    """init wrote the module, then crashed on the "Next:" line and exited 1."""
    (folder / ".env").write_text("APP_NAME=shop\n", encoding="utf-8")

    code, output = _envdrift(folder.parent, "init", f"{_FOLDER}/.env", "--output", "settings.py")

    assert code == 0, output
    assert "[OK] Generated settings.py" in output
    assert f"envdrift validate '{_SHOWN}/.env' --schema settings:Settings" in output
    assert (folder.parent / "settings.py").is_file()


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_guard_reports_its_findings_for_the_path(folder: Path) -> None:
    subprocess.run(["git", "init", "-q", str(folder.parent)], check=True)  # nosec B603, B607
    _write_secret(folder / ".env.production")

    code, output = _envdrift(folder.parent, "guard", "--native-only", _FOLDER)

    assert code == 2, output  # HIGH findings
    assert f"{_SHOWN}/.env.production" in output
    assert "unencrypted-env-file" in output


def test_diff_compares_the_files(folder: Path) -> None:
    (folder / ".env.a").write_text("A=1\n", encoding="utf-8")
    (folder / ".env.b").write_text("A=2\n", encoding="utf-8")

    code, output = _envdrift(folder.parent, "diff", f"{_FOLDER}/.env.a", f"{_FOLDER}/.env.b")

    assert code == 0, output
    assert f"Comparing: {_SHOWN}/.env.a vs {_SHOWN}/.env.b" in output
    assert "Drift detected between environments" in output


# --- #1102: dotenvx cannot open such a path -------------------------------------------

needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="dotenvx binary not installed"
)
_CAUSE = "holds a byte that is not UTF-8"


def _in(folder: Path, inside: bool, name: str) -> tuple[Path, str]:
    """Where to run envdrift, and how to name ``folder/name`` from there."""
    return (folder, name) if inside else (folder.parent, f"{_FOLDER}/{name}")


@needs_dotenvx
@pytest.mark.parametrize("inside", [False, True], ids=["from-its-parent", "from-the-folder"])
def test_encrypt_refuses_a_path_dotenvx_would_read_as_another_file(
    folder: Path, inside: bool
) -> None:
    """dotenvx reads paths as UTF-8, so it opened another file and failed with ENOENT.

    It resolves a relative path against its working directory, which it reads the same
    way, so it fails from inside the folder too, and no argument reaches the file.
    envdrift refuses before dotenvx runs, names the cause, and changes nothing.
    """
    env_file = folder / ".env.production"
    _write_secret(env_file)
    before = env_file.read_bytes()
    cwd, target = _in(folder, inside, ".env.production")

    code, output = _envdrift(cwd, "encrypt", target)

    flat = " ".join(output.split())
    assert code == 1, output
    assert _CAUSE in flat
    assert "ENOENT" not in flat
    assert env_file.read_bytes() == before
    assert [path.name for path in folder.iterdir()] == [".env.production"]


def _encrypted_into(folder: Path, tmp_path: Path, name: str) -> tuple[Path, Path]:
    """``folder/name`` and its ``.env.keys``, encrypted by dotenvx in a folder it can open."""
    clean = tmp_path / "clean"
    clean.mkdir()
    _write_secret(clean / name)
    encrypted = subprocess.run(  # nosec B603
        [shutil.which("dotenvx") or "dotenvx", "encrypt", "-f", name, "-fk", ".env.keys"],
        cwd=clean,
        capture_output=True,
        timeout=60,
    )
    assert encrypted.returncode == 0, encrypted.stderr
    for moved in (name, ".env.keys"):
        (clean / moved).rename(folder / moved)
    assert b"API_KEY=encrypted:" in (folder / name).read_bytes()
    return folder / name, folder / ".env.keys"


@needs_dotenvx
@pytest.mark.parametrize("inside", [False, True], ids=["from-its-parent", "from-the-folder"])
def test_decrypt_refuses_a_path_dotenvx_would_read_as_another_file(
    folder: Path, tmp_path: Path, inside: bool
) -> None:
    """dotenvx could not read the keys file beside such a file, and said so as ENOENT."""
    env_file, keys_file = _encrypted_into(folder, tmp_path, ".env.production")
    before, keys_before = env_file.read_bytes(), keys_file.read_bytes()
    cwd, target = _in(folder, inside, ".env.production")

    code, output = _envdrift(cwd, "decrypt", target)

    flat = " ".join(output.split())
    assert code == 1, output
    assert _CAUSE in flat
    assert "ENOENT" not in flat
    assert env_file.read_bytes() == before
    assert keys_file.read_bytes() == keys_before
    assert sorted(path.name for path in folder.iterdir()) == [".env.keys", ".env.production"]


@needs_dotenvx
@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_pull_partial_refuses_a_secret_file_dotenvx_would_read_as_another(
    folder: Path, tmp_path: Path
) -> None:
    """pull-partial decrypts through the same wrapper. A config cannot name such a folder
    (TOML is UTF-8), so the project itself is in it."""
    secret, keys_file = _encrypted_into(folder, tmp_path, ".env.production.secret")
    (folder / ".env.production.clear").write_text("APP_NAME=shop\n", encoding="utf-8")
    (folder / "envdrift.toml").write_text(
        "[partial_encryption]\nenabled = true\n\n[[partial_encryption.environments]]\n"
        'name = "production"\nclear_file = ".env.production.clear"\n'
        'secret_file = ".env.production.secret"\ncombined_file = ".env.production"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(folder)], check=True)  # nosec B603, B607
    before, keys_before = secret.read_bytes(), keys_file.read_bytes()

    code, output = _envdrift(folder, "pull-partial")

    assert code == 1, output
    assert _CAUSE in " ".join(output.split())
    assert secret.read_bytes() == before
    assert keys_file.read_bytes() == keys_before


@needs_dotenvx
def test_the_decrypt_vault_pull_runs_refuses_such_a_path(folder: Path, tmp_path: Path) -> None:
    """vault-pull decrypts each mapped file with ``backend.decrypt(file, keys_file=...)``."""
    from envdrift.encryption import EncryptionBackendError
    from envdrift.encryption.dotenvx import DotenvxEncryptionBackend

    env_file, keys_file = _encrypted_into(folder, tmp_path, ".env.production")
    before = env_file.read_bytes()

    with pytest.raises(EncryptionBackendError, match="holds a byte that is not UTF-8"):
        DotenvxEncryptionBackend().decrypt(env_file.resolve(), keys_file=keys_file.resolve())

    assert env_file.read_bytes() == before

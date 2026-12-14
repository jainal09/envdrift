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


def _envdrift(cwd: Path, *args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    """Run the CLI with a strict stdout, and ``env`` added; return its exit code and output.

    The output is decoded as strict UTF-8, so a raw byte that is not UTF-8 fails the test.
    """
    extra = env or {}
    env = {k: v for k, v in os.environ.items() if k != "FORCE_COLOR"}
    env.update(extra)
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
@pytest.mark.parametrize("held", [True, False], ids=["key-already-held", "no-keys-file-yet"])
def test_vault_pull_decrypt_refuses_such_a_path(folder: Path, tmp_path: Path, held: bool) -> None:
    """vault-pull decrypts each file it pulls the key for, so it refuses the same way.

    With no keys file there yet, vault-pull wrote the key and only then had the decrypt
    refuse the path, so a refused pull left the secret on disk; it refuses before it
    writes anything now. The project is in the folder, as a path given to the command
    could not leave the byte out of the full path.
    """
    from envdrift.integrations.dotenvx_keys import assignment_values

    svc = folder / "svc"
    svc.mkdir()
    env_file, keys_file = _encrypted_into(svc, tmp_path, ".env.production")
    keys_text = keys_file.read_text(encoding="utf-8")
    (key,) = assignment_values(keys_text, "DOTENV_PRIVATE_KEY_PRODUCTION")
    if not held:
        keys_file.unlink()
    listing = sorted(path.name for path in svc.iterdir())
    before, keys_before = env_file.read_bytes(), (keys_text.encode() if held else None)

    code, output = _vault_pull(folder, key)

    assert code == 1, output
    assert _CAUSE in " ".join(output.split())
    assert env_file.read_bytes() == before
    assert (keys_file.read_bytes() if keys_file.exists() else None) == keys_before
    assert sorted(path.name for path in svc.iterdir()) == listing


def _vault_pull(folder: Path, key: str) -> tuple[int, str]:
    """Run ``envdrift vault-pull svc`` in ``folder`` for the production key, ``key``.

    The vault is the KV-v2 stand-in the real ``hvac`` client talks to (as in the key-reuse
    tests), and holds the key.
    """
    pytest.importorskip("hvac")
    from tests.integration.kv2_standin import TOKEN, KV2StandIn

    no_proxy = ",".join(filter(None, [os.environ.get("NO_PROXY", ""), "127.0.0.1", "localhost"]))
    with KV2StandIn() as vault:
        vault.put("app-key", {"value": f"DOTENV_PRIVATE_KEY_PRODUCTION={key}"})
        return _envdrift(
            folder,
            *("vault-pull", "svc", "app-key", "--env", "production", "-p", "hashicorp"),
            *("--vault-url", vault.url),
            env={"VAULT_TOKEN": TOKEN, "NO_PROXY": no_proxy, "no_proxy": no_proxy},
        )


@needs_dotenvx
def test_vault_pull_pulls_a_file_with_nothing_to_decrypt_in_such_a_folder(folder: Path) -> None:
    """The decrypt hands dotenvx no path for a file without ciphertext, so none is refused.

    The check vault-pull now runs before it writes the key refused such a file all the
    same, though the decrypt reports nothing to decrypt in it, and the pull went on as
    before (#1102 review). It writes the key, and the file is left as it is.
    """
    from tests.helpers import DOTENVX_KEY_PAIRS

    from envdrift.integrations.dotenvx_keys import assignment_values

    svc = folder / "svc"
    svc.mkdir()
    env_file = svc / ".env.production"
    env_file.write_text("APP_NAME=shop\n", encoding="utf-8")
    key = DOTENVX_KEY_PAIRS[0][0]

    code, output = _vault_pull(folder, key)

    assert code == 0, output
    assert "written to" in " ".join(output.split())
    keys_text = (svc / ".env.keys").read_text(encoding="utf-8")
    assert assignment_values(keys_text, "DOTENV_PRIVATE_KEY_PRODUCTION") == [key]
    assert env_file.read_text(encoding="utf-8") == "APP_NAME=shop\n"


@needs_dotenvx
def test_decrypt_names_a_file_whose_own_name_dotenvx_cannot_open(tmp_path: Path) -> None:
    """A decrypt hands dotenvx a temp copy named as the file is. The refusal named the copy
    and blamed a folder; it names the file, whose name holds the byte (#1102 review)."""
    plain = tmp_path / "plain"
    plain.mkdir()
    encrypted, keys_file = _encrypted_into(plain, tmp_path, ".env.production")
    env_file = encrypted.with_name(".env.production" + _FOLDER[-1])
    try:
        encrypted.rename(env_file)
    except (OSError, UnicodeEncodeError):
        pytest.skip("this file system refuses a file name that is not UTF-8")
    before, keys_before = env_file.read_bytes(), keys_file.read_bytes()

    code, output = _envdrift(plain, "decrypt", env_file.name)

    flat = " ".join(output.split())
    assert code == 1, output
    assert "its name holds a byte that is not UTF-8" in flat
    assert ".env.production\\udce9" in flat
    assert "envdrift-decrypt-" not in flat
    assert env_file.read_bytes() == before
    assert keys_file.read_bytes() == keys_before


@needs_dotenvx
@pytest.mark.parametrize("named", [False, True], ids=["temp-folder", "file-name"])
def test_sync_check_decryption_says_why_the_check_could_not_run(
    folder: Path, tmp_path: Path, monkeypatch, named: bool
) -> None:
    """The check decrypts a copy of the file in the temp folder, so a ``TMPDIR`` whose name
    holds a byte that is not UTF-8 stops it before dotenvx runs, and so does such a byte in
    the file's own name. sync printed only ``Decryption: FAILED``, the line a key that does
    not decrypt the file gets, with the cause in the debug log alone (#1192). It says why,
    and names the user's file, not the copy.
    """
    pytest.importorskip("hvac")
    from tests.integration.kv2_standin import TOKEN, KV2StandIn

    from envdrift.integrations.dotenvx_keys import assignment_values

    svc = tmp_path / "project" / "svc"
    svc.mkdir(parents=True)
    _, keys_file = _encrypted_into(svc, tmp_path, ".env.production")
    (key,) = assignment_values(
        keys_file.read_text(encoding="utf-8"), "DOTENV_PRIVATE_KEY_PRODUCTION"
    )
    if named:  # the mapping finds the file by its name in the folder
        (svc / ".env.production").rename(svc / f"svc{_FOLDER[-1]}-production.env")
    else:
        monkeypatch.setenv("TMPDIR", str(folder))
    no_proxy = ",".join(filter(None, [os.environ.get("NO_PROXY", ""), "127.0.0.1", "localhost"]))

    with KV2StandIn() as vault:
        vault.put("app-key", {"value": f"DOTENV_PRIVATE_KEY_PRODUCTION={key}"})
        (svc.parent / "envdrift.toml").write_text(
            f'[vault]\nprovider = "hashicorp"\n[vault.hashicorp]\nurl = "{vault.url}"\n'
            '[vault.sync]\n[[vault.sync.mappings]]\nsecret_name = "app-key"\n'
            'folder_path = "svc"\nenvironment = "production"\n',
            encoding="utf-8",
        )
        code, output = _envdrift(
            svc.parent,
            "sync",
            "--check-decryption",
            env={"VAULT_TOKEN": TOKEN, "NO_PROXY": no_proxy, "no_proxy": no_proxy},
        )

    flat = " ".join(output.split())
    assert code == 1, output
    assert "Decryption: FAILED" in flat
    assert "holds a byte that is not UTF-8" in flat
    if named:
        assert "dotenvx cannot decrypt svc/svc\\udce9-production.env: its name holds" in flat
        assert "envdrift-check-decryption" not in flat
    else:
        assert "svc/.env.production: dotenvx cannot open" in flat

"""Tests for DotenvxWrapper integration."""

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from envdrift.integrations.dotenvx import (
    DotenvxWrapper,
    dotenvx_filename_needs_normalization,
    normalize_dotenvx_metadata,
)


def test_dotenvx_get_success(tmp_path):
    """Test getting a value successfully."""
    wrapper = DotenvxWrapper(auto_install=False)
    env_file = tmp_path / ".env"

    with patch.object(wrapper, "_run") as mock_run:
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = "value\n"
        mock_run.return_value = mock_result

        result = wrapper.get(env_file, "KEY")

        assert result == "value"
        mock_run.assert_called_once_with(["get", "-f", str(env_file), "KEY"], check=False)


def test_dotenvx_get_failure(tmp_path):
    """Test getting a value that doesn't exist."""
    wrapper = DotenvxWrapper(auto_install=False)
    env_file = tmp_path / ".env"

    with patch.object(wrapper, "_run") as mock_run:
        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_run.return_value = mock_result

        result = wrapper.get(env_file, "KEY")

        assert result is None
        mock_run.assert_called_once_with(["get", "-f", str(env_file), "KEY"], check=False)


def test_dotenvx_set_success(tmp_path):
    """Test setting a value successfully."""
    wrapper = DotenvxWrapper(auto_install=False)
    env_file = tmp_path / ".env"

    with patch.object(wrapper, "_run") as mock_run:
        wrapper.set(env_file, "KEY", "value")

        mock_run.assert_called_once_with(["set", "-f", str(env_file), "KEY", "value"])


# ---------------------------------------------------------------------------
# Key-file and leading-dash filename foot-guns (#474)
# ---------------------------------------------------------------------------


def test_wrapper_encrypt_refuses_env_keys_store(tmp_path):
    """#474: the wrapper refuses to encrypt the dotenvx private-key store.

    The partial-encryption push/lock paths reach dotenvx through the wrapper
    directly (not the guarded backend), so the guard must live here too —
    otherwise ``encrypt -f .env.keys`` rewrites the private keys as ciphertext
    under a never-persisted keypair and permanently locks the project out.
    Fires pre-flight: no dotenvx binary is needed and the file stays untouched.
    """
    from envdrift.integrations.dotenvx import DotenvxFilenameError

    keys_file = tmp_path / ".env.keys"
    keys_content = "DOTENV_PRIVATE_KEY=" + "0" * 64 + "\n"
    keys_file.write_text(keys_content, encoding="utf-8")

    wrapper = DotenvxWrapper(auto_install=False)
    with pytest.raises(DotenvxFilenameError, match="private-key store"):
        wrapper.encrypt(keys_file)

    assert keys_file.read_text(encoding="utf-8") == keys_content


@pytest.mark.parametrize("name", [".env.KEYS", ".env.Keys", "service.ENV.KEYS"])
def test_wrapper_encrypt_refuses_env_keys_store_case_insensitively(tmp_path, name):
    """#474: the ``.keys`` name guard must be case-insensitive.

    On the default case-insensitive filesystems of macOS (APFS) and Windows
    (NTFS), ``.env.KEYS`` resolves to the real ``.env.keys``, so a
    case-sensitive ``endswith(".keys")`` let the key store be encrypted anyway
    — the exact irreversible lockout the guard exists to prevent.
    """
    from envdrift.integrations.dotenvx import DotenvxFilenameError

    keys_file = tmp_path / name
    keys_content = "DOTENV_PRIVATE_KEY=" + "0" * 64 + "\n"
    keys_file.write_text(keys_content, encoding="utf-8")

    wrapper = DotenvxWrapper(auto_install=False)
    with pytest.raises(DotenvxFilenameError, match="private-key store"):
        wrapper.encrypt(keys_file)

    assert keys_file.read_text(encoding="utf-8") == keys_content


@pytest.mark.parametrize(
    "key_line",
    [
        "DOTENV_PRIVATE_KEY=" + "0" * 64,  # bare form, as written for plain .env
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "0" * 64,  # environment-suffixed form
    ],
)
def test_wrapper_encrypt_refuses_renamed_key_store_by_content(tmp_path, key_line):
    """#474: a renamed key store is refused by its DOTENV_PRIVATE_KEY content.

    ``mv .env.keys prodkeys.env`` defeats every name-based guard, but
    encrypting the file still rewrites the private keys as ciphertext under a
    never-persisted keypair — the same project-wide lockout. The wrapper
    sniffs the content pre-flight and leaves the file untouched.
    """
    from envdrift.integrations.dotenvx import DotenvxFilenameError

    renamed = tmp_path / "prodkeys.env"
    content = f"# .env\n{key_line}\n"
    renamed.write_text(content, encoding="utf-8")

    wrapper = DotenvxWrapper(auto_install=False)
    with pytest.raises(DotenvxFilenameError, match="DOTENV_PRIVATE_KEY"):
        wrapper.encrypt(renamed)

    assert renamed.read_text(encoding="utf-8") == content


def test_wrapper_encrypt_allows_public_key_and_plain_assignments(tmp_path):
    """#474: the content sniff never false-positives on a legitimate target.

    Encrypt targets legitimately carry ``DOTENV_PUBLIC_KEY*`` lines (dotenvx
    writes them into the encrypted file) and arbitrary variables — including
    names that merely mention the private key, or an empty
    ``DOTENV_PRIVATE_KEY*=`` placeholder. Only a real non-empty
    ``DOTENV_PRIVATE_KEY*=<value>`` assignment marks the key store.
    """
    env_file = tmp_path / ".env"
    env_file.write_text(
        "DOTENV_PUBLIC_KEY=" + "02" + "a" * 64 + "\n"
        "API_KEY=abc123\n"
        "MENTIONS_DOTENV_PRIVATE_KEY_IN_NAME=ok\n"
        "DOTENV_PRIVATE_KEY_EMPTY_PLACEHOLDER=\n",
        encoding="utf-8",
    )

    wrapper = DotenvxWrapper(auto_install=False)
    with patch.object(wrapper, "_run") as mock_run:
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ""
        mock_result.stderr = ""
        mock_run.return_value = mock_result

        wrapper.encrypt(env_file)

    # -fk is pinned to the sibling .env.keys so dotenvx v2 keeps the key store
    # next to the file rather than in the process cwd (#566).
    assert mock_run.call_args[0][0] == [
        "encrypt",
        "-f",
        str(env_file),
        "-fk",
        str(env_file.parent / ".env.keys"),
    ]


def test_dash_safe_path_prefixes_leading_dash():
    """#474: a leading-dash path is made unambiguous for dotenvx argv."""
    from envdrift.integrations.dotenvx import _dash_safe_path

    assert _dash_safe_path("-dash.env") == f".{os.sep}-dash.env"
    assert _dash_safe_path(Path("-dash.env")) == f".{os.sep}-dash.env"


@pytest.mark.parametrize("lead", [" ", "\t", "\u00a0", "\ufeff", "\u3000", "\u2028"])
def test_dash_safe_path_prefixes_leading_whitespace(lead):
    """#1118: dotenvx trims JavaScript's whitespace (the BOM included) off ``-f`` only."""
    from envdrift.integrations.dotenvx import _dash_safe_path

    path = f"{lead}partial/.env.keys"
    assert _dash_safe_path(path) == f".{os.sep}{path}"
    assert _dash_safe_path(f"partial{lead}/.env.keys") == f"partial{lead}/.env.keys"


def test_dash_safe_path_passes_through_normal_paths(tmp_path):
    """#474: normal relative and absolute paths are passed through unchanged."""
    from envdrift.integrations.dotenvx import _dash_safe_path

    assert _dash_safe_path(".env") == ".env"
    assert _dash_safe_path(tmp_path / ".env") == str(tmp_path / ".env")
    nested = str(Path("sub") / "-dash.env")
    assert _dash_safe_path(nested) == nested


def test_encrypt_passes_dash_proof_path_to_dotenvx(tmp_path, monkeypatch):
    """#474: ``encrypt -f -dash.env`` argv must be dash-proofed.

    dotenvx's commander CLI parses a bare ``-dash.env`` value as bundled flags,
    fabricating a different file (``-ash.env``) full of placeholder secrets and
    a junk ``.env.keys`` entry. The wrapper must hand dotenvx an unambiguous
    ``./``-prefixed path instead.
    """
    monkeypatch.chdir(tmp_path)
    dash_file = Path("-dash.env")
    dash_file.write_text("API_KEY=abc123\n", encoding="utf-8")

    wrapper = DotenvxWrapper(auto_install=False)
    with patch.object(wrapper, "_run") as mock_run:
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ""
        mock_result.stderr = ""
        mock_run.return_value = mock_result

        wrapper.encrypt(dash_file)

    args = mock_run.call_args[0][0]
    # The sibling .env.keys (cwd here) is pinned via -fk (#566); it carries no
    # leading dash, so it is passed through unprefixed.
    assert args == ["encrypt", "-f", f".{os.sep}-dash.env", "-fk", ".env.keys"]


def test_decrypt_passes_dash_proof_path_to_dotenvx(tmp_path, monkeypatch):
    """#474: ``decrypt -f -dash.env`` argv must be dash-proofed too.

    dotenvx decrypts a copy under the file's own name (#946), whose path is absolute,
    and the keys file is ./-prefixed.
    """
    monkeypatch.chdir(tmp_path)
    dash_file = Path("-dash.env")
    dash_file.write_text("API_KEY=encrypted:abc\n", encoding="utf-8")
    seen: list[list[str]] = []

    def run_raw(args, env=None, cwd=None):
        seen.append(list(args))
        copy = Path(args[args.index("-f") + 1])
        decrypted = copy.read_text(encoding="utf-8").replace("encrypted:abc", "plain")
        return subprocess.CompletedProcess(args, 0, decrypted.encode(), b"")

    wrapper = DotenvxWrapper(auto_install=False)
    with patch.object(wrapper, "_run_raw", side_effect=run_raw):
        wrapper.decrypt(dash_file, env_keys_file=Path("-dash.env.keys"))

    [args] = seen
    copy = Path(args[2])
    assert args[:2] == ["decrypt", "-f"] and copy.is_absolute() and copy.name == "-dash.env"
    assert args[3:] == ["-fk", f".{os.sep}-dash.env.keys", "--stdout"]
    assert dash_file.read_text(encoding="utf-8") == "API_KEY=plain\n"


# ---------------------------------------------------------------------------
# A path dotenvx would read as another file (#1102)
# ---------------------------------------------------------------------------


@pytest.fixture
def latin1_folder(tmp_path: Path) -> Path:
    """``tmp_path/café``, its name written in Latin-1: a byte that is not UTF-8."""
    if os.name == "nt":
        pytest.skip("a Windows file name is Unicode, never undecodable")
    folder = tmp_path / os.fsdecode(b"caf\xe9")
    try:
        folder.mkdir()
    except (OSError, UnicodeEncodeError):
        pytest.skip("this file system refuses a file name that is not UTF-8")
    return folder


def test_dotenvx_path_refuses_a_full_path_dotenvx_reads_as_another(
    latin1_folder: Path, tmp_path: Path, monkeypatch
):
    """dotenvx resolves a path against its working directory, both read as UTF-8."""
    from envdrift.integrations.dotenvx import DotenvxError, _dotenvx_path

    name = latin1_folder.name
    with pytest.raises(DotenvxError, match="holds a byte that is not UTF-8"):
        _dotenvx_path(latin1_folder / ".env", None)
    with pytest.raises(DotenvxError, match="Nothing was changed"):
        _dotenvx_path(Path(name) / ".env", tmp_path)
    with pytest.raises(DotenvxError, match="holds a byte that is not UTF-8"):
        _dotenvx_path(".env", latin1_folder)  # a name alone, run in the folder
    monkeypatch.chdir(latin1_folder)
    with pytest.raises(DotenvxError, match="holds a byte that is not UTF-8"):
        _dotenvx_path(".env", None)
    # A path dotenvx reads as it is passes, wherever dotenvx runs.
    assert _dotenvx_path(tmp_path / ".env", None) == str(tmp_path / ".env")
    assert _dotenvx_path(Path(name) / ".." / ".env", tmp_path) == str(Path(name) / ".." / ".env")


def test_encrypt_and_decrypt_refuse_such_a_path_before_dotenvx_runs(latin1_folder: Path):
    """Nothing is written: no staged text, no keys file, no decrypted value."""
    from envdrift.integrations.dotenvx import DotenvxError

    env_file = latin1_folder / ".env.production"
    env_file.write_text("API_KEY=plain\n", encoding="utf-8")
    wrapper = DotenvxWrapper(auto_install=False)
    with (
        patch.object(wrapper, "_run", side_effect=AssertionError("dotenvx ran")),
        patch.object(wrapper, "_run_raw", side_effect=AssertionError("dotenvx ran")),
    ):
        with pytest.raises(DotenvxError, match="holds a byte that is not UTF-8"):
            wrapper.encrypt(env_file)
        assert env_file.read_text(encoding="utf-8") == "API_KEY=plain\n"
        env_file.write_text("API_KEY=encrypted:abc\n", encoding="utf-8")
        with pytest.raises(DotenvxError, match="holds a byte that is not UTF-8"):
            wrapper.decrypt(env_file)
        with pytest.raises(DotenvxError, match="holds a byte that is not UTF-8"):
            wrapper.check_decryption(env_file)
    assert env_file.read_text(encoding="utf-8") == "API_KEY=encrypted:abc\n"
    assert [path.name for path in latin1_folder.iterdir()] == [".env.production"]


@pytest.mark.parametrize(
    ("data", "refused"),
    [
        (b"API_KEY=encrypted:abc\n", True),
        (b"APP_NAME=shop\n", False),
        (b"# API_KEY=encrypted:abc\nAPP_NAME=shop\n", False),
        (b"API_KEY=ENC[AES256_GCM,data:eHl6,iv:aXY=,tag:dGFn,type:str]\n", False),
        (b'NOTE="one\nAPI_KEY=encrypted:abc\n"\n', False),
        (b"API_KEY=encrypted:abc\nNOTE=caf\xe9\n", False),
        (None, False),
    ],
    ids=[
        "a-ciphertext",
        "plaintext",
        "a-ciphertext-in-a-comment",
        "sops-ciphertext",
        "a-line-of-a-quoted-value",
        "text-that-is-not-utf-8",
        "a-folder",
    ],
)
def test_the_decrypt_check_refuses_what_the_decrypt_refuses(
    latin1_folder: Path, data: bytes | None, refused: bool
):
    """The check refuses a file exactly when the decrypt refuses its path, with its error.

    It refused every file in such a folder, though the decrypt hands dotenvx no path for
    a file without a ciphertext dotenvx decrypts: it reports nothing to decrypt, or fails
    for another reason, the same as before (#1102 review). The decrypt is the backend's,
    which vault-pull runs; dotenvx never runs, as each path is refused or never reached.
    """
    from envdrift.encryption.base import EncryptionBackendError
    from envdrift.encryption.dotenvx import DotenvxEncryptionBackend
    from envdrift.integrations.dotenvx import DotenvxError, refuse_a_decrypt_dotenvx_cannot_open

    env_file = latin1_folder / ".env.production"
    if data is None:
        env_file.mkdir()
    else:
        env_file.write_bytes(data)
    keys_file = latin1_folder / ".env.keys"
    decrypt_error = check_error = ""
    with (
        patch.object(DotenvxEncryptionBackend, "is_installed", return_value=True),
        patch.object(DotenvxWrapper, "_run_raw", side_effect=AssertionError("dotenvx ran")),
    ):
        try:
            DotenvxEncryptionBackend().decrypt(env_file, keys_file=keys_file)
        except EncryptionBackendError as e:
            decrypt_error = str(e)
        try:
            refuse_a_decrypt_dotenvx_cannot_open(env_file, keys_file)
        except DotenvxError as e:
            check_error = str(e)

    assert ("holds a byte that is not UTF-8" in decrypt_error) == refused, decrypt_error
    assert bool(check_error) == refused
    assert check_error in decrypt_error
    assert data is None or env_file.read_bytes() == data
    assert not keys_file.exists()


def test_a_decrypt_names_the_file_whose_own_name_dotenvx_cannot_open(tmp_path: Path):
    """A decrypt hands dotenvx a temp copy named as the file is, and the refusal named the
    copy, and blamed a folder. The name is the file's own: the file is named (#1102 review).
    """
    from envdrift.integrations.dotenvx import DotenvxError, refuse_a_decrypt_dotenvx_cannot_open

    if os.name == "nt":
        pytest.skip("a Windows file name is Unicode, never undecodable")
    env_file = tmp_path / os.fsdecode(b".env.production\xe9")
    try:
        env_file.write_text("API_KEY=encrypted:abc\n", encoding="utf-8")
    except (OSError, UnicodeEncodeError):
        pytest.skip("this file system refuses a file name that is not UTF-8")
    wrapper = DotenvxWrapper(auto_install=False)
    with patch.object(wrapper, "_run_raw", side_effect=AssertionError("dotenvx ran")):
        for decrypt in (
            wrapper.decrypt,
            wrapper.check_decryption,
            refuse_a_decrypt_dotenvx_cannot_open,
        ):
            with pytest.raises(DotenvxError) as refused:
                decrypt(env_file)
            message = str(refused.value)
            assert message.startswith(f"dotenvx cannot decrypt {env_file}: its name holds a byte")
            assert "envdrift-decrypt-" not in message
            assert "folder" not in message
    assert env_file.read_text(encoding="utf-8") == "API_KEY=encrypted:abc\n"
    assert sorted(path.name for path in tmp_path.iterdir()) == [env_file.name]


def test_a_decrypt_names_the_temp_folder_dotenvx_cannot_open(
    tmp_path: Path, latin1_folder: Path, monkeypatch
):
    """With TMPDIR in such a folder, the copy a decrypt hands dotenvx is in it: the refusal
    names the folder and how to choose another, not the copy (#1102 review)."""
    import tempfile

    from envdrift.integrations.dotenvx import DotenvxError

    env_file = tmp_path / ".env.production"
    env_file.write_text("API_KEY=encrypted:abc\n", encoding="utf-8")
    monkeypatch.setattr(tempfile, "tempdir", str(latin1_folder))
    wrapper = DotenvxWrapper(auto_install=False)
    with patch.object(wrapper, "_run_raw", side_effect=AssertionError("dotenvx ran")):
        with pytest.raises(DotenvxError, match="Set TMPDIR") as refused:
            wrapper.decrypt(env_file)
    message = str(refused.value)
    assert message.startswith(f"dotenvx cannot decrypt {env_file}: the temp folder {latin1_folder}")
    assert "envdrift-decrypt-" not in message
    assert list(latin1_folder.iterdir()) == []


# ---------------------------------------------------------------------------
# Looking for dotenvx creates nothing (#1100 review)
# ---------------------------------------------------------------------------


def _found_as_a_virtual_environment(entry: str) -> bool:
    """Whether ``get_venv_bin_dir`` takes the ``sys.path`` entry for a virtual environment's."""
    parts = Path(entry).parts
    return (
        ".venv" in parts
        or "venv" in parts
        or ("uv" in parts and "tools" in parts)
        or ("pipx" in parts and "venvs" in parts)
    )


@pytest.fixture
def no_dotenvx(tmp_path, monkeypatch):
    """No virtual environment to find, no dotenvx anywhere, and a fresh user home."""
    import sys

    import envdrift.cli_commands.sync_run_helpers  # noqa: F401  # imported before sys.path shrinks

    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))  # the Windows user bin folder's root
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "no-binaries"))
    monkeypatch.chdir(tmp_path)  # no .venv here
    entries = [entry for entry in sys.path if not _found_as_a_virtual_environment(entry)]
    monkeypatch.setattr(sys, "path", entries)
    return home


def test_looking_for_dotenvx_creates_nothing_in_the_user_home(no_dotenvx: Path):
    """The lookup made ``~/.local/bin`` when it found no virtual environment.

    Since #1100, ``sync --check-decryption`` asks the wrapper at start-up, so a run that
    only reported the missing binary changed the user's home first.
    """
    from typer.testing import CliRunner

    from envdrift.cli import app

    assert DotenvxWrapper().is_installed() is False

    result = CliRunner().invoke(app, ["sync", "--check-decryption"])

    assert result.exit_code == 1, result.output
    assert "dotenvx is not installed" in " ".join(result.output.split())
    assert list(no_dotenvx.iterdir()) == []


def test_looking_for_dotenvx_does_not_fail_on_a_home_it_cannot_write(no_dotenvx: Path, monkeypatch):
    """Creating the folder raised, so sync crashed instead of reporting the missing binary."""
    blocked = no_dotenvx / "file"
    blocked.write_text("not a folder\n", encoding="utf-8")
    for name in ("HOME", "USERPROFILE", "APPDATA"):
        monkeypatch.setenv(name, str(blocked))

    assert DotenvxWrapper().is_installed() is False


# ---------------------------------------------------------------------------
# normalize_dotenvx_metadata
# ---------------------------------------------------------------------------


def _keys_header() -> str:
    return (
        "#/------------------!DOTENV_PRIVATE_KEYS!-------------------/\n"
        "#/ private decryption keys. DO NOT commit to source control /\n"
        "#/----------------------------------------------------------/\n"
    )


def test_normalize_rewrites_env_file_public_key_and_comment(tmp_path):
    """The env file's public key name and dotenvx comment are canonicalized."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text(
        "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/\n"
        "# postgresql.env\n"
        "DOTENV_PUBLIC_KEY_POSTGRESQLPRODUCTION=03abc\n"
        'POSTGRES_PASSWORD="encrypted:BASE64=="\n'
    )
    keys_file = tmp_path / ".env.keys"  # absent on purpose

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    content = env_file.read_text()
    assert "DOTENV_PUBLIC_KEY_PRODUCTION=03abc" in content
    assert "POSTGRESQLPRODUCTION" not in content
    assert "# .env.production" in content
    assert "# postgresql.env" not in content


@pytest.mark.parametrize(
    ("name", "needed"),
    [
        (".env", True),
        (".env.production", False),
        (".env.staging", True),
        ("postgresql.env", True),
    ],
)
def test_only_the_env_dot_environment_name_needs_no_normalization(name, needed):
    """dotenvx names a plain ``.env`` file's key a bare ``DOTENV_PRIVATE_KEY`` (#1015).

    That is no ``DOTENV_PRIVATE_KEY_<ENVIRONMENT>``, so a plain ``.env`` is normalized
    like any other name: left as it was, vault-push --all and lock --verify-vault
    never found its key.
    """
    assert dotenvx_filename_needs_normalization(Path("svc") / name, "production") is needed


def test_a_mapped_plain_env_file_gets_the_environment_key_name(tmp_path):
    """#1015: lock and pull name a plain ``.env`` file's key for the mapping environment."""
    from envdrift.cli_commands.sync import _normalize_mapped_dotenvx_metadata
    from envdrift.encryption import EncryptionProvider

    env_file = tmp_path / ".env"
    env_text = (
        "#/-------------------[DOTENV_PUBLIC_KEY]--------------------/\n"
        'DOTENV_PUBLIC_KEY="03abc"\n'
        "\n"
        "# .env\n"
        'API_TOKEN="encrypted:BASE64=="\n'
    )
    env_file.write_text(env_text)
    keys_file = tmp_path / ".env.keys"
    keys_text = _keys_header() + "\n# .env\nDOTENV_PRIVATE_KEY=deadbeef\n"
    keys_file.write_text(keys_text)

    # lock --check is a read-only dry run: it renames nothing.
    _normalize_mapped_dotenvx_metadata(
        env_file, keys_file, "production", EncryptionProvider.DOTENVX, check_only=True
    )
    assert (env_file.read_text(), keys_file.read_text()) == (env_text, keys_text)

    _normalize_mapped_dotenvx_metadata(
        env_file, keys_file, "production", EncryptionProvider.DOTENVX
    )

    keys = keys_file.read_text()
    assert "DOTENV_PRIVATE_KEY_PRODUCTION=deadbeef" in keys
    assert "DOTENV_PRIVATE_KEY=" not in keys
    env = env_file.read_text()
    assert 'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"' in env
    assert 'DOTENV_PUBLIC_KEY="' not in env
    assert 'API_TOKEN="encrypted:BASE64=="' in env


def test_normalize_returns_when_keys_file_missing(tmp_path):
    """A missing .env.keys is a no-op (env file already handled)."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("DOTENV_PUBLIC_KEY_PRODUCTION=03abc\n")
    keys_file = tmp_path / ".env.keys"

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert not keys_file.exists()


def test_normalize_renames_generated_private_key(tmp_path):
    """A filename-derived private key is renamed to the canonical environment."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("DOTENV_PUBLIC_KEY_POSTGRESQLPRODUCTION=03abc\n")
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text(
        _keys_header()
        + "\n# postgresql.env\n"
        + "DOTENV_PRIVATE_KEY_POSTGRESQLPRODUCTION=deadbeef\n"
    )

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    content = keys_file.read_text()
    assert "DOTENV_PRIVATE_KEY_PRODUCTION=deadbeef" in content
    assert "POSTGRESQLPRODUCTION" not in content
    assert "# .env.production" in content
    assert "# postgresql.env" not in content
    assert content.endswith("\n")


def test_normalize_preserves_missing_trailing_newline_in_keys_file(tmp_path):
    """Regression for #320: a .env.keys with no trailing newline keeps none.

    The keys branch must mirror the env-file branch and only re-add a trailing
    newline when the original had one, rather than appending one unconditionally
    after a rewrite.
    """
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("DOTENV_PUBLIC_KEY_POSTGRESQLPRODUCTION=03abc\n")
    keys_file = tmp_path / ".env.keys"
    # No trailing newline on the final private-key line.
    keys_file.write_text(
        _keys_header() + "\n# postgresql.env\n" + "DOTENV_PRIVATE_KEY_POSTGRESQLPRODUCTION=deadbeef"
    )

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    content = keys_file.read_text()
    # The rewrite happened...
    assert "DOTENV_PRIVATE_KEY_PRODUCTION=deadbeef" in content
    assert "POSTGRESQLPRODUCTION" not in content
    # ...but the original no-trailing-newline shape is preserved.
    assert not content.endswith("\n")


def test_normalize_refuses_to_write_a_generated_key_over_a_different_held_one(tmp_path):
    """#938: a key dotenvx generated must never replace the held canonical key.

    The old merge wrote the generated value over ``DOTENV_PRIVATE_KEY_PRODUCTION``
    and deleted the generated line, destroying the only copy of the held key.
    Now both files stay byte for byte as they were — the env file's header is
    not rewritten either, because the conflict is found before any write (B3).
    """
    from envdrift.integrations.dotenvx import DotenvxKeyError

    env_file = tmp_path / "postgresql.env"
    env_file.write_bytes(b"# postgresql.env\r\nDOTENV_PUBLIC_KEY_POSTGRESQLDEVELOPMENT=03abc\r\n")
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text(
        _keys_header()
        + "\n# .env.production\n"
        + "DOTENV_PRIVATE_KEY_PRODUCTION=held\n"
        + "\n# postgresql.env\n"
        + "DOTENV_PRIVATE_KEY_POSTGRESQLDEVELOPMENT=fresh\n"
    )
    env_before = env_file.read_bytes()
    keys_before = keys_file.read_bytes()

    with pytest.raises(DotenvxKeyError, match=r"holds two different keys for postgresql\.env"):
        normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert keys_file.read_bytes() == keys_before
    assert env_file.read_bytes() == env_before


def test_normalize_drops_a_generated_duplicate_of_the_held_key(tmp_path):
    """The same key under both names: the duplicate dotenvx wrote goes, nothing is lost."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("DOTENV_PUBLIC_KEY_PRODUCTION=03abc\n")
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text(
        _keys_header()
        + "\n# .env.production\n"
        + "DOTENV_PRIVATE_KEY_PRODUCTION=samekey\n"
        + "\n# postgresql.env\n"
        + "DOTENV_PRIVATE_KEY_POSTGRESQLDEVELOPMENT=samekey\n"
    )

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    content = keys_file.read_text()
    assert content.count("DOTENV_PRIVATE_KEY_PRODUCTION=samekey") == 1
    assert "POSTGRESQLDEVELOPMENT" not in content
    assert "# postgresql.env" not in content


def test_normalize_keeps_line_endings_and_unrelated_mentions(tmp_path):
    """Only line-start key names and the filename comment change; CRLF is kept.

    The files are written as bytes, so Windows text mode cannot turn LF into
    CRLF, and a value that merely mentions a key name is not rewritten.
    """
    env_file = tmp_path / "postgresql.env"
    env_file.write_bytes(
        b"# postgresql.env\r\n"
        b"export DOTENV_PUBLIC_KEY_POSTGRESQLDEVELOPMENT=03abc\r\n"
        b"NOTE=see DOTENV_PUBLIC_KEY_OTHER=x\r\n"
    )
    keys_file = tmp_path / ".env.keys"  # absent

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert env_file.read_bytes() == (
        b"# .env.production\r\n"
        b"export DOTENV_PUBLIC_KEY_PRODUCTION=03abc\r\n"
        b"NOTE=see DOTENV_PUBLIC_KEY_OTHER=x\r\n"
    )


def test_normalize_renames_an_export_form_generated_key(tmp_path):
    """The generated line keeps its own form (``export``, spacing); only the name changes."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("A=1\n")
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text("# postgresql.env\nexport DOTENV_PRIVATE_KEY_POSTGRESQLDEVELOPMENT = k1\n")

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert keys_file.read_text() == "# .env.production\nexport DOTENV_PRIVATE_KEY_PRODUCTION = k1\n"


def test_normalize_rejects_a_non_utf8_env_file_before_writing(tmp_path):
    env_file = tmp_path / "postgresql.env"
    env_file.write_bytes(b"A=caf\xe9\n")
    keys_file = tmp_path / ".env.keys"
    keys_file.write_text("# postgresql.env\nDOTENV_PRIVATE_KEY_POSTGRESQLDEVELOPMENT=k1\n")
    keys_before = keys_file.read_bytes()

    with pytest.raises(ValueError, match="not valid UTF-8"):
        normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert keys_file.read_bytes() == keys_before


def test_normalize_noop_when_no_custom_comment(tmp_path):
    """Without the dotenvx custom-filename comment, .env.keys is left untouched."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("DOTENV_PUBLIC_KEY_PRODUCTION=03abc\n")
    keys_file = tmp_path / ".env.keys"
    original = _keys_header() + "\nDOTENV_PRIVATE_KEY_PRODUCTION=already\n"
    keys_file.write_text(original)

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert keys_file.read_text() == original


def test_normalize_noop_when_comment_has_no_following_key(tmp_path):
    """A custom comment with no private key after it does not crash or change keys."""
    env_file = tmp_path / "postgresql.env"
    env_file.write_text("DOTENV_PUBLIC_KEY_PRODUCTION=03abc\n")
    keys_file = tmp_path / ".env.keys"
    original = _keys_header() + "\n# postgresql.env\n\n# another-section\n"
    keys_file.write_text(original)

    normalize_dotenvx_metadata(env_file, keys_file, "production")

    assert keys_file.read_text() == original

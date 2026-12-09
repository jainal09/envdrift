"""envdrift hands dotenvx a path it opens as that very file, or refuses the path first.

The helpers are in ``envdrift.integrations.dotenvx_paths``: whitespace dotenvx trims off one
argument and not the other (#1118), a byte that is not UTF-8, which dotenvx reads as another
character (#1102), and the check a command that writes before it decrypts makes of what the
decrypt would refuse.
"""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from envdrift.integrations.dotenvx import DotenvxWrapper


@pytest.mark.parametrize("lead", [" ", "\t", "\u00a0", "\ufeff", "\u3000", "\u2028"])
def test_dash_safe_path_prefixes_leading_whitespace(lead):
    """#1118: dotenvx trims JavaScript's whitespace (the BOM included) off ``-f`` only."""
    from envdrift.integrations.dotenvx import _dash_safe_path

    path = f"{lead}partial/.env.keys"
    assert _dash_safe_path(path) == f".{os.sep}{path}"
    assert _dash_safe_path(f"partial{lead}/.env.keys") == f"partial{lead}/.env.keys"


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

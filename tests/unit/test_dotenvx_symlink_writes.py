"""The dotenvx wrapper writes a symlinked env file's target, never over the link (#1028).

dotenvx follows a symlink when it writes. envdrift's own writes around it (the LF-staged
text dotenvx encrypts, the put-back after a failed run, the renamed key metadata)
renamed a temp file over the path, which turned the link into a regular file and left
the target as it was. These tests use real files and real symlinks; no dotenvx runs.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from envdrift.integrations.dotenvx import (
    _EncryptSnapshot,
    _replace_file,
    normalize_dotenvx_metadata,
)

# git checks symlinks out as plain files on Windows by default, and making one needs
# privileges there.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="symlinks on Windows")


def _link(tmp_path: Path, name: str, content: bytes) -> tuple[Path, Path]:
    """``config/<name>``, a symlink to ``shared/<name>.target`` holding ``content``."""
    (tmp_path / "shared").mkdir(exist_ok=True)
    (tmp_path / "config").mkdir(exist_ok=True)
    target = tmp_path / "shared" / f"{name}.target"
    target.write_bytes(content)
    link = tmp_path / "config" / name
    try:
        link.symlink_to(Path("..") / "shared" / target.name)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")
    return link, target


def _assert_still_linked(link: Path, target: Path) -> None:
    assert link.is_symlink(), "the link was replaced by a regular file"
    assert link.readlink() == Path("..") / "shared" / target.name


def test_replace_file_writes_the_target_and_keeps_the_link(tmp_path: Path) -> None:
    link, target = _link(tmp_path, ".env.production", b"JWT_SECRET=plain\r\n")

    _replace_file(link, b"JWT_SECRET=plain\n")

    _assert_still_linked(link, target)
    assert target.read_bytes() == b"JWT_SECRET=plain\n"
    assert sorted(path.name for path in (tmp_path / "config").iterdir()) == [".env.production"]


def test_a_put_back_restores_the_target_of_a_symlinked_env_file(tmp_path: Path) -> None:
    """After a failed encrypt, the target gets its bytes back, CRLF included."""
    original = b"JWT_SECRET=plain\r\nAPI=abc\r\n"
    link, target = _link(tmp_path, ".env.production", original)
    snapshot = _EncryptSnapshot.take(link, tmp_path / "config" / ".env.keys")
    target.write_bytes(b"JWT_SECRET=plain\nAPI=abc\n")  # what the staging wrote

    snapshot.restore()

    _assert_still_linked(link, target)
    assert target.read_bytes() == original


def test_a_put_back_restores_the_target_of_a_symlinked_keys_file(tmp_path: Path) -> None:
    keys = b"DOTENV_PRIVATE_KEY_PRODUCTION=held\n"
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / ".env.production").write_bytes(b"A=1\n")
    link, target = _link(tmp_path, ".env.keys", keys)
    snapshot = _EncryptSnapshot.take(tmp_path / "config" / ".env.production", link)
    target.write_bytes(keys + b"DOTENV_PRIVATE_KEY_PRODUCTION=minted\n")

    snapshot.restore()

    _assert_still_linked(link, target)
    assert target.read_bytes() == keys


def test_normalized_metadata_goes_to_the_target_of_a_symlinked_env_file(tmp_path: Path) -> None:
    link, target = _link(
        tmp_path,
        "postgresql.env",
        b'DOTENV_PUBLIC_KEY_POSTGRESQLDEVELOPMENT="03ab"\n\n# postgresql.env\nA=encrypted:x\n',
    )

    normalize_dotenvx_metadata(link, tmp_path / "config" / ".env.keys", "production")

    _assert_still_linked(link, target)
    assert target.read_bytes() == (
        b'DOTENV_PUBLIC_KEY_PRODUCTION="03ab"\n\n# .env.production\nA=encrypted:x\n'
    )


def test_the_renamed_key_goes_to_the_target_of_a_symlinked_keys_file(tmp_path: Path) -> None:
    """The keys file's rename is the other write: the link stays, its target gets the name."""
    link, target = _link(
        tmp_path, ".env.keys", b"# postgresql.env\nDOTENV_PRIVATE_KEY_POSTGRESQLDEVELOPMENT=1f\n"
    )
    env_file = tmp_path / "config" / "postgresql.env"
    env_file.write_bytes(b'DOTENV_PUBLIC_KEY_POSTGRESQLDEVELOPMENT="03ab"\nA=encrypted:x\n')

    normalize_dotenvx_metadata(env_file, link, "production")

    _assert_still_linked(link, target)
    assert target.read_bytes() == b"# .env.production\nDOTENV_PRIVATE_KEY_PRODUCTION=1f\n"
    assert env_file.read_bytes() == b'DOTENV_PUBLIC_KEY_PRODUCTION="03ab"\nA=encrypted:x\n'
    assert sorted(path.name for path in (tmp_path / "config").iterdir()) == [
        ".env.keys",
        "postgresql.env",
    ]

"""Edge cases of lock's key re-label (B5): find the file's key by its public key.

The CLI flow (re-label, dry run, warning, idempotence) is covered in
tests/unit/coverage/test_cov_cli_commands_sync.py and, against the real dotenvx
binary, in tests/integration/test_dotenvx_key_reuse.py.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from envdrift.cli_commands.sync_lock_relabel import relabel_dotenvx_key
from tests.helpers import DOTENVX_KEY_PAIRS

(K1, PUB1), (K2, PUB2) = DOTENVX_KEY_PAIRS[0], DOTENVX_KEY_PAIRS[1]
EXPECTED = "DOTENV_PRIVATE_KEY_PRODUCTION"


def _files(tmp_path: Path, env_text: str, keys_text: str | None) -> tuple[Path, Path]:
    # Bytes, so Windows newline translation cannot change the line ends under test.
    env_file = tmp_path / ".env.production"
    env_file.write_bytes(env_text.encode("utf-8"))
    keys_file = tmp_path / ".env.keys"
    if keys_text is not None:
        keys_file.write_bytes(keys_text.encode("utf-8"))
    return env_file, keys_file


@pytest.mark.parametrize(
    "keys_text",
    [None, f"{EXPECTED}={K1}\n", ""],
    ids=["no-keys-file", "expected-already-held", "no-other-key"],
)
def test_nothing_to_relabel(tmp_path: Path, keys_text: str | None):
    env_file, keys_file = _files(tmp_path, f'DOTENV_PUBLIC_KEY_STAGING="{PUB1}"\n', keys_text)

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "none"


def test_a_value_dotenvx_cannot_use_is_not_a_source(tmp_path: Path):
    env_file, keys_file = _files(
        tmp_path, f'DOTENV_PUBLIC_KEY_STAGING="{PUB1}"\n', "DOTENV_PRIVATE_KEY_STAGING=garbage\n"
    )

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "no_key"
    assert "holds no key for this file" in outcome.message


def test_two_matching_keys_are_ambiguous(tmp_path: Path):
    env_file, keys_file = _files(
        tmp_path,
        f'DOTENV_PUBLIC_KEY_STAGING="{PUB1}"\nDOTENV_PUBLIC_KEY_QA="{PUB2}"\n',
        f"DOTENV_PRIVATE_KEY_STAGING={K1}\nDOTENV_PRIVATE_KEY_QA={K2}\n",
    )
    before = (env_file.read_bytes(), keys_file.read_bytes())

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "failed"
    assert "2 different keys" in outcome.message
    assert (env_file.read_bytes(), keys_file.read_bytes()) == before


def test_an_unreadable_keys_file_fails_cleanly(tmp_path: Path):
    env_file, keys_file = _files(tmp_path, "A=encrypted:x\n", None)
    keys_file.write_bytes(b"DOTENV_PRIVATE_KEY_STAGING=caf\xe9\n")

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "failed"
    assert "cannot read" in outcome.message


def _renamed_pair(tmp_path: Path) -> tuple[Path, Path, dict[Path, bytes]]:
    env_file, keys_file = _files(
        tmp_path,
        f'DOTENV_PUBLIC_KEY_STAGING="{PUB1}"\n\n# .env.staging\nA=encrypted:x\n',
        f"DOTENV_PRIVATE_KEY_STAGING={K1}\n",
    )
    return env_file, keys_file, {env_file: env_file.read_bytes(), keys_file: keys_file.read_bytes()}


def test_a_failed_write_puts_both_files_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    env_file, keys_file, before = _renamed_pair(tmp_path)
    real_replace = Path.replace

    def failing_replace(self: Path, target):
        # The keys file is written first; the env file's rename then fails.
        if Path(target) == env_file:
            raise OSError("disk full")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", failing_replace)

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "failed"
    assert "disk full" in outcome.message
    assert "could not put back" not in outcome.message
    assert {path: path.read_bytes() for path in before} == before
    # A failed write leaves no temp file next to the keys.
    assert sorted(path.name for path in tmp_path.iterdir()) == [".env.keys", ".env.production"]


def test_a_failed_put_back_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """When the keys file cannot be put back, the message says so instead of "nothing"."""
    env_file, keys_file, _ = _renamed_pair(tmp_path)
    real_replace = Path.replace
    keys_writes = 0

    def failing_replace(self: Path, target):
        nonlocal keys_writes
        if Path(target) == env_file:
            raise OSError("disk full")
        keys_writes += 1
        if keys_writes > 1:
            raise OSError("read-only now")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", failing_replace)

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "failed"
    assert "disk full" in outcome.message
    assert f"could not put back {keys_file} (read-only now)" in outcome.message


def test_relabel_renames_the_header_and_its_filename_line(tmp_path: Path):
    env_file, keys_file = _files(
        tmp_path,
        f'export DOTENV_PUBLIC_KEY_STAGING="{PUB1}" # -fk .env.keys\r\n\r\n# .env.staging\r\nA=encrypted:x\r\n',
        f"# .env.staging\nDOTENV_PRIVATE_KEY_STAGING={K1}\n",
    )

    outcome = relabel_dotenvx_key(env_file, keys_file, EXPECTED, apply=True)

    assert outcome.action == "relabeled"
    assert outcome.old_name == "DOTENV_PRIVATE_KEY_STAGING"
    assert (
        env_file.read_bytes()
        == (
            f'export DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}" # -fk .env.keys\r\n'
            "\r\n# .env.production\r\nA=encrypted:x\r\n"
        ).encode()
    )
    assert keys_file.read_text(encoding="utf-8") == (
        f"# .env.staging\nDOTENV_PRIVATE_KEY_STAGING={K1}\n\n# .env.production\n{EXPECTED}={K1}\n"
    )


def _linked_pair(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    """``config/.env.production`` and ``config/.env.keys``, symlinks into ``shared/``.

    Returns the env link, the keys link, and the file each points to.
    """
    if sys.platform == "win32":
        pytest.skip("making a symlink needs privileges on Windows")
    (tmp_path / "shared").mkdir()
    (tmp_path / "config").mkdir()
    env_target = tmp_path / "shared" / "production.env"
    env_target.write_bytes(
        f'DOTENV_PUBLIC_KEY_STAGING="{PUB1}"\n\n# .env.staging\nA=encrypted:x\n'.encode()
    )
    keys_target = tmp_path / "shared" / "production.keys"
    keys_target.write_bytes(f"# .env.staging\nDOTENV_PRIVATE_KEY_STAGING={K1}\n".encode())
    env_link = tmp_path / "config" / ".env.production"
    keys_link = tmp_path / "config" / ".env.keys"
    try:
        env_link.symlink_to(Path("..") / "shared" / env_target.name)
        keys_link.symlink_to(Path("..") / "shared" / keys_target.name)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")
    return env_link, keys_link, env_target, keys_target


def test_relabel_writes_the_files_symlinks_point_to(tmp_path: Path):
    """A temp file renamed over each link made it a regular file: the targets kept the old name.

    So the shared keys file never got the expected name, and a copy of the key was left
    in the link's place (#1028).
    """
    env_link, keys_link, env_target, keys_target = _linked_pair(tmp_path)

    outcome = relabel_dotenvx_key(env_link, keys_link, EXPECTED, apply=True)

    assert outcome.action == "relabeled"
    assert env_link.is_symlink(), "the env file's link was replaced by a regular file"
    assert keys_link.is_symlink(), "the keys file's link was replaced by a regular file"
    assert keys_target.read_text(encoding="utf-8") == (
        f"# .env.staging\nDOTENV_PRIVATE_KEY_STAGING={K1}\n\n# .env.production\n{EXPECTED}={K1}\n"
    )
    assert env_target.read_bytes() == (
        f'DOTENV_PUBLIC_KEY_PRODUCTION="{PUB1}"\n\n# .env.production\nA=encrypted:x\n'.encode()
    )
    assert sorted(path.name for path in (tmp_path / "config").iterdir()) == [
        ".env.keys",
        ".env.production",
    ]


def test_a_failed_relabel_puts_back_the_files_symlinks_point_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    env_link, keys_link, env_target, keys_target = _linked_pair(tmp_path)
    before = {env_target: env_target.read_bytes(), keys_target: keys_target.read_bytes()}
    real_replace = Path.replace

    def failing_replace(self: Path, target):
        # The keys file is written first; the env file's write then fails.
        if Path(target) in (env_link, env_target):
            raise OSError("disk full")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", failing_replace)

    outcome = relabel_dotenvx_key(env_link, keys_link, EXPECTED, apply=True)

    assert outcome.action == "failed"
    assert "could not put back" not in outcome.message
    assert env_link.is_symlink()
    assert keys_link.is_symlink(), "the put-back replaced the keys file's link"
    assert {path: path.read_bytes() for path in before} == before


def _build_relabel_lock_fixture(tmp_path: Path):
    """Build a minimal ``_LockFile`` and ``LockRequest`` for relabel helper tests."""
    from types import SimpleNamespace

    from envdrift.cli_commands.sync_lock_helpers import LockRequest, _LockFile

    env_file = tmp_path / ".env.production"
    keys_file = tmp_path / ".env.keys"
    env_file.write_text("A=encrypted:x\n", encoding="utf-8")
    keys_file.write_text(f"DOTENV_PRIVATE_KEY={K1}\n", encoding="utf-8")
    request = LockRequest(
        config_file=None,
        provider=None,
        vault_url=None,
        region=None,
        project_id=None,
        force=False,
        profile=None,
        verify_vault=False,
        sync_keys=False,
        check_only=False,
        all_files=False,
    )
    lock_file = _LockFile(
        mapping=SimpleNamespace(),  # type: ignore[arg-type]
        env_file=env_file,
        keys_file=keys_file,
        environment="production",
    )
    return request, lock_file


@pytest.mark.parametrize(
    ("action", "message", "expect_warning"),
    [
        ("none", "", False),
        ("no_key", "keys file has no matching key", True),
    ],
)
def test_maybe_relabel_mismatched_key_returns_false_on_concurrent_non_relabel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    message: str,
    expect_warning: bool,
):
    """Concurrent ``"none"``/``"no_key"`` returns ``False`` so mismatch checking runs."""
    from types import SimpleNamespace

    import envdrift.cli_commands.sync_lock_helpers as helpers_mod
    from envdrift.cli_commands.sync_lock_helpers import (
        _handle_dotenvx_relabel,
        _LockEncryptContext,
        _LockState,
    )
    from envdrift.cli_commands.sync_lock_relabel import RelabelOutcome
    from envdrift.encryption import EncryptionProvider

    monkeypatch.setattr(helpers_mod, "_key_cannot_decrypt", lambda *_a, **_kw: None)
    request, lock_file = _build_relabel_lock_fixture(tmp_path)
    calls = 0

    def fake_non_relabel(_env: Path, _keys: Path, _expected: str, *, apply: bool) -> RelabelOutcome:
        nonlocal calls
        calls += 1
        if not apply:
            return RelabelOutcome("relabeled", old_name="DOTENV_PRIVATE_KEY", key_value=K1)
        return RelabelOutcome(action, message=message)  # type: ignore[arg-type]

    ctx = _LockEncryptContext(
        request=request,
        command=SimpleNamespace(),  # type: ignore[arg-type]
        encryption=SimpleNamespace(provider=EncryptionProvider.DOTENVX),  # type: ignore[arg-type]
        sops_kwargs={},
        partial_clear=set(),
        partial_combined=set(),
        runtime=SimpleNamespace(relabel_key=fake_non_relabel),  # type: ignore[arg-type]
    )
    state = _LockState()
    assert _handle_dotenvx_relabel(lock_file, "A=encrypted:x\n", ctx, state) is False
    assert calls == 2
    assert state.relabeled == 0
    assert state.errors == []
    assert any("keys file has no matching key" in w for w in state.warnings) is expect_warning


def test_maybe_relabel_mismatched_key_fails_closed_on_concurrent_key_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Concurrent key-value swap during relabel fails closed instead of normalizing."""
    from types import SimpleNamespace

    import envdrift.cli_commands.sync_lock_helpers as helpers_mod
    from envdrift.cli_commands.sync_lock_helpers import (
        _handle_dotenvx_relabel,
        _LockEncryptContext,
        _LockState,
    )
    from envdrift.cli_commands.sync_lock_relabel import RelabelOutcome
    from envdrift.encryption import EncryptionProvider

    monkeypatch.setattr(helpers_mod, "_key_cannot_decrypt", lambda *_a, **_kw: None)
    request, lock_file = _build_relabel_lock_fixture(tmp_path)

    def fake_swapped(_env: Path, _keys: Path, _expected: str, *, apply: bool) -> RelabelOutcome:
        if not apply:
            return RelabelOutcome("relabeled", old_name="DOTENV_PRIVATE_KEY", key_value=K1)
        return RelabelOutcome("relabeled", old_name="DOTENV_PRIVATE_KEY", key_value=K2)

    ctx = _LockEncryptContext(
        request=request,
        command=SimpleNamespace(),  # type: ignore[arg-type]
        encryption=SimpleNamespace(provider=EncryptionProvider.DOTENVX),  # type: ignore[arg-type]
        sops_kwargs={},
        partial_clear=set(),
        partial_combined=set(),
        runtime=SimpleNamespace(relabel_key=fake_swapped),  # type: ignore[arg-type]
    )
    state = _LockState()
    assert _handle_dotenvx_relabel(lock_file, "A=encrypted:x\n", ctx, state) is True
    assert state.relabeled == 0
    assert any("key file changed during relabel" in err for err in state.errors)


def test_key_cannot_decrypt_treats_chained_timeout_expired_as_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """``subprocess.TimeoutExpired`` chained into ``DotenvxError`` reports timeout, not bad key."""
    import subprocess

    from envdrift.cli_commands.sync_lock_helpers import _key_cannot_decrypt, _LockState
    from envdrift.integrations.dotenvx import DotenvxError, DotenvxWrapper

    _, lock_file = _build_relabel_lock_fixture(tmp_path)

    def raise_timeout_expired(*_a, **_kw):
        err = DotenvxError("dotenvx check aborted")
        err.__cause__ = subprocess.TimeoutExpired(cmd=["dotenvx"], timeout=5)
        raise err

    monkeypatch.setattr(DotenvxWrapper, "check_decryption", raise_timeout_expired)
    state = _LockState()
    assert _key_cannot_decrypt(lock_file, K1, "A=encrypted:x\n", state) is True
    assert any("could not check that" in err for err in state.errors)
    assert not any("Replace each value" in err for err in state.errors)

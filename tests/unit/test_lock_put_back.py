"""Unit tests for #1026: lock puts back the dotenvx header of a file it does not finish.

``lock`` renames a custom ``env_file``'s dotenvx metadata (its public-key header, its
``# <file>`` line and the private key's name in the keys file) before it decides what to
do with the file. When it then refuses the file, is declined, or fails it, the rename is
put back, but only while each file still holds the bytes the rename wrote. These tests
run the put-back on real files in ``tmp_path``. The test that runs the real ``lock`` CLI
needs the dotenvx binary, so it is in ``tests/integration/test_lock_put_back_e2e.py``.
The end-to-end versions, which run the CLI as a subprocess with the real dotenvx binary,
are in ``tests/integration/test_lock_outcome_e2e.py``.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from envdrift.cli_commands.sync_lock_helpers import (
    _EncryptTask,
    _EncryptTaskOutcome,
    _lock_encrypt_failure,
    _LockFile,
    _LockState,
    _put_back_metadata,
    _Rewrite,
)
from envdrift.sync.config import ServiceMapping
from tests.lock_helpers import ENV_BEFORE, KEYS_BEFORE

# ENV_BEFORE and KEYS_BEFORE as lock's rename leaves them for the production environment.
ENV_AFTER = b'DOTENV_PUBLIC_KEY_PRODUCTION="02ab"\n\n# .env.production\nA=encrypted:x\n'
KEYS_AFTER = b"# .env.production\nDOTENV_PRIVATE_KEY_PRODUCTION=11\n"


def _renamed(tmp_path: Path) -> _LockFile:
    """A custom env file and its keys file as lock's rename left them."""
    env_file, keys_file = tmp_path / "custom.env", tmp_path / ".env.keys"
    env_file.write_bytes(ENV_AFTER)
    keys_file.write_bytes(KEYS_AFTER)
    return _LockFile(
        mapping=ServiceMapping(secret_name="svc-key", folder_path=tmp_path),
        env_file=env_file,
        keys_file=keys_file,
        environment="production",
        rewrites=(
            _Rewrite(env_file, ENV_BEFORE, ENV_AFTER),
            _Rewrite(keys_file, KEYS_BEFORE, KEYS_AFTER),
        ),
    )


class TestPutBackMetadata:
    def test_both_files_go_back(self, tmp_path: Path) -> None:
        file = _renamed(tmp_path)
        state = _LockState()

        _put_back_metadata(file, state)

        assert file.env_file.read_bytes() == ENV_BEFORE
        assert file.keys_file.read_bytes() == KEYS_BEFORE
        assert state.errors == []

    def test_a_keys_file_changed_since_is_left_as_it_is(self, tmp_path: Path) -> None:
        """Another mapping's rename, or a key dotenvx wrote, must never be lost."""
        file = _renamed(tmp_path)
        changed = KEYS_AFTER + b"DOTENV_PRIVATE_KEY_STAGING=22\n"
        file.keys_file.write_bytes(changed)

        _put_back_metadata(file, _LockState())

        assert file.env_file.read_bytes() == ENV_BEFORE
        assert file.keys_file.read_bytes() == changed

    def test_an_env_file_changed_since_keeps_the_keys_file_too(self, tmp_path: Path) -> None:
        """The pair stays together: the header the keys file's names belong to is still there."""
        file = _renamed(tmp_path)
        encrypted = ENV_AFTER + b"B=encrypted:y\n"
        file.env_file.write_bytes(encrypted)

        _put_back_metadata(file, _LockState())

        assert file.env_file.read_bytes() == encrypted
        assert file.keys_file.read_bytes() == KEYS_AFTER

    def test_a_write_that_fails_is_an_error_naming_the_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        file = _renamed(tmp_path)
        state = _LockState()

        def refuse(path: Path, content: object) -> None:
            raise OSError("read-only file system")

        monkeypatch.setattr("envdrift.sync.operations.atomic_write", refuse)

        _put_back_metadata(file, state)

        assert state.error_count == 1
        assert "could not put back the dotenvx header envdrift renamed in" in state.errors[0]
        assert "read-only file system" in state.errors[0]
        assert file.keys_file.read_bytes() == KEYS_AFTER


class TestLockEncryptFailure:
    def _outcome(self, result: object, error: object) -> _EncryptTaskOutcome:
        task = _EncryptTask(
            mapping=ServiceMapping(secret_name="s", folder_path=Path("svc")),
            env_file=Path("svc/.env.production"),
            env_keys_file=Path("svc/.env.keys"),
            effective_environment="production",
        )
        return _EncryptTaskOutcome(task=task, result=result, error=error)

    def test_reasons(self) -> None:
        assert _lock_encrypt_failure(self._outcome(None, "boom")) == "boom"
        assert _lock_encrypt_failure(self._outcome(None, None)) == "unknown error"
        refused = SimpleNamespace(success=False, message="refused")
        assert _lock_encrypt_failure(self._outcome(refused, None)) == "refused"
        assert _lock_encrypt_failure(self._outcome(SimpleNamespace(success=True), None)) is None

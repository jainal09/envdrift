"""A failed decrypt's recovery advice reads the file name literally (#1123).

``DecryptSnapshot.restore`` gives the git commands that restore a file it could not write back
(``_unrestored_advice``), which pull-partial, pull, decrypt and vault-pull share. The helpers
are those of ``test_decrypt_restore``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.test_decrypt_restore import (
    _ENCRYPTED,
    _PARTLY_DECRYPTED,
    _fail_writes,
    _git,
    _init_repo,
    _recovery_commands,
    _run_each,
    _snapshot,
)


def test_a_secret_file_whose_name_git_reads_as_a_pattern(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``git checkout -- 'prod[1].secret'`` also overwrote ``prod1.secret`` (#1123).

    A git newer than 2.43 reads a pathspec as a pattern even when a file of that very
    name is tracked, so the recovery advice discarded the uncommitted changes of every
    file the name fits. git reads the name literally now.
    """
    _init_repo(tmp_path)
    monkeypatch.chdir(tmp_path)
    secret = tmp_path / "prod[1].secret"
    other = tmp_path / "prod1.secret"
    secret.write_bytes(_ENCRYPTED)
    other.write_text("KEPT=committed\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "a secret file named like a pattern")
    other.write_text("KEPT=uncommitted work\n", encoding="utf-8")
    snapshot = _snapshot(Path(secret.name))
    secret.write_bytes(_PARTLY_DECRYPTED)
    _fail_writes(monkeypatch, secret)

    note = snapshot.restore()

    unmark, checkout = _recovery_commands(note)
    assert checkout.startswith("git --literal-pathspecs checkout -- "), note
    # git writes the file itself, so the failing Python write above is not in its way.
    _run_each(tmp_path, unmark, checkout)
    assert secret.read_bytes() == _ENCRYPTED
    assert other.read_text(encoding="utf-8") == "KEPT=uncommitted work\n"

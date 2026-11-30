"""#1026 with the real dotenvx binary: lock puts back a declined custom env_file's header.

The real ``lock`` CLI runs through ``CliRunner`` on a custom ``env_file`` whose dotenvx
metadata is named for ``custom.env``, with the real dotenvx binary; only the vault loader
and the git hook setup are stand-ins. ``tests/unit/test_lock_put_back.py`` runs the
put-back itself on real files, and the metadata both files use is in
``tests/lock_helpers.py``. The end-to-end versions, which run the CLI as a subprocess,
are in ``tests/integration/test_lock_outcome_e2e.py``.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from tests.lock_helpers import ENV_BEFORE, KEYS_BEFORE
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.sync.config import ServiceMapping, SyncConfig


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed")
def test_declined_custom_env_file_keeps_its_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real lock CLI on a file dotenvx named for ``custom.env``; only the vault is stubbed."""
    svc = tmp_path / "svc"
    svc.mkdir()
    (svc / "custom.env").write_bytes(ENV_BEFORE.replace(b"A=encrypted:x", b"A=plain"))
    (svc / ".env.keys").write_bytes(KEYS_BEFORE)
    before = ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes())
    config = SyncConfig(
        mappings=[
            ServiceMapping(
                secret_name="svc-key",
                folder_path=svc,
                environment="production",
                env_file=Path("custom.env"),
            )
        ]
    )
    monkeypatch.setattr(
        "envdrift.cli_commands.sync.load_sync_config_and_client",
        lambda **_: (config, object(), "hashicorp", "http://vault", None, None),
    )
    monkeypatch.setattr("envdrift.integrations.hook_check.ensure_git_hook_setup", lambda **_: [])
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(app, ["lock"], input="n\n")

    assert result.exit_code == 1, result.output  # a declined file is left in plaintext (#969)
    assert "skipped (user declined)" in " ".join(result.output.split())
    assert ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes()) == before

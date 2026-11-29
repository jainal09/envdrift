"""End-to-end regression tests for user story #1038: lock reports only what it did.

``envdrift lock`` must not report a success that did not happen. These tests drive the
real ``envdrift`` CLI as a subprocess with the real ``dotenvx`` binary on real files in
``tmp_path``. No vault is contacted: none of them passes ``--verify-vault`` or
``--sync-keys``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
]

CONFIG = """\
[encryption]
backend = "dotenvx"

[vault]
provider = "aws"

[vault.aws]
region = "us-east-1"
"""

MAPPING = """
[[vault.sync.mappings]]
secret_name = "{secret}"
folder_path = "{folder}"
environment = "production"
"""


def _child_env(integration_env: dict[str, str]) -> dict[str, str]:
    """The CLI's environment, without a dotenvx key from the parent shell."""
    env = dict(integration_env)
    for name in [name for name in env if name.startswith("DOTENV_PRIVATE_KEY")]:
        env.pop(name)
    env.pop("DOTENV_KEY", None)
    return env


def _lock(
    envdrift_cmd: list[str],
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    answers: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the real ``envdrift lock`` in ``cwd``, typing ``answers`` at its prompts."""
    return subprocess.run(
        [*envdrift_cmd, "lock", *args],
        cwd=cwd,
        env=env,
        input=answers,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _norm(result: subprocess.CompletedProcess[str]) -> str:
    """Rich output with its soft wraps collapsed, for width-independent asserts."""
    return " ".join((result.stdout + result.stderr).split())


def _project(root: Path, folders: list[str]) -> dict[str, Path]:
    """A project mapping each folder's ``.env.production``, each holding one plaintext value."""
    root.mkdir(parents=True, exist_ok=True)
    config = CONFIG + "".join(
        MAPPING.format(secret=f"{folder}-key", folder=folder) for folder in folders
    )
    (root / "envdrift.toml").write_text(config, encoding="utf-8")
    files: dict[str, Path] = {}
    for folder in folders:
        (root / folder).mkdir()
        env_file = root / folder / ".env.production"
        env_file.write_text(f"API_TOKEN={folder}-plain-secret\n", encoding="utf-8")
        files[folder] = env_file
    return files


class TestDeclinedPrompt:
    """#969: a declined prompt leaves the file in plaintext, and lock says so."""

    def test_declined_file_is_named_and_lock_fails(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        files = _project(tmp_path / "project", ["svc"])
        before = files["svc"].read_bytes()

        result = _lock(
            envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), answers="n\n"
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert "svc/.env.production - skipped (user declined)" in out
        assert "ready to commit" not in out
        assert "Lock complete" not in out
        assert (
            "Not locked: 1 file(s) left in plaintext because encrypting them was declined: "
            "svc/.env.production." in out
        )
        assert "svc/.env.production: left in plaintext (encryption declined)" in out
        assert files["svc"].read_bytes() == before

    def test_declined_file_is_named_when_another_file_fails(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """An error ends the run before the final line: the warnings still name the file."""
        files = _project(tmp_path / "project", ["svc"])
        config = tmp_path / "project" / "envdrift.toml"
        config.write_text(
            config.read_text(encoding="utf-8") + MAPPING.format(secret="gone-key", folder="gone"),
            encoding="utf-8",
        )
        before = files["svc"].read_bytes()

        result = _lock(
            envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), answers="n\n"
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert "gone - error: folder does not exist" in out
        assert "svc/.env.production: left in plaintext (encryption declined)" in out
        assert "ready to commit" not in out
        assert files["svc"].read_bytes() == before

    def test_only_the_declined_file_is_named(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        files = _project(tmp_path / "project", ["api", "web"])

        result = _lock(
            envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), answers="y\nn\n"
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert "api/.env.production - encrypted" in out
        assert "encrypting them was declined: web/.env.production." in out
        assert "declined: api/" not in out
        assert "encrypted:" in files["api"].read_text(encoding="utf-8")
        assert files["web"].read_text(encoding="utf-8") == "API_TOKEN=web-plain-secret\n"

    def test_accepted_prompt_still_completes(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        files = _project(tmp_path / "project", ["svc"])

        result = _lock(
            envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), answers="y\n"
        )

        out = _norm(result)
        assert result.returncode == 0, out
        assert "Lock complete! Your environment files are encrypted and ready to commit." in out
        assert "Not locked" not in out
        assert "encrypted:" in files["svc"].read_text(encoding="utf-8")

"""``lock --check`` and ``sync --verify`` report a missing git hook and write none (#942).

The hook setup runs for real, in a real git repository: only the vault loading of the
sync commands is a stand-in.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import typer

from envdrift.cli_commands import sync_helpers, sync_run_helpers
from envdrift.sync.config import ServiceMapping, SyncConfig

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A git repository with direct hooks configured, as the working directory."""
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        monkeypatch.delenv(name, raising=False)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "envdrift.toml").write_text(
        '[git_hook_check]\nmethod = "direct git hook"\n', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "1000")
    return tmp_path


def _envdrift_hooks(repo: Path) -> list[str]:
    hooks = repo / ".git" / "hooks"
    return sorted(name for name in ("pre-commit", "pre-push") if (hooks / name).exists())


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_warn_hook_problems_names_the_run_that_sets_hooks_up(capsys):
    sync_helpers.warn_hook_problems(["Pre-commit config not found: x", "Unknown y."], "a", "--b")

    err = _flat(capsys.readouterr().err)
    assert (
        "[WARN] Pre-commit config not found: x. `envdrift a --b` does not set up git hooks: "
        "`envdrift a` does." in err
    )
    assert "[WARN] Unknown y. `envdrift a --b`" in err


def test_sync_verify_warns_and_writes_no_hook(repo: Path, capsys):
    sync_run_helpers._raise_hook_errors(repo / "envdrift.toml", verify=True)

    assert _envdrift_hooks(repo) == []
    err = _flat(capsys.readouterr().err)
    assert "pre-commit (not found), pre-push (not found)." in err
    assert "`envdrift sync --verify` does not set up git hooks: `envdrift sync` does." in err


def test_sync_without_verify_still_sets_the_hooks_up(repo: Path):
    sync_run_helpers._raise_hook_errors(repo / "envdrift.toml")

    assert _envdrift_hooks(repo) == ["pre-commit", "pre-push"]


def test_sync_without_verify_still_fails_on_a_hook_it_cannot_set_up(repo: Path, capsys):
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as raised:
        sync_run_helpers._raise_hook_errors(repo / "envdrift.toml")

    assert raised.value.exit_code == 1
    assert "it runs with python3, not a shell" in _flat(capsys.readouterr().err)


def _command_request(repo: Path, **options: object) -> SimpleNamespace:
    return SimpleNamespace(
        config_file=repo / "envdrift.toml",
        provider=None,
        vault_url=None,
        region=None,
        project_id=None,
        profile=None,
        **options,
    )


def _runtime() -> SimpleNamespace:
    mapping = ServiceMapping(secret_name="key", folder_path=Path("svc"), environment="production")
    config = SyncConfig(mappings=[mapping], env_keys_filename=".env.keys", max_workers=1)
    return SimpleNamespace(load_sync=lambda **_: (config, MagicMock(), "azure", None, None, None))


def test_lock_check_warns_and_writes_no_hook(repo: Path, capsys):
    context = sync_helpers._load_command_context(
        _command_request(repo, check_only=True), _runtime()
    )

    assert context.mappings
    assert _envdrift_hooks(repo) == []
    err = _flat(capsys.readouterr().err)
    assert "`envdrift lock --check` does not set up git hooks: `envdrift lock` does." in err


@pytest.mark.parametrize("options", [{"check_only": False}, {}], ids=["lock", "pull"])
def test_lock_and_pull_still_set_the_hooks_up(repo: Path, options: dict[str, object]):
    sync_helpers._load_command_context(_command_request(repo, **options), _runtime())

    assert _envdrift_hooks(repo) == ["pre-commit", "pre-push"]

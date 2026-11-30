"""``lock --check`` and ``sync --verify`` report a missing git hook and write none (#942).

The hook setup runs for real, in a real git repository: only the vault loading of the
sync commands is a stand-in. A ``[git_hook_check]`` setting that is wrong fails them, as
it fails ``envdrift lock`` and ``envdrift sync``: it is wrong in every checkout.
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
from envdrift.integrations import hook_check
from envdrift.sync.config import ServiceMapping, SyncConfig

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

# A [git_hook_check] setting wrong in every checkout, and the error envdrift sync fails with.
_WRONG_SETTINGS = {
    "unknown-method": ('method = "husky"', "Unknown git_hook_check.method value."),
    "precommit-without-config": (
        'method = "precommit.yaml"',
        "git_hook_check.precommit_config is required for precommit checks.",
    ),
}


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


def _the_run_that_sets_hooks_up(command: str, flag: str) -> str:
    return (
        f"`envdrift {command} {flag}` does not set up git hooks: `envdrift {command}` does, "
        "or says why it cannot."
    )


def test_sync_verify_warns_and_writes_no_hook(repo: Path, capsys):
    sync_run_helpers._raise_hook_errors(repo / "envdrift.toml", verify=True)

    assert _envdrift_hooks(repo) == []
    err = _flat(capsys.readouterr().err)
    assert "pre-commit (not found), pre-push (not found)." in err
    assert _the_run_that_sets_hooks_up("sync", "--verify") in err


@pytest.mark.parametrize("name", list(_WRONG_SETTINGS))
def test_sync_verify_fails_on_a_wrong_hook_setting_as_sync_does(repo: Path, capsys, name: str):
    """It warned that `envdrift sync` sets the hooks up, but sync fails on it too (cubic)."""
    section, error = _WRONG_SETTINGS[name]
    (repo / "envdrift.toml").write_text(f"[git_hook_check]\n{section}\n", encoding="utf-8")

    for verify in (False, True):
        with pytest.raises(typer.Exit) as raised:
            sync_run_helpers._raise_hook_errors(repo / "envdrift.toml", verify=verify)

        assert raised.value.exit_code == 1
        assert f"[ERROR] {error}" in _flat(capsys.readouterr().err)
    assert _envdrift_hooks(repo) == []


def test_sync_verify_does_not_promise_a_hook_sync_refuses(repo: Path, capsys):
    """`envdrift sync` exits 1 on a Python hook: the warning cannot say it sets it up."""
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    hook.chmod(0o755)

    sync_run_helpers._raise_hook_errors(repo / "envdrift.toml", verify=True)

    err = _flat(capsys.readouterr().err)
    assert "pre-commit (it runs with python3, not a shell)" in err
    assert _the_run_that_sets_hooks_up("sync", "--verify") in err
    assert "`envdrift sync` does." not in err


def test_outside_a_git_checkout_sync_verify_only_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """No hooks directory: `envdrift sync` fails there too, and --verify keeps its verdict."""
    folder = tmp_path / "no-checkout"
    folder.mkdir()
    (folder / "envdrift.toml").write_text(
        '[git_hook_check]\nmethod = "direct git hook"\n', encoding="utf-8"
    )
    monkeypatch.chdir(folder)
    monkeypatch.setenv("COLUMNS", "1000")
    if hook_check.resolve_git_hooks_path(start_dir=folder) is not None:
        pytest.skip("the test folder is inside a git checkout")

    sync_run_helpers._raise_hook_errors(folder / "envdrift.toml", verify=True)

    err = _flat(capsys.readouterr().err)
    assert "[WARN] Git hooks directory not found; cannot verify direct hooks." in err
    assert _the_run_that_sets_hooks_up("sync", "--verify") in err
    with pytest.raises(typer.Exit) as raised:
        sync_run_helpers._raise_hook_errors(folder / "envdrift.toml")
    assert raised.value.exit_code == 1


def test_sync_verify_reports_a_block_that_is_not_envdrifts_and_leaves_it(repo: Path, capsys):
    """envdrift's begin and end lines around no checks counted as installed (cubic)."""
    hooks = repo / ".git" / "hooks"
    emptied = "#!/bin/sh\n# >>> envdrift hook: pre-commit\n# <<< envdrift hook: pre-commit\n"
    (hooks / "pre-commit").write_text(emptied, encoding="utf-8")
    pre_push = hook_check._format_hook_block(hook_check._PRE_PUSH_HOOK_LINES)
    (hooks / "pre-push").write_text(f"#!/bin/sh\n{pre_push}", encoding="utf-8")
    for name in ("pre-commit", "pre-push"):
        (hooks / name).chmod(0o755)

    sync_run_helpers._raise_hook_errors(repo / "envdrift.toml", verify=True)

    err = _flat(capsys.readouterr().err)
    assert "pre-commit (its envdrift block differs from the one this envdrift writes)." in err
    assert "pre-push (" not in err
    assert (hooks / "pre-commit").read_text(encoding="utf-8") == emptied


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
    assert _the_run_that_sets_hooks_up("lock", "--check") in err


@pytest.mark.parametrize("name", list(_WRONG_SETTINGS))
def test_lock_check_fails_on_a_wrong_hook_setting_as_lock_does(repo: Path, capsys, name: str):
    """It warned that `envdrift lock` sets the hooks up, but lock fails on it too (cubic)."""
    section, error = _WRONG_SETTINGS[name]
    (repo / "envdrift.toml").write_text(f"[git_hook_check]\n{section}\n", encoding="utf-8")

    for check_only in (False, True):
        with pytest.raises(typer.Exit) as raised:
            sync_helpers._load_command_context(
                _command_request(repo, check_only=check_only), _runtime()
            )

        assert raised.value.exit_code == 1
        assert f"[ERROR] {error}" in _flat(capsys.readouterr().err)
    assert _envdrift_hooks(repo) == []


@pytest.mark.parametrize("options", [{"check_only": False}, {}], ids=["lock", "pull"])
def test_lock_and_pull_still_set_the_hooks_up(repo: Path, options: dict[str, object]):
    sync_helpers._load_command_context(_command_request(repo, **options), _runtime())

    assert _envdrift_hooks(repo) == ["pre-commit", "pre-push"]

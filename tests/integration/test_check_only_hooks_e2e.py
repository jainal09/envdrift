"""``lock --check`` and ``sync --verify`` set up no git hooks: they change nothing (#942).

Both are documented as making no changes, yet with ``[git_hook_check]`` set they ran the
hook setup that writes files: ``lock --check`` added envdrift's hooks to a valid
``.pre-commit-config.yaml`` (and envdrift's own pre-push hook runs it, so a push rewrote
the user's config), and so did ``sync --verify``. With direct hooks they wrote
``.git/hooks/pre-commit`` and ``pre-push``. A check-only run now reports a missing hook
as a warning and leaves every file as it was.

The tests run the real ``envdrift`` CLI, the real dotenvx binary and real git; the
``sync --verify`` test verifies against the real HashiCorp Vault container.
"""

from __future__ import annotations

import contextlib
import importlib.util
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from tests.integration.conftest import VAULT_ROOT_TOKEN

from envdrift.integrations.hook_check import _PRE_COMMIT_HOOK_LINES, _format_hook_block

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
]

_PRECOMMIT_CONFIG = (
    "repos:\n"
    "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
    "    rev: v4.6.0\n"
    "    hooks:\n"
    "      - id: trailing-whitespace\n"
)
_PRECOMMIT_METHOD = (
    '[git_hook_check]\nmethod = "precommit.yaml"\nprecommit_config = ".pre-commit-config.yaml"\n'
)
_DIRECT_METHOD = '[git_hook_check]\nmethod = "direct git hook"\n'
# lock --check never contacts this dummy vault.
_DUMMY_VAULT = (
    '[vault]\nprovider = "azure"\n\n'
    '[vault.azure]\nvault_url = "https://dummy.vault.azure.net/"\n\n'
    '[vault.sync]\ndefault_vault_name = "dummy"\n\n'
    "[[vault.sync.mappings]]\n"
    'secret_name = "unused"\nfolder_path = "svc"\nenvironment = "production"\n'
)


def _run(
    args: list[str], cwd: Path, env: dict[str, str], *, cli: bool = True
) -> subprocess.CompletedProcess[str]:
    command = ["envdrift", *args] if cli else args
    return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


@pytest.fixture
def env(integration_env: dict[str, str]) -> dict[str, str]:
    child = dict(integration_env)
    child["COLUMNS"] = "1000"  # no path in a message is folded mid-path
    for name in [name for name in child if name.startswith("DOTENV_PRIVATE_KEY")]:
        child.pop(name)
    return child


def _encrypted_project(repo: Path, env: dict[str, str]) -> str:
    """Encrypt ``svc/.env.production`` with dotenvx, before any hook setup is configured.

    Returns the private key dotenvx wrote to ``svc/.env.keys``.
    """
    (repo / "svc").mkdir()
    (repo / "svc" / ".env.production").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")
    result = _run(["encrypt", "svc/.env.production"], repo, env)
    assert result.returncode == 0, _flat(result)
    from envdrift.sync.operations import EnvKeysFile

    key = EnvKeysFile(repo / "svc" / ".env.keys").read_key("DOTENV_PRIVATE_KEY_PRODUCTION")
    assert key, "dotenvx wrote no DOTENV_PRIVATE_KEY_PRODUCTION"
    return key


def _commit_everything(repo: Path, env: dict[str, str]) -> None:
    for args in (["add", "-A"], ["commit", "-q", "--no-verify", "-m", "project"]):
        result = _run(["git", "-c", "commit.gpgsign=false", *args], repo, env, cli=False)
        assert result.returncode == 0, _flat(result)


def _status(repo: Path, env: dict[str, str]) -> str:
    return _run(["git", "status", "--porcelain"], repo, env, cli=False).stdout


def test_lock_check_leaves_the_pre_commit_config_as_it_is(
    git_repo: Path, env: dict[str, str]
) -> None:
    pytest.importorskip("yaml")
    _encrypted_project(git_repo, env)
    (git_repo / "envdrift.toml").write_text(
        _PRECOMMIT_METHOD + "\n" + _DUMMY_VAULT, encoding="utf-8"
    )
    (git_repo / ".pre-commit-config.yaml").write_text(_PRECOMMIT_CONFIG, encoding="utf-8")
    _commit_everything(git_repo, env)

    result = _run(["lock", "--check"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 0, out
    assert "Check complete! All files are already encrypted." in out, out
    assert (git_repo / ".pre-commit-config.yaml").read_text(encoding="utf-8") == _PRECOMMIT_CONFIG
    assert _status(git_repo, env) == ""
    assert "Missing envdrift pre-commit hook(s) in" in out, out
    assert (
        "`envdrift lock --check` does not set up git hooks: `envdrift lock` does, "
        "or says why it cannot." in out
    ), out


def test_lock_check_writes_no_direct_git_hook(git_repo: Path, env: dict[str, str]) -> None:
    _encrypted_project(git_repo, env)
    (git_repo / "envdrift.toml").write_text(_DIRECT_METHOD + "\n" + _DUMMY_VAULT, encoding="utf-8")
    hooks = git_repo / ".git" / "hooks"
    before = sorted(path.name for path in hooks.iterdir())

    result = _run(["lock", "--check"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 0, out
    assert sorted(path.name for path in hooks.iterdir()) == before
    assert "pre-commit (not found), pre-push (not found)" in out, out


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        ("#!/usr/bin/env python3\nimport sys\n", "it runs with python3, not a shell"),
        ("#!/bin/sh -n\n{block}", "it runs with sh -n, which runs none of its commands"),
    ],
    ids=["python", "noexec"],
)
def test_lock_check_warns_about_a_hook_that_lock_refuses(
    git_repo: Path, env: dict[str, str], content: str, problem: str
) -> None:
    """``envdrift lock`` exits 1 on a hook its checks cannot run in; ``lock --check`` warns.

    The check sets up no hook, so its exit code stays the verdict on the files (CodeRabbit,
    PR #1107). The noexec hook holds envdrift's block, which counted as installed.
    """
    _encrypted_project(git_repo, env)
    (git_repo / "envdrift.toml").write_text(_DIRECT_METHOD + "\n" + _DUMMY_VAULT, encoding="utf-8")
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    original = content.format(block=_format_hook_block(_PRE_COMMIT_HOOK_LINES))
    hook.write_text(original, encoding="utf-8")
    hook.chmod(0o755)

    check = _run(["lock", "--check"], git_repo, env)
    lock = _run(["lock"], git_repo, env)

    out = _flat(check)
    assert check.returncode == 0, out
    assert "Check complete! All files are already encrypted." in out, out
    assert f"[WARN] Missing envdrift git hook(s) in {hook.parent.resolve()}: " in out, out
    assert f"pre-commit ({problem})" in out, out
    assert lock.returncode == 1, _flat(lock)
    assert f"[ERROR] Failed to update git hooks in {hook.parent.resolve()}: " in _flat(lock)
    assert f"{hook.resolve()}: {problem}" in _flat(lock), _flat(lock)
    assert hook.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    ("section", "error"),
    [
        ('method = "husky"', "Unknown git_hook_check.method value."),
        ('method = "precommit.yaml"', "git_hook_check.precommit_config is required"),
    ],
    ids=["unknown-method", "precommit-without-config"],
)
def test_lock_check_fails_on_a_wrong_hook_setting_as_lock_does(
    git_repo: Path, env: dict[str, str], section: str, error: str
) -> None:
    """It exited 0 with a warning that `envdrift lock` sets the hooks up, which fails too."""
    _encrypted_project(git_repo, env)
    (git_repo / "envdrift.toml").write_text(
        f"[git_hook_check]\n{section}\n\n{_DUMMY_VAULT}", encoding="utf-8"
    )

    for args in (["lock", "--check"], ["lock"]):
        result = _run(args, git_repo, env)

        out = _flat(result)
        assert result.returncode == 1, out
        assert f"[ERROR] {error}" in out, out
        assert "[WARN]" not in out, out


_HVAC = importlib.util.find_spec("hvac") is not None


@pytest.fixture
def vault_secret(vault_client) -> Iterator[str]:
    """A unique KV v2 path for the test's key; deleted after."""
    path = f"test/check-only-942-{uuid.uuid4().hex[:12]}"
    yield path
    with contextlib.suppress(Exception):
        vault_client.secrets.kv.v2.delete_metadata_and_all_versions(path=path, mount_point="secret")


@pytest.mark.vault
@pytest.mark.skipif(not _HVAC, reason="hvac not installed")
def test_sync_verify_leaves_the_pre_commit_config_as_it_is(
    git_repo: Path, env: dict[str, str], vault_client, vault_endpoint: str, vault_secret: str
) -> None:
    pytest.importorskip("yaml")
    key = _encrypted_project(git_repo, env)
    vault_client.secrets.kv.v2.create_or_update_secret(
        path=vault_secret,
        secret={"value": f"DOTENV_PRIVATE_KEY_PRODUCTION={key}"},
        mount_point="secret",
    )
    (git_repo / "envdrift.toml").write_text(
        _PRECOMMIT_METHOD + "\n"
        '[vault]\nprovider = "hashicorp"\n\n'
        f'[vault.hashicorp]\nurl = "{vault_endpoint}"\n\n'
        "[[vault.sync.mappings]]\n"
        f'secret_name = "{vault_secret}"\nfolder_path = "svc"\nenvironment = "production"\n',
        encoding="utf-8",
    )
    (git_repo / ".pre-commit-config.yaml").write_text(_PRECOMMIT_CONFIG, encoding="utf-8")
    _commit_everything(git_repo, env)
    env = {**env, "VAULT_ADDR": vault_endpoint, "VAULT_TOKEN": VAULT_ROOT_TOKEN}

    result = _run(["sync", "--verify"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 0, out
    assert (git_repo / ".pre-commit-config.yaml").read_text(encoding="utf-8") == _PRECOMMIT_CONFIG
    assert _status(git_repo, env) == ""
    assert (
        "`envdrift sync --verify` does not set up git hooks: `envdrift sync` does, "
        "or says why it cannot." in out
    ), out

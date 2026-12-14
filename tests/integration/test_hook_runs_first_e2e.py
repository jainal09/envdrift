"""envdrift's direct git hook checks run in a hook that ends before its last line (#940).

With ``[git_hook_check] method = "direct git hook"``, envdrift adds its checks to an
existing ``pre-commit`` or ``pre-push`` hook. It appended them, so in a hook that ends in
``exec``, as the pre-commit framework's hook does, they never ran: ``git commit`` let a
``.env.keys`` through and ``git push`` skipped ``lock --check``. envdrift still counted the
hook as installed, since the file mentioned envdrift. Appended to a Python hook, the shell
lines were a SyntaxError that refused every commit.

Every test runs the real ``envdrift`` CLI, real git, and the real pre-commit framework's
hook where it is installed.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from envdrift.integrations.hook_check import _PRE_COMMIT_HOOK_LINES, _format_hook_block

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    # git runs the hook's `envdrift` from PATH.
    pytest.mark.skipif(shutil.which("envdrift") is None, reason="envdrift not on PATH"),
]

_needs_pre_commit = pytest.mark.skipif(
    importlib.util.find_spec("pre_commit") is None, reason="pre-commit not installed"
)
# lock --check reads a plaintext file's state with dotenvx: without it, the push is refused for
# the missing binary. The test passed only once another test had installed dotenvx (#1174).
_needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="dotenvx binary not installed"
)

_DIRECT = '[git_hook_check]\nmethod = "direct git hook"\n'
# lock needs a [vault.sync] mapping; lock --check never contacts this dummy vault.
_VAULT_SYNC = (
    '[vault]\nprovider = "azure"\n\n'
    '[vault.azure]\nvault_url = "https://dummy.vault.azure.net/"\n\n'
    '[vault.sync]\ndefault_vault_name = "dummy"\n\n'
    "[[vault.sync.mappings]]\n"
    'secret_name = "unused"\nfolder_path = "svc"\nenvironment = "production"\n'
)
# Built by concatenation so push protection never sees a whole key.
_PRIVATE_KEY = "DOTENV_PRIVATE_KEY_PRODUCTION=" + "4c1d" * 16 + "\n"
_EXEC_HOOK = '#!/usr/bin/env bash\nexec true "$@"\n'
_PYTHON_HOOK = "#!/usr/bin/env python3\nimport sys\n\nsys.exit(0)\n"
# The same hook, with python3 attached to env's -S: env runs it with python3 too.
_ENV_S_PYTHON_HOOK = _PYTHON_HOOK.replace("env python3", "env -Spython3", 1)
# The same hook, with env told to unset a variable named bash: env still runs python3.
_ENV_UNSET_PYTHON_HOOK = _PYTHON_HOOK.replace("env python3", "env -S -u bash python3", 1)
# The same, with the variable's name in quotes, which GNU env reads: it still runs python3.
_ENV_QUOTED_PYTHON_HOOK = _PYTHON_HOOK.replace("env python3", 'env -S -u "foo bash bar" python3', 1)
# The pre-commit block of an envdrift before #296, between the same begin and end lines as
# the one envdrift writes now but without its guard step: the hooks it wrote still hold it.
_OLDER_BLOCK = (
    "# >>> envdrift hook: pre-commit\n"
    "if ! command -v envdrift >/dev/null 2>&1; then\n"
    '  echo "envdrift not found; aborting commit" >&2\n'
    "  exit 1\n"
    "fi\n"
    "staged_files=$(git diff --cached --name-only --diff-filter=ACM)\n"
    'key_files=$(printf "%s\\n" "$staged_files" | grep -E "(^|/)\\.env\\.keys(\\.|$)" || true)\n'
    'env_files=$(printf "%s\\n" "$staged_files" | grep -E "(^|/)\\.env(\\.|$)" || true)\n'
    'if [ -n "$key_files" ]; then\n'
    '  echo "envdrift: refusing to commit .env.keys files" >&2\n'
    "  exit 1\n"
    "fi\n"
    'if [ -n "$env_files" ]; then\n'
    "  failed=0\n"
    "  for f in $env_files; do\n"
    '    envdrift encrypt --check "$f" || failed=1\n'
    "  done\n"
    "  if [ $failed -ne 0 ]; then\n"
    '    echo "envdrift: encryption check failed" >&2\n'
    "    exit 1\n"
    "  fi\n"
    "fi\n"
    "# <<< envdrift hook: pre-commit\n"
)


@pytest.fixture
def env(integration_env: dict[str, str], tmp_path: Path) -> dict[str, str]:
    """The CLI's environment, with the pre-commit framework's cache in the test's folder."""
    child = dict(integration_env)
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        child.pop(name, None)
    child["PRE_COMMIT_HOME"] = str(tmp_path / "pre-commit-home")
    child["COLUMNS"] = "1000"  # no path in a message is folded mid-path
    return child


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


def _git(repo: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return _run(["git", "-c", "commit.gpgsign=false", *args], repo, env)


def _install_hook(repo: Path, env: dict[str, str], name: str, kind: str) -> Path:
    """Put the existing ``name`` hook of ``kind`` in place, as the user had it."""
    hook = repo / ".git" / "hooks" / name
    if kind == "pre-commit framework":
        (repo / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
        _git(repo, env, "add", ".pre-commit-config.yaml")
        _git(repo, env, "commit", "-q", "--no-verify", "-m", "pre-commit config")
        installed = _run(
            [sys.executable, "-m", "pre_commit", "install", "--hook-type", name], repo, env
        )
        assert installed.returncode == 0, _flat(installed)
        assert 'exec "$INSTALL_PYTHON"' in hook.read_text(encoding="utf-8")
        return hook
    hook.write_text(
        {
            "exec": _EXEC_HOOK,
            "python": _PYTHON_HOOK,
            "python, env -S": _ENV_S_PYTHON_HOOK,
            "python, env -u bash": _ENV_UNSET_PYTHON_HOOK,
            "python, env -S quoted": _ENV_QUOTED_PYTHON_HOOK,
            "older envdrift": _older_hook(),
        }[kind],
        encoding="utf-8",
    )
    hook.chmod(0o755)
    return hook


def _older_hook() -> str:
    """The exec hook as envdrift used to leave it, its checks appended after the exec."""
    return _EXEC_HOOK + _format_hook_block(_PRE_COMMIT_HOOK_LINES)


def _set_up_hooks(repo: Path, env: dict[str, str], config: str = _DIRECT) -> None:
    """Run an envdrift command that sets up the configured git hooks."""
    (repo / "envdrift.toml").write_text(config, encoding="utf-8")
    (repo / ".env.development").write_text("DEBUG=" + "true\n", encoding="utf-8")
    result = _run(["envdrift", "encrypt", "--check", ".env.development"], repo, env)
    assert result.returncode == 0, _flat(result)


@pytest.mark.parametrize(
    "kind",
    [
        "exec",
        pytest.param("pre-commit framework", marks=_needs_pre_commit),
        "older envdrift",
    ],
)
def test_the_pre_commit_check_runs_in_a_hook_that_ends_in_exec(
    git_repo: Path, env: dict[str, str], kind: str
) -> None:
    """The hook refuses a staged ``.env.keys``, as it does when envdrift wrote the hook."""
    hook = _install_hook(git_repo, env, "pre-commit", kind)
    _set_up_hooks(git_repo, env)
    (git_repo / ".env.keys").write_text(_PRIVATE_KEY, encoding="utf-8")
    _git(git_repo, env, "add", ".env.keys", "envdrift.toml")

    commit = _git(git_repo, env, "commit", "-q", "-m", "keys")

    assert commit.returncode != 0, hook.read_text(encoding="utf-8")
    assert "envdrift: refusing to commit .env.keys files" in _flat(commit), _flat(commit)
    committed = _git(git_repo, env, "log", "--all", "--name-only", "--format=").stdout.split()
    assert ".env.keys" not in committed, committed
    # The user's hook is still there, after envdrift's checks.
    assert hook.read_text(encoding="utf-8").count("exec ") >= 1


@_needs_pre_commit
@_needs_dotenvx
def test_the_pre_push_check_runs_in_the_pre_commit_frameworks_hook(
    git_repo: Path, env: dict[str, str], tmp_path: Path
) -> None:
    """``git push`` runs ``lock --check``, which refuses a plaintext env file."""
    _install_hook(git_repo, env, "pre-push", "pre-commit framework")
    _set_up_hooks(git_repo, env, _DIRECT + "\n" + _VAULT_SYNC)
    (git_repo / "svc").mkdir()
    (git_repo / "svc" / ".env.production").write_text(
        "API_KEY=" + "plain-" + "value\n", encoding="utf-8"
    )
    _git(git_repo, env, "add", "envdrift.toml", "svc/.env.production")
    _git(git_repo, env, "commit", "-q", "--no-verify", "-m", "plaintext")
    remote = tmp_path / "remote.git"
    assert _git(tmp_path, env, "init", "-q", "--bare", str(remote)).returncode == 0
    branch = _git(git_repo, env, "branch", "--show-current").stdout.strip()

    push = _git(git_repo, env, "push", "-q", str(remote), branch)

    out = _flat(push)
    assert push.returncode != 0, out
    assert "Found 1 file(s) that need encryption" in out, out
    assert "envdrift: lock --check failed" in out, out


@pytest.mark.parametrize("kind", ["python", "python, env -S", "python, env -u bash"])
def test_a_hook_that_is_not_a_shell_script_is_refused_not_broken(
    git_repo: Path, env: dict[str, str], kind: str
) -> None:
    """Fail loudly: a Python hook gets no shell lines (a SyntaxError on every commit).

    With python3 attached to env's ``-S`` (``#!/usr/bin/env -Spython3``), or after a
    variable named bash that env unsets (``-S -u bash python3``), envdrift took the hook for
    a shell script and added them (CodeRabbit, PR #1107).
    """
    hook = _install_hook(git_repo, env, "pre-commit", kind)
    original = hook.read_text(encoding="utf-8")
    (git_repo / "envdrift.toml").write_text(_DIRECT, encoding="utf-8")
    (git_repo / ".env.development").write_text("DEBUG=" + "true\n", encoding="utf-8")

    result = _run(["envdrift", "encrypt", "--check", ".env.development"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    assert f"{hook.resolve()}: it runs with python3, not a shell" in out, out
    assert hook.read_text(encoding="utf-8") == original
    if sys.platform == "win32":
        return  # git runs the hook with `/usr/bin/env python3`, which Windows may not have
    _git(git_repo, env, "add", ".env.development")
    commit = _git(git_repo, env, "commit", "-q", "-m", "harmless")
    assert commit.returncode == 0, _flat(commit)


def test_a_hook_whose_env_reads_quotes_in_its_split_string_is_refused(
    git_repo: Path, env: dict[str, str]
) -> None:
    """GNU env reads quotes in its ``-S`` string: for ``-S -u "foo bash bar" python3`` it
    unsets a variable named ``foo bash bar`` and runs python3. envdrift split the string at
    its spaces, took bash for the program, and wrote its shell lines into the Python hook
    (CodeRabbit, PR #1107). It does not read env's quoting, so it refuses the hook.
    """
    hook = _install_hook(git_repo, env, "pre-commit", "python, env -S quoted")
    (git_repo / "envdrift.toml").write_text(_DIRECT, encoding="utf-8")
    (git_repo / ".env.development").write_text("DEBUG=" + "true\n", encoding="utf-8")

    result = _run(["envdrift", "encrypt", "--check", ".env.development"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    assert f"{hook.resolve()}: it runs with env, not a shell" in out, out
    assert hook.read_text(encoding="utf-8") == _ENV_QUOTED_PYTHON_HOOK
    if sys.platform != "linux":
        return  # Linux alone hands env the rest of the #! line as one string, quotes and all
    # The reason: git runs the hook with python3, which shell lines would break.
    _git(git_repo, env, "add", ".env.development")
    commit = _git(git_repo, env, "commit", "-q", "-m", "harmless")
    assert commit.returncode == 0, _flat(commit)


@pytest.mark.parametrize(
    ("first_line", "named"),
    [
        ("#!/bin/sh -n", "-n"),
        ("#!/bin/sh -en", "-n"),
        ("#!/bin/sh -s", "-s"),
        ("#!/usr/bin/env -S sh -c true", "-c"),
    ],
    ids=["noexec", "noexec-among-letters", "stdin", "command-string"],
)
def test_a_shell_hook_that_runs_none_of_its_commands_is_refused(
    git_repo: Path, env: dict[str, str], first_line: str, named: str
) -> None:
    """With ``-n`` (noexec) sh reads the hook and runs none of it; with ``-s`` it reads its
    standard input instead, and with ``-c`` it runs the command string after it (``true``),
    the hook's path only its ``$0``. envdrift put its checks in such a hook and reported
    them installed, though none ran (CodeRabbit, PR #1107).
    """
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    original = f"{first_line}\n" + _format_hook_block(_PRE_COMMIT_HOOK_LINES)
    hook.write_text(original, encoding="utf-8")
    hook.chmod(0o755)
    (git_repo / "envdrift.toml").write_text(_DIRECT, encoding="utf-8")
    (git_repo / ".env.development").write_text("DEBUG=" + "true\n", encoding="utf-8")

    result = _run(["envdrift", "encrypt", "--check", ".env.development"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    expected = f"{hook.resolve()}: it runs with sh {named}, which runs none of its commands"
    assert expected in out, out
    assert hook.read_text(encoding="utf-8") == original
    if sys.platform == "win32":
        return  # Git for Windows reads a #! line itself: what it does with options is not checked
    # The reason: git runs the hook, and the checks in it let a staged .env.keys through.
    (git_repo / ".env.keys").write_text(_PRIVATE_KEY, encoding="utf-8")
    _git(git_repo, env, "add", ".env.keys")
    commit = _git(git_repo, env, "commit", "-q", "-m", "keys")
    assert commit.returncode == 0, _flat(commit)
    committed = _git(git_repo, env, "log", "--all", "--name-only", "--format=").stdout.split()
    assert ".env.keys" in committed, committed


@pytest.mark.parametrize("kind", ["emptied", "older envdrift's"])
def test_a_block_that_is_not_envdrifts_gets_the_checks_envdrift_writes(
    git_repo: Path, env: dict[str, str], kind: str
) -> None:
    """Its begin and end lines counted as installed: envdrift kept it, and commits ran no guard.

    The plaintext env file staged here is one that only the guard step of the block envdrift
    writes refuses: an emptied block runs no check, and an older envdrift's has no guard.
    """
    begin, end = _PRE_COMMIT_HOOK_LINES[0], _PRE_COMMIT_HOOK_LINES[-1]
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    hook.write_text(
        "#!/bin/sh\n\n" + {"emptied": f"{begin}\n{end}\n", "older envdrift's": _OLDER_BLOCK}[kind],
        encoding="utf-8",
    )
    hook.chmod(0o755)
    _set_up_hooks(git_repo, env)
    _git(git_repo, env, "add", ".env.development", "envdrift.toml")

    commit = _git(git_repo, env, "commit", "-q", "-m", "plaintext")

    out = _flat(commit)
    assert commit.returncode != 0, out
    assert "envdrift: guard scan failed" in out, out
    committed = _git(git_repo, env, "log", "--all", "--name-only", "--format=").stdout.split()
    assert ".env.development" not in committed, committed
    block = _format_hook_block(_PRE_COMMIT_HOOK_LINES)
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\n\n" + block

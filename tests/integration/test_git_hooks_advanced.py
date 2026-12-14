"""Advanced integration tests for git hook functionality.

Tests Category H: Git Integration
- test_hook_blocks_unencrypted_commit (P0)
- test_hook_allows_encrypted_commit (P0)
- test_hook_pre_push_lock_check (P1)
- test_smart_encrypt_dirty_workdir (P1)
- test_smart_encrypt_no_git_repo (P2)
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTHONPATH = str(REPO_ROOT / "src")

# These tests encrypt with the real dotenvx. Their configs set auto_install, which used to
# download it into the suite's virtualenv when it was missing (#1174).
needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="dotenvx binary not installed"
)


def _run_envdrift(
    args: list[str], *, cwd: Path, env: dict[str, str], check: bool = True
) -> subprocess.CompletedProcess:
    """Run envdrift CLI command."""
    cmd = [sys.executable, "-m", "envdrift.cli", *args]
    result = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"envdrift failed\ncmd: {' '.join(cmd)}\n"
            f"cwd: {cwd}\nstdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
    return result


def _run_git(
    args: list[str], *, cwd: Path, env: dict[str, str] | None = None, check: bool = True
) -> subprocess.CompletedProcess:
    """Run git command."""
    git_path = shutil.which("git")
    if git_path is None:
        pytest.skip("git is not available")

    git_env = os.environ.copy()
    # Clear git-specific env vars to avoid interference
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        git_env.pop(key, None)

    if env:
        git_env.update(env)

    result = subprocess.run(
        [git_path, *args],
        cwd=str(cwd),
        env=git_env,
        capture_output=True,
        text=True,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"git failed\ncmd: git {' '.join(args)}\n"
            f"cwd: {cwd}\nstdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
    return result


def _init_git_repo(path: Path) -> None:
    """Initialize a git repository."""
    git_path = shutil.which("git")
    if git_path is None:
        pytest.skip("git is not available")

    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        env.pop(key, None)

    subprocess.run(
        [git_path, "init"],
        cwd=str(path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [git_path, "config", "user.email", "test@example.com"],
        cwd=str(path),
        env=env,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [git_path, "config", "user.name", "Test User"],
        cwd=str(path),
        env=env,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def git_hook_env(tmp_path):
    """Create a test environment with git repo and envdrift config."""
    work_dir = tmp_path / "test_repo"
    work_dir.mkdir()
    _init_git_repo(work_dir)

    env = os.environ.copy()
    env["PYTHONPATH"] = f"{PYTHONPATH}{os.pathsep}{env.get('PYTHONPATH', '')}"

    return {"work_dir": work_dir, "env": env}


@pytest.mark.integration
def test_hook_blocks_unencrypted_commit(git_hook_env):
    """Test that pre-commit hook blocks commits with unencrypted secrets.

    Creates a .env file with plaintext secrets, installs git hooks,
    and verifies that attempting to commit fails with appropriate error.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    # Create envdrift config with direct git hooks
    config = textwrap.dedent(
        """\
        [git_hook_check]
        method = "direct git hook"

        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Create a plaintext .env file
    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=supersecret123\nDB_PASSWORD=hunter2\n")

    # Install hooks by running encrypt --check (which auto-installs hooks)
    _run_envdrift(["encrypt", "--check", env_file.name], cwd=work_dir, env=env, check=False)

    # Verify hooks were installed
    pre_commit = work_dir / ".git" / "hooks" / "pre-commit"
    assert pre_commit.exists(), "pre-commit hook should be installed"
    assert "envdrift guard --staged --native-only --ci" in pre_commit.read_text()

    # Stage the plaintext file
    _run_git(["add", env_file.name], cwd=work_dir)

    # Attempt to commit - should fail
    result = _run_git(
        ["commit", "-m", "Add unencrypted secrets"],
        cwd=work_dir,
        check=False,
    )

    assert result.returncode != 0, "Commit should be blocked by pre-commit hook"
    assert "guard scan failed" in result.stderr or "guard scan failed" in result.stdout, (
        "Error message should mention guard failure"
    )


@pytest.mark.integration
def test_hook_blocks_custom_mapped_env_file(git_hook_env):
    """Direct pre-commit hook must enforce custom vault.sync env_file names."""
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    config = textwrap.dedent(
        """\
        [git_hook_check]
        method = "direct git hook"

        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true

        [vault]
        provider = "azure"

        [vault.sync]
        [[vault.sync.mappings]]
        secret_name = "test-postgresql-key"
        folder_path = "secrets/postgresql"
        environment = "production"
        env_file = "postgresql.env"
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    service_dir = work_dir / "secrets" / "postgresql"
    service_dir.mkdir(parents=True)
    env_file = service_dir / "postgresql.env"
    env_file.write_text("POSTGRES_PASSWORD=plaintext-leak\n")

    _run_envdrift(
        ["encrypt", "--check", str(env_file.relative_to(work_dir))],
        cwd=work_dir,
        env=env,
        check=False,
    )

    pre_commit = work_dir / ".git" / "hooks" / "pre-commit"
    assert pre_commit.exists(), "pre-commit hook should be installed"
    assert "envdrift guard --staged --native-only --ci" in pre_commit.read_text()

    _run_git(["add", "envdrift.toml", str(env_file.relative_to(work_dir))], cwd=work_dir)

    result = _run_git(
        ["commit", "-m", "Add plaintext custom env file"],
        cwd=work_dir,
        check=False,
    )

    assert result.returncode != 0, "Commit should be blocked by pre-commit hook"
    combined_output = result.stderr + result.stdout
    assert "guard scan failed" in combined_output
    assert "postgresql.env" in combined_output


@needs_dotenvx
@pytest.mark.integration
def test_hook_allows_encrypted_commit(git_hook_env):
    """Test that pre-commit hook allows commits with encrypted files.

    Creates a .env file, encrypts it, installs hooks, and verifies
    that committing the encrypted file succeeds.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    # Create envdrift config
    config = textwrap.dedent(
        """\
        [git_hook_check]
        method = "direct git hook"

        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Create and encrypt a .env file
    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=supersecret123\nDB_PASSWORD=hunter2\n")

    # Encrypt the file
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    # Verify file is encrypted
    content = env_file.read_text()
    assert "encrypted:" in content.lower(), "File should be encrypted"

    # Verify hooks were installed
    pre_commit = work_dir / ".git" / "hooks" / "pre-commit"
    assert pre_commit.exists(), "pre-commit hook should be installed"

    # Stage the encrypted file
    _run_git(["add", env_file.name], cwd=work_dir)

    # Also stage the config file for a complete commit
    _run_git(["add", "envdrift.toml"], cwd=work_dir)

    # Commit should succeed
    result = _run_git(
        ["commit", "-m", "Add encrypted secrets"],
        cwd=work_dir,
        check=False,
    )

    assert result.returncode == 0, f"Commit should succeed. stderr: {result.stderr}"


# --- Partial-encryption pre-commit scenarios -------------------------------
#
# These cover the Severity 2 hard block end-to-end: the pre-commit hook must
# refuse a plaintext .secret (and .env.keys) but must NOT block a plaintext
# .clear file, which is committed as plaintext by design. The .clear over-block
# was a real bug that slipped through because earlier tests only checked hook
# *content*, never an actual commit of each partial-encryption file type.

_PARTIAL_CONFIG = textwrap.dedent(
    """\
    [git_hook_check]
    method = "direct git hook"

    [encryption]
    backend = "dotenvx"

    [encryption.dotenvx]
    auto_install = true

    [partial_encryption]
    enabled = true

    [[partial_encryption.environments]]
    name = "production"
    clear_file = ".env.production.clear"
    secret_file = ".env.production.secret"
    combined_file = ".env.production"
    """
)


def _install_partial_hooks(work_dir: Path, env: dict[str, str]) -> Path:
    """Write the partial-encryption config and install the direct git hooks.

    Hooks auto-install as a side effect of running an envdrift command while
    ``[git_hook_check] method = "direct git hook"`` is set. Returns the
    pre-commit hook path (asserted to exist).
    """
    (work_dir / "envdrift.toml").write_text(_PARTIAL_CONFIG)
    # Touch a file so the install-triggering command has something to look at;
    # its own exit code is irrelevant (check=False) — we only want the hook.
    (work_dir / ".env.production.clear").write_text("LOG_LEVEL=info\n")
    _run_envdrift(
        ["encrypt", "--check", ".env.production.clear"], cwd=work_dir, env=env, check=False
    )
    pre_commit = work_dir / ".git" / "hooks" / "pre-commit"
    assert pre_commit.exists(), "pre-commit hook should be installed"
    return pre_commit


@pytest.mark.integration
def test_hook_allows_plaintext_clear_file(git_hook_env):
    """A plaintext .clear file must commit fine — it is plaintext by design.

    Regression test for hook enforcement on staged env files. The guard scans
    ``.clear`` content for secrets but does not require encryption for it.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    _install_partial_hooks(work_dir, env)

    # .clear holds non-sensitive config and is committed as plaintext.
    (work_dir / ".env.production.clear").write_text("LOG_LEVEL=info\nFEATURE_X=true\n")
    _run_git(["add", ".env.production.clear", "envdrift.toml"], cwd=work_dir)

    result = _run_git(["commit", "-m", "Add clear config"], cwd=work_dir, check=False)

    assert result.returncode == 0, (
        f"Committing a plaintext .clear file must NOT be blocked. "
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


@pytest.mark.integration
def test_hook_blocks_plaintext_secret_file(git_hook_env):
    """A plaintext .secret file must be blocked — committing it leaks secrets."""
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    _install_partial_hooks(work_dir, env)

    (work_dir / ".env.production.secret").write_text("API_KEY=plaintext-leak\n")
    _run_git(["add", "-f", ".env.production.secret"], cwd=work_dir)

    result = _run_git(["commit", "-m", "Oops plaintext secret"], cwd=work_dir, check=False)

    assert result.returncode != 0, "Committing a plaintext .secret file must be blocked"
    assert "guard scan failed" in result.stderr or "guard scan failed" in result.stdout, (
        f"Expected a guard failure message. stderr:\n{result.stderr}"
    )


@pytest.mark.integration
def test_hook_refuses_env_keys_file(git_hook_env):
    """A staged .env.keys (private key) must be refused outright."""
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    _install_partial_hooks(work_dir, env)

    (work_dir / ".env.keys").write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc123\n")
    _run_git(["add", "-f", ".env.keys"], cwd=work_dir)

    result = _run_git(["commit", "-m", "Oops keys"], cwd=work_dir, check=False)

    assert result.returncode != 0, "Committing .env.keys must be refused"
    assert ".env.keys" in (result.stderr + result.stdout)


@needs_dotenvx
@pytest.mark.integration
def test_hook_allows_encrypted_secret_with_plaintext_clear(git_hook_env):
    """The real partial-encryption commit: encrypted .secret + plaintext .clear.

    Both staged together must commit cleanly — the .clear stays plaintext and the
    encrypted .secret passes the check.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    _install_partial_hooks(work_dir, env)

    # Plaintext clear half.
    (work_dir / ".env.production.clear").write_text("LOG_LEVEL=info\n")
    # Encrypt the secret half via dotenvx (creates .env.keys, which we don't stage).
    secret = work_dir / ".env.production.secret"
    secret.write_text("API_KEY=supersecret123\n")
    _run_envdrift(["encrypt", ".env.production.secret"], cwd=work_dir, env=env)
    assert "encrypted:" in secret.read_text().lower(), "secret half should be encrypted"

    _run_git(
        ["add", ".env.production.clear", ".env.production.secret", "envdrift.toml"],
        cwd=work_dir,
    )

    result = _run_git(["commit", "-m", "Add partial-encryption env"], cwd=work_dir, check=False)

    assert result.returncode == 0, (
        f"Encrypted .secret + plaintext .clear must commit. "
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


# lock asks no vault with --check, but it wants a provider and a mapping to check.
_PRE_PUSH_CONFIG = textwrap.dedent(
    """\
    [git_hook_check]
    method = "direct git hook"

    [encryption]
    backend = "dotenvx"

    [encryption.dotenvx]
    auto_install = true

    [vault]
    provider = "aws"

    [vault.aws]
    region = "us-east-1"

    [vault.sync]
    [[vault.sync.mappings]]
    folder_path = "."
    environment = "production"
    secret_name = "test/dotenv-key"
    """
)


def _commit_a_plaintext_secret(work_dir: Path, env: dict[str, str]) -> tuple[Path, Path, str]:
    """Commit ``.env.production`` encrypted, then decrypted past the pre-commit hook.

    Encrypting the file installs the hooks. Returns the file, a bare remote that is
    ``origin``, and the branch to push.
    """
    (work_dir / "envdrift.toml").write_text(_PRE_PUSH_CONFIG)
    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=supersecret123\n")
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    pre_push = work_dir / ".git" / "hooks" / "pre-push"
    assert pre_push.exists(), "pre-push hook should be installed"
    assert "envdrift lock --check" in pre_push.read_text()
    # With every file encrypted, lock --check passes on this config.
    _run_envdrift(["lock", "--check"], cwd=work_dir, env=env)

    _run_git(["add", env_file.name, "envdrift.toml"], cwd=work_dir)
    _run_git(["commit", "-m", "Initial commit"], cwd=work_dir)
    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)
    assert "encrypted:" not in env_file.read_text().lower(), "File should be decrypted"
    # Stage and commit the decrypted file (pre-commit passes because we bypass it)
    _run_git(["add", env_file.name], cwd=work_dir)
    _run_git(["commit", "-m", "Decrypted file", "--no-verify"], cwd=work_dir)

    remote_dir = work_dir.parent / "remote.git"
    remote_dir.mkdir()
    _run_git(["init", "--bare"], cwd=remote_dir)
    _run_git(["remote", "add", "origin", str(remote_dir)], cwd=work_dir)
    # Get current branch name (handles both "master" and "main" defaults)
    branch = _run_git(["branch", "--show-current"], cwd=work_dir).stdout.strip()
    return env_file, remote_dir, branch


def _remote_has(remote_dir: Path, branch: str) -> subprocess.CompletedProcess:
    """``git rev-parse`` of ``branch`` in the remote: exit 0 and its commit when it has it."""
    args = ["rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"]
    return _run_git(args, cwd=remote_dir, check=False)


@needs_dotenvx
@pytest.mark.integration
def test_hook_pre_push_lock_check(git_hook_env):
    """The pre-push hook runs lock --check, which refuses a push while a file is plaintext.

    The config names a vault provider, so lock --check gets as far as the encryption check.
    Without one it stopped at "Azure provider requires --vault-url", and the test passed for
    that reason whatever the hook checked (#1093). The refused push names the plaintext file,
    and once the file is encrypted again the push goes through.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]
    env_file, remote_dir, current_branch = _commit_a_plaintext_secret(work_dir, env)

    # Try to push - should fail due to lock --check
    result = _run_git(["push", "origin", current_branch], cwd=work_dir, check=False)

    out = " ".join((result.stdout + result.stderr).split())  # Rich wraps at any width
    assert result.returncode != 0, f"Push should be blocked by pre-push hook: {out}"
    assert "lock --check failed" in out, out
    # The reason is the plaintext file, not a config lock --check cannot use.
    assert ".env.production - would be encrypted" in out, out
    assert "Found 1 file(s) that need encryption" in out, out
    assert "requires --vault-url" not in out, out
    assert _remote_has(remote_dir, current_branch).returncode != 0, "pushed"

    # Encrypted again, in the commit too, the push goes through.
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    _run_git(["add", env_file.name], cwd=work_dir)
    _run_git(["commit", "--amend", "-m", "Encrypted again"], cwd=work_dir)
    result = _run_git(["push", "origin", current_branch], cwd=work_dir, check=False)

    assert result.returncode == 0, result.stdout + result.stderr
    pushed = _remote_has(remote_dir, current_branch).stdout.strip()
    assert pushed == _run_git(["rev-parse", "HEAD"], cwd=work_dir).stdout.strip()
    shown = _run_git(["show", f"{pushed}:{env_file.name}"], cwd=remote_dir).stdout
    assert "encrypted:" in shown.lower(), shown


@needs_dotenvx
@pytest.mark.integration
def test_hook_pre_push_refuses_a_plaintext_commit_in_the_pushed_range(git_hook_env):
    """A plaintext commit made past the pre-commit hook does not reach the remote.

    The pre-push hook ran only lock --check, which reads the working tree: once a later
    commit encrypted the file again, the push went through, and the remote had the
    plaintext secret in its history (#1168). The hook now checks every commit it pushes,
    and names the commit and the file.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]
    env_file, remote_dir, current_branch = _commit_a_plaintext_secret(work_dir, env)
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    _run_git(["add", env_file.name], cwd=work_dir)
    _run_git(["commit", "-m", "Encrypted again"], cwd=work_dir)
    plaintext = _run_git(["show", f"HEAD~1:{env_file.name}"], cwd=work_dir).stdout
    assert "API_KEY=supersecret123" in plaintext, "the pushed range holds no plaintext commit"
    plaintext_commit = _run_git(["rev-parse", "HEAD~1"], cwd=work_dir).stdout.strip()

    result = _run_git(["push", "origin", current_branch], cwd=work_dir, check=False)

    out = " ".join((result.stdout + result.stderr).split())
    assert result.returncode != 0, f"the plaintext commit was pushed: {out}"
    # lock --check passed, on the working tree: the refusal is the pushed commit's.
    assert "All files are already encrypted" in out, out
    assert f"commit {plaintext_commit[:12]} holds the plaintext env file {env_file.name}" in out
    assert "pushed commits check failed" in out, out
    assert _remote_has(remote_dir, current_branch).returncode != 0, "the remote has the branch"


@needs_dotenvx
@pytest.mark.integration
def test_hook_pre_push_refuses_a_commit_that_added_a_plaintext_value(git_hook_env):
    """A variable appended to an encrypted file does not reach the remote in plaintext.

    No ``--no-verify`` is needed: the pre-commit hook passes the commit, as the file holds
    an encrypted value. lock --check refuses the push, the user encrypts the file and
    commits, and that push went through with the plaintext value in the commit below
    (#1168). The hook judges each pushed commit by lock --check's own test.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]
    env_file, remote_dir, current_branch = _commit_a_plaintext_secret(work_dir, env)
    _run_git(["reset", "--hard", "HEAD~1"], cwd=work_dir)  # back to the encrypted commit
    with env_file.open("a", encoding="utf-8") as handle:
        handle.write("NEW_DB_PASSWORD=hunter2-plaintext\n")
    _run_git(["commit", "-am", "Add NEW_DB_PASSWORD"], cwd=work_dir)  # the hook passes it
    added = _run_git(["rev-parse", "HEAD"], cwd=work_dir).stdout.strip()

    refused = _run_git(["push", "origin", current_branch], cwd=work_dir, check=False)

    out = " ".join((refused.stdout + refused.stderr).split())
    assert refused.returncode != 0, out
    assert "partially encrypted, plaintext values remain" in out, out

    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    assert "hunter2-plaintext" not in env_file.read_text(encoding="utf-8")
    _run_git(["commit", "-am", "Encrypt it"], cwd=work_dir)
    result = _run_git(["push", "origin", current_branch], cwd=work_dir, check=False)

    out = " ".join((result.stdout + result.stderr).split())
    assert result.returncode != 0, f"the plaintext value was pushed: {out}"
    assert "All files are already encrypted" in out, out
    assert (
        f"commit {added[:12]} holds plaintext values in the partially encrypted env file "
        f"{env_file.name}" in out
    ), out
    assert _remote_has(remote_dir, current_branch).returncode != 0, "the remote has the branch"


@needs_dotenvx
@pytest.mark.integration
def test_hook_pre_push_checks_the_commits_the_remote_pushed_to_lacks(git_hook_env):
    """A commit the remote already has passes; one only another remote has does not.

    ``origin`` holds a plaintext commit on one branch (pushed past the hook). Merged into
    another branch ``origin`` has, it was refused on every push of that branch, though it
    was on the remote already: only the replaced ref's commits were left out. Pushed as a
    new branch to a second remote, it went through: every remote's refs were left out
    (#1168). The hook now gives the remote's name, and that remote's refs decide.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]
    env_file, remote_dir, main = _commit_a_plaintext_secret(work_dir, env)
    plaintext_commit = _run_git(["rev-parse", "HEAD"], cwd=work_dir).stdout.strip()
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    _run_git(["commit", "-am", "Encrypted again"], cwd=work_dir)
    _run_git(["push", "--no-verify", "origin", main], cwd=work_dir)
    _run_git(["checkout", "-b", "feat", "HEAD~2"], cwd=work_dir)
    (work_dir / "feat.txt").write_text("feature\n")
    _run_git(["add", "feat.txt"], cwd=work_dir)
    _run_git(["commit", "-m", "Feature"], cwd=work_dir)
    _run_git(["push", "origin", "feat"], cwd=work_dir)
    _run_git(["merge", "--no-edit", f"origin/{main}"], cwd=work_dir)

    merged = _run_git(["push", "origin", "feat"], cwd=work_dir, check=False)

    assert merged.returncode == 0, " ".join((merged.stdout + merged.stderr).split())
    head = _run_git(["rev-parse", "HEAD"], cwd=work_dir).stdout.strip()
    assert _remote_has(remote_dir, "feat").stdout.strip() == head

    public_dir = work_dir.parent / "public.git"
    public_dir.mkdir()
    _run_git(["init", "--bare"], cwd=public_dir)
    _run_git(["remote", "add", "public", str(public_dir)], cwd=work_dir)

    result = _run_git(["push", "public", "feat"], cwd=work_dir, check=False)

    out = " ".join((result.stdout + result.stderr).split())
    assert result.returncode != 0, f"the plaintext commit went to the second remote: {out}"
    assert f"commit {plaintext_commit[:12]} holds the plaintext env file {env_file.name}" in out
    assert _remote_has(public_dir, "feat").returncode != 0, "the second remote has the branch"


@needs_dotenvx
@pytest.mark.integration
def test_hook_pre_push_gives_the_pushed_refs_to_the_rest_of_the_hook(git_hook_env):
    """What follows envdrift's checks in the hook still reads git's ref lines on stdin.

    envdrift's block comes first and reads them to check the pushed commits (#1168). A
    hook such as git-lfs's, which reads them too, must still get them.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]
    env_file, remote_dir, current_branch = _commit_a_plaintext_secret(work_dir, env)
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    _run_git(["add", env_file.name], cwd=work_dir)
    _run_git(["commit", "--amend", "-m", "Encrypted again"], cwd=work_dir)
    seen = work_dir.parent / "refs-seen"
    with (work_dir / ".git" / "hooks" / "pre-push").open("a", encoding="utf-8") as hook:
        hook.write(f"cat > {shlex.quote(seen.as_posix())}\n")

    result = _run_git(["push", "origin", current_branch], cwd=work_dir, check=False)

    assert result.returncode == 0, result.stdout + result.stderr
    head = _run_git(["rev-parse", "HEAD"], cwd=work_dir).stdout.strip()
    ref = f"refs/heads/{current_branch}"
    assert seen.read_text(encoding="utf-8") == f"{ref} {head} {ref} {'0' * len(head)}\n"
    assert _remote_has(remote_dir, current_branch).stdout.strip() == head


@needs_dotenvx
@pytest.mark.integration
@pytest.mark.skipif(sys.platform == "win32", reason="opens a directory as the hook's input")
def test_hook_pre_push_refuses_a_push_whose_refs_it_cannot_read(git_hook_env):
    """A hook that cannot read git's ref lines does not take that for a push of nothing.

    The read's status was not looked at: with every file encrypted, `lock --check` passed,
    the check of the pushed commits got an empty line, and the hook exited 0 (#1168).

    The input is a directory, which no `cat` can read. A closed input does not do: the
    `cat` of uutils coreutils (Ubuntu 25.10 and later) reads one as empty.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]
    env_file, _, _ = _commit_a_plaintext_secret(work_dir, env)
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)
    _run_git(["commit", "-am", "Encrypted again"], cwd=work_dir)
    hook = work_dir / ".git" / "hooks" / "pre-push"

    unreadable = os.open(work_dir, os.O_RDONLY)
    try:
        result = subprocess.run(
            ["sh", str(hook), "origin", "unused"],
            cwd=str(work_dir),
            env=env,
            stdin=unreadable,
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        os.close(unreadable)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "envdrift: could not read the refs being pushed" in result.stderr


@needs_dotenvx
@pytest.mark.integration
def test_smart_encrypt_dirty_workdir(git_hook_env):
    """Test smart encryption behavior with uncommitted changes in working directory.

    Smart encryption should skip re-encryption if the file content hasn't changed,
    even when there are other uncommitted changes in the working directory.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    # Create envdrift config with smart_encryption enabled
    config = textwrap.dedent(
        """\
        [encryption]
        backend = "dotenvx"
        smart_encryption = true

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Create and encrypt a .env file
    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=supersecret123\n")
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    # Commit the encrypted file
    _run_git(["add", "-A"], cwd=work_dir)
    _run_git(["commit", "-m", "Initial encrypted file"], cwd=work_dir)

    # Decrypt and re-encrypt without changing content
    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)

    # Create another unrelated file to make working directory dirty
    (work_dir / "README.md").write_text("# Test Project\n")

    # Re-encrypt - should use smart encryption and skip re-encryption
    result = _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    # Smart encryption should skip re-encryption
    assert "Skipped re-encryption" in result.stdout or "Skipped re-encryption" in result.stderr, (
        "Smart encryption should skip re-encryption when content unchanged"
    )


@needs_dotenvx
@pytest.mark.integration
def test_smart_encrypt_no_git_repo(tmp_path):
    """Test that smart encryption gracefully handles non-git directories.

    When running outside a git repository, smart encryption should
    fall back to normal encryption behavior without errors.
    """
    work_dir = tmp_path / "no_git"
    work_dir.mkdir()

    env = os.environ.copy()
    env["PYTHONPATH"] = f"{PYTHONPATH}{os.pathsep}{env.get('PYTHONPATH', '')}"

    # Create envdrift config with smart_encryption enabled (no git repo)
    config = textwrap.dedent(
        """\
        [encryption]
        backend = "dotenvx"
        smart_encryption = true

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Create and encrypt a .env file
    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=supersecret123\n")

    # Encrypt should work even without git
    result = _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    assert result.returncode == 0, "Encryption should succeed outside git repo"

    # Verify file is encrypted
    content = env_file.read_text()
    assert "encrypted:" in content.lower(), "File should be encrypted"

    # Decrypt and re-encrypt to test smart encryption behavior
    _run_envdrift(["decrypt", env_file.name], cwd=work_dir, env=env)

    # Re-encrypt - without git, it should always re-encrypt (no smart skip)
    result = _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    assert result.returncode == 0, "Re-encryption should succeed"
    # Outside git repo, smart encryption can't determine if content changed,
    # so it performs encryption normally
    content = env_file.read_text()
    assert "encrypted:" in content.lower(), "File should be re-encrypted"


@needs_dotenvx
@pytest.mark.integration
def test_hook_blocks_env_keys_commit(git_hook_env):
    """Test that pre-commit hook blocks commits containing .env.keys files.

    The .env.keys file contains private keys and should never be committed.
    """
    work_dir = git_hook_env["work_dir"]
    env = git_hook_env["env"]

    # Create envdrift config
    config = textwrap.dedent(
        """\
        [git_hook_check]
        method = "direct git hook"

        [encryption]
        backend = "dotenvx"

        [encryption.dotenvx]
        auto_install = true
        """
    )
    (work_dir / "envdrift.toml").write_text(config)

    # Create and encrypt a .env file (this installs hooks)
    env_file = work_dir / ".env.production"
    env_file.write_text("API_KEY=secret\n")
    _run_envdrift(["encrypt", env_file.name], cwd=work_dir, env=env)

    # Verify hooks were installed
    pre_commit = work_dir / ".git" / "hooks" / "pre-commit"
    assert pre_commit.exists()

    # Stage .env.keys file. `encrypt` now also adds .env.keys to .gitignore
    # (defense in depth), so a plain `git add` is refused — force-add past the
    # ignore to exercise the pre-commit hook itself.
    env_keys = work_dir / ".env.keys"
    assert env_keys.exists(), ".env.keys should be created by encryption"
    gitignore = work_dir / ".gitignore"
    assert gitignore.exists() and ".env.keys" in gitignore.read_text(), (
        "encrypt should gitignore .env.keys"
    )
    _run_git(["add", "-f", env_keys.name], cwd=work_dir)

    # Attempt to commit - should fail
    result = _run_git(
        ["commit", "-m", "Add keys (should fail)"],
        cwd=work_dir,
        check=False,
    )

    assert result.returncode != 0, "Commit should be blocked"
    assert (
        "refusing to commit .env.keys" in result.stderr
        or "refusing to commit .env.keys" in result.stdout
    ), "Error should mention .env.keys"

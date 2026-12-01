"""``push`` / ``pull-partial`` gitignore the key files dotenvx really writes (#961).

``DotenvxWrapper`` passes ``-fk`` with the ``.env.keys`` next to the secret file,
so dotenvx writes the private key there. ``push`` (and ``pull-partial``) added
``./.env.keys`` in the working directory to ``.gitignore`` instead. From the
repository root a bare ``.env.keys`` entry matches at any depth, which hid the
bug; from a subdirectory the entry is anchored (``app/.env.keys``) and the real
key file (``app/config/.env.keys``) stayed visible, so ``git add .`` staged the
private key. With a recursive secrets-only pattern, dotenvx writes one key file
per folder, and none was ignored.

Every test runs the real ``envdrift`` CLI, the real dotenvx binary and real git,
and asks git itself whether the key files are ignored.

The combined file gets the same check (#1029): ``pull --merge`` writes the decrypted
secrets into it, and a ``!`` rule that re-included it went unnoticed, so ``git add .``
staged the plaintext.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        shutil.which("dotenvx") is None,
        reason="dotenvx binary not installed (required to write real .env.keys files)",
    ),
]

# Built by concatenation so push protection never sees a whole secret literal.
_JWT_VALUE = "super-" + "secret-" + "key"


def _run_envdrift(
    args: list[str],
    *,
    cwd: Path,
    integration_pythonpath: str,
    envdrift_cmd: list[str],
) -> subprocess.CompletedProcess[str]:
    """Run the real envdrift CLI as a subprocess and capture its output."""
    env = os.environ.copy()
    env["PYTHONPATH"] = integration_pythonpath
    return subprocess.run(
        [*envdrift_cmd, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=check)


def _assert_ignored(repo: Path, key_file: str) -> None:
    """The key file exists, git ignores it, and `git add -A` does not stage it."""
    assert (repo / key_file).is_file(), f"dotenvx did not write {key_file}"
    assert _git(repo, "check-ignore", "-q", key_file, check=False).returncode == 0, (
        f"{key_file} is not gitignored; .gitignore:\n"
        + (repo / ".gitignore").read_text(encoding="utf-8")
    )
    untracked = _git(repo, "status", "--porcelain", "--untracked-files=all").stdout
    assert key_file not in untracked, untracked
    _git(repo, "add", "-A")
    staged = _git(repo, "diff", "--cached", "--name-only").stdout.split()
    assert key_file not in staged, staged


def _write_combine_config(directory: Path, folder: str = "config") -> None:
    (directory / "envdrift.toml").write_text(
        "[partial_encryption]\n"
        "enabled = true\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\n'
        f'clear_file = "{folder}/.env.production.clear"\n'
        f'secret_file = "{folder}/.env.production.secret"\n'
        f'combined_file = "{folder}/.env.production"\n',
        encoding="utf-8",
    )
    (directory / folder).mkdir(parents=True)
    (directory / folder / ".env.production.clear").write_text("DEBUG=false\n", encoding="utf-8")
    (directory / folder / ".env.production.secret").write_text(
        f"JWT_SECRET={_JWT_VALUE}\n", encoding="utf-8"
    )


class TestPushIgnoresTheRealKeyFile:
    @pytest.mark.parametrize("folder", ["app", ""], ids=["from-a-subdirectory", "from-the-root"])
    def test_combine_mode_ignores_the_key_file_next_to_the_secret_file(
        self, git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], folder: str
    ) -> None:
        """Run from a subdirectory, ``./.env.keys`` missed the key dotenvx writes (#961).

        From the repository root, the case that used to hide the bug, it still works.
        """
        cwd = git_repo / folder
        cwd.mkdir(exist_ok=True)
        _write_combine_config(cwd)
        key_file = (Path(folder) / "config" / ".env.keys").as_posix()

        result = _run_envdrift(
            ["push"],
            cwd=cwd,
            integration_pythonpath=integration_pythonpath,
            envdrift_cmd=envdrift_cmd,
        )

        assert result.returncode == 0, _flat(result)
        assert key_file in _flat(result)
        _assert_ignored(git_repo, key_file)

    def test_secrets_only_recursive_pattern_from_a_subdirectory(
        self, git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str]
    ) -> None:
        sub = git_repo / "sub"
        (sub / "secrets" / "api").mkdir(parents=True)
        (sub / "secrets" / "db").mkdir()
        (sub / "envdrift.toml").write_text(
            "[partial_encryption]\n"
            "enabled = true\n\n"
            "[[partial_encryption.environments]]\n"
            'name = "production"\n'
            "secrets_only = true\n"
            'secrets_dir = "secrets"\n'
            'pattern = "**/.env*"\n',
            encoding="utf-8",
        )
        (sub / "secrets" / ".env.top").write_text("TOP=" + "v0\n", encoding="utf-8")
        (sub / "secrets" / "api" / ".env.api").write_text("API=" + "v1\n", encoding="utf-8")
        (sub / "secrets" / "db" / ".env.db").write_text("DB=" + "v2\n", encoding="utf-8")

        result = _run_envdrift(
            ["push"],
            cwd=sub,
            integration_pythonpath=integration_pythonpath,
            envdrift_cmd=envdrift_cmd,
        )

        assert result.returncode == 0, _flat(result)
        for key_file in (
            "sub/secrets/.env.keys",
            "sub/secrets/api/.env.keys",
            "sub/secrets/db/.env.keys",
        ):
            _assert_ignored(git_repo, key_file)

    def test_folder_named_with_a_leading_space(
        self, git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str]
    ) -> None:
        """The key is beside ``secret_file`` as written, in `` config``: push stripped the
        path and gitignored ``config/.env.keys``, a file dotenvx never writes."""
        _write_combine_config(git_repo, " config")
        # The real dotenvx encrypts it from its folder and writes the key beside it.
        subprocess.run(
            ["dotenvx", "encrypt", "-f", ".env.production.secret", "-fk", ".env.keys"],
            cwd=git_repo / " config",
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )

        result = _run_envdrift(
            ["push"],
            cwd=git_repo,
            integration_pythonpath=integration_pythonpath,
            envdrift_cmd=envdrift_cmd,
        )

        assert result.returncode == 0, _flat(result)
        _assert_ignored(git_repo, " config/.env.keys")

    def test_folder_named_with_gitignore_syntax(
        self, git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str]
    ) -> None:
        """``config/[prod]/.env.keys`` written raw is a character class, not that folder."""
        _write_combine_config(git_repo, "config/[prod]")

        result = _run_envdrift(
            ["push"],
            cwd=git_repo,
            integration_pythonpath=integration_pythonpath,
            envdrift_cmd=envdrift_cmd,
        )

        assert result.returncode == 0, _flat(result)
        _assert_ignored(git_repo, "config/[prod]/.env.keys")
        combined = _git(
            git_repo, "check-ignore", "-q", "config/[prod]/.env.production", check=False
        )
        assert combined.returncode == 0, (git_repo / ".gitignore").read_text(encoding="utf-8")
        # The escaped entry matches only that folder, not what the glob would.
        decoy = _git(
            git_repo, "check-ignore", "-q", "--no-index", "config/p/.env.keys", check=False
        )
        assert decoy.returncode == 1, (git_repo / ".gitignore").read_text(encoding="utf-8")


# pull needs a [vault.sync] section; --skip-sync never contacts this dummy vault.
_VAULT_SYNC = (
    "[vault]\n"
    'provider = "azure"\n\n'
    "[vault.azure]\n"
    'vault_url = "https://dummy.vault.azure.net/"\n\n'
    "[vault.sync]\n"
    'default_vault_name = "dummy"\n\n'
    "[[vault.sync.mappings]]\n"
    'secret_name = "unused"\n'
    'folder_path = "."\n'
    'environment = "production"\n\n'
)


# Every command that writes the key files' entries, then asks git about them.
_EACH_COMMAND = pytest.mark.parametrize(
    "args",
    [["push"], ["pull-partial"], ["pull", "--skip-sync", "--merge"]],
    ids=["push", "pull-partial", "pull-merge"],
)


def _write_command_config(git_repo: Path, args: list[str], folder: str = "config") -> None:
    """The combine-mode config ``args`` runs with, its files in ``folder``."""
    _write_combine_config(git_repo, folder)
    if args[0] == "pull":
        config = git_repo / "envdrift.toml"
        config.write_text(_VAULT_SYNC + config.read_text(encoding="utf-8"), encoding="utf-8")
        # The mapping's plaintext .env.production is skipped by the decrypt step.
        (git_repo / ".env.production").write_text("DEBUG=false\n", encoding="utf-8")


def _assert_stopped_before_dotenvx(git_repo: Path, folder: str = "config") -> None:
    """dotenvx wrote no key and left the secret file as it was."""
    assert not (git_repo / folder / ".env.keys").exists()
    secret = (git_repo / folder / ".env.production.secret").read_text(encoding="utf-8")
    assert secret == f"JWT_SECRET={_JWT_VALUE}\n"


@_EACH_COMMAND
def test_a_rule_that_re_includes_the_key_file_stops_the_command(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], args: list[str]
) -> None:
    """Fail closed: git still sees the key file after envdrift's entry, so dotenvx never
    touches a partial-encryption file."""
    _write_command_config(git_repo, args)
    (git_repo / "config" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

    result = _run_envdrift(
        args,
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 1, out
    assert "git does not ignore config/.env.keys" in out, out
    assert "stopped before it encrypted or decrypted any partial-encryption file" in out, out
    _assert_stopped_before_dotenvx(git_repo)


@_EACH_COMMAND
def test_a_key_file_in_a_folder_named_like_an_option_is_checked_too(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], args: list[str]
) -> None:
    """git read ``-secrets/.env.keys`` as options (exit 129), which counted as ignored.

    So with ``!.env.keys`` in ``-secrets/.gitignore`` the command went on, and dotenvx
    wrote a private key that ``git add .`` staged.
    """
    _write_command_config(git_repo, args, "-secrets")
    (git_repo / "-secrets" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

    result = _run_envdrift(
        args,
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 1, out
    assert "git does not ignore -secrets/.env.keys" in out, out
    assert "stopped before it encrypted or decrypted any partial-encryption file" in out, out
    _assert_stopped_before_dotenvx(git_repo, "-secrets")


@_EACH_COMMAND
def test_git_failing_to_answer_stops_the_command(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], args: list[str]
) -> None:
    """Fail closed: git check-ignore exits 128 (a corrupt index), so nothing confirms the
    key file is ignored. The 128 used to count as ignored, and the command went on."""
    _write_command_config(git_repo, args)
    (git_repo / ".git" / "index").write_bytes(b"not an index")

    result = _run_envdrift(
        args,
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 1, out
    assert (
        "git could not say whether it ignores config/.env.keys "
        "(git check-ignore exited 128: fatal:" in out
    ), out
    assert "re-includes" not in out, out
    assert "stopped before it encrypted or decrypted any partial-encryption file" in out, out
    _assert_stopped_before_dotenvx(git_repo)


@_EACH_COMMAND
def test_a_rule_that_re_includes_the_combined_file_stops_the_command(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], args: list[str]
) -> None:
    """Fail closed for the combined file too (#1029): it holds the decrypted secrets
    after ``pull --merge``, and git would stage it."""
    _write_command_config(git_repo, args)
    (git_repo / "config" / ".gitignore").write_text("!.env.production\n", encoding="utf-8")

    result = _run_envdrift(
        args,
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 1, out
    assert (
        "git does not ignore config/.env.production, the combined file that `pull --merge` "
        "writes the decrypted secrets into, so `git add .` would stage it." in out
    ), out
    assert "git does not ignore config/.env.keys" not in out, out
    assert "stopped before it encrypted or decrypted any partial-encryption file" in out, out
    _assert_stopped_before_dotenvx(git_repo)
    assert not (git_repo / "config" / ".env.production").exists()


@pytest.mark.parametrize("exposure", ["re-included", "tracked"])
def test_pull_merge_writes_no_plaintext_into_a_combined_file_git_would_stage(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], exposure: str
) -> None:
    """The issue's case: after a push, the combined file holds ciphertext. A ``!`` rule,
    or a commit of it, lets git stage it, and ``pull --merge`` wrote the decrypted secret
    into it with exit 0. It now stops with the file unchanged."""
    _write_command_config(git_repo, ["pull"])
    push = _run_envdrift(
        ["push"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )
    assert push.returncode == 0, _flat(push)
    combined = git_repo / "config" / ".env.production"
    secret = git_repo / "config" / ".env.production.secret"
    pushed = (combined.read_bytes(), secret.read_bytes())
    assert _JWT_VALUE.encode() not in pushed[0]
    if exposure == "tracked":
        _git(git_repo, "add", "-f", "config/.env.production")
        _git(
            git_repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "combined file",
        )
    else:
        (git_repo / "config" / ".gitignore").write_text("!.env.production\n", encoding="utf-8")

    result = _run_envdrift(
        ["pull", "--skip-sync", "--merge"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 1, out
    assert "git does not ignore config/.env.production" in out, out
    assert (combined.read_bytes(), secret.read_bytes()) == pushed
    assert _JWT_VALUE.encode() not in combined.read_bytes()


@pytest.mark.parametrize("submodule_first", [False, True], ids=["main-first", "submodule-first"])
def test_push_ignores_a_submodule_s_key_file_in_the_submodule(
    git_repo: Path,
    tmp_path_factory: pytest.TempPathFactory,
    integration_pythonpath: str,
    envdrift_cmd: list[str],
    submodule_first: bool,
) -> None:
    """One environment in the main checkout, one in a git submodule.

    Every entry went in the first key file's repository. ``git add`` in the submodule
    never reads the superproject's .gitignore, and check-ignore there exited 128 for the
    submodule's key, which counted as ignored: push went on, and ``git add .`` in the
    submodule staged the private key. With the submodule's environment first, the main
    checkout's key got no entry at all.
    """
    upstream = tmp_path_factory.mktemp("upstream")
    identity = ["-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"]
    _git(upstream, "init", "-q")
    _git(upstream, *identity, "commit", "-q", "--allow-empty", "-m", "init")
    _git(
        git_repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(upstream), "sub"
    )
    submodule = git_repo / "sub"
    environments = []
    for name, folder in (("production", "config"), ("staging", "sub/config")):
        (git_repo / folder).mkdir(parents=True)
        (git_repo / folder / f".env.{name}.clear").write_text("DEBUG=false\n", encoding="utf-8")
        (git_repo / folder / f".env.{name}.secret").write_text(
            f"JWT_SECRET={_JWT_VALUE}\n", encoding="utf-8"
        )
        environments.append(
            "[[partial_encryption.environments]]\n"
            f'name = "{name}"\n'
            f'clear_file = "{folder}/.env.{name}.clear"\n'
            f'secret_file = "{folder}/.env.{name}.secret"\n'
            f'combined_file = "{folder}/.env.{name}"\n'
        )
    if submodule_first:
        environments.reverse()
    (git_repo / "envdrift.toml").write_text(
        "[partial_encryption]\nenabled = true\n\n" + "\n".join(environments), encoding="utf-8"
    )

    result = _run_envdrift(
        ["push"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    assert result.returncode == 0, _flat(result)
    _assert_ignored(git_repo, "config/.env.keys")
    _assert_ignored(submodule, "config/.env.keys")
    for repo, combined in (
        (git_repo, "config/.env.production"),
        (submodule, "config/.env.staging"),
    ):
        ignored = _git(repo, "check-ignore", "-q", "--", combined, check=False)
        assert ignored.returncode == 0, (repo / ".gitignore").read_text(encoding="utf-8")


def test_pull_partial_ignores_a_key_file_placed_next_to_the_secret_file(
    git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str]
) -> None:
    """A teammate puts the shared key beside the secret file, then pulls."""
    app = git_repo / "app"
    app.mkdir()
    _write_combine_config(app)
    push = _run_envdrift(
        ["push"], cwd=app, integration_pythonpath=integration_pythonpath, envdrift_cmd=envdrift_cmd
    )
    assert push.returncode == 0, _flat(push)
    _git(git_repo, "add", "app/envdrift.toml", "app/config/.env.production.clear")
    _git(git_repo, "add", "app/config/.env.production.secret")
    _git(git_repo, "commit", "-q", "-m", "encrypted secret")
    # A fresh clone has no .gitignore entries yet; the key arrives out of band.
    (git_repo / ".gitignore").unlink()

    pull = _run_envdrift(
        ["pull-partial"],
        cwd=app,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    assert pull.returncode == 0, _flat(pull)
    _assert_ignored(git_repo, "app/config/.env.keys")


def _write_bad_secrets_only_config(directory: Path, case: str) -> str:
    """A secrets-only ``staging`` that push refuses, listed before a valid ``production``.

    Returns the error the command gives for ``staging``. Naming its key files used to
    crash before any environment ran: ``Path.glob`` raised NotImplementedError for an
    absolute pattern, and git NotADirectoryError for a key path below a regular file.
    ``production`` is secrets-only too: a combined file would come first in the list
    of paths to gitignore and hide the second crash.
    """
    if case == "absolute-pattern":
        (directory / "staging").mkdir()
        (directory / "staging" / ".env.api").write_text("API=" + "v1\n", encoding="utf-8")
        staging = f'secrets_dir = "staging"\npattern = "{(directory / ".env*").as_posix()}"\n'
        error = "staging: Non-relative patterns are unsupported"
    else:
        (directory / ".env.secrets").write_text("API=" + "v1\n", encoding="utf-8")
        staging = 'secrets_dir = ".env.secrets"\n'
        error = "staging: secrets_dir not found or not a directory: .env.secrets"
    (directory / "envdrift.toml").write_text(
        "[partial_encryption]\n"
        "enabled = true\n\n"
        "[[partial_encryption.environments]]\n"
        'name = "staging"\n'
        "secrets_only = true\n"
        f"{staging}\n"
        "[[partial_encryption.environments]]\n"
        'name = "production"\n'
        "secrets_only = true\n"
        'secrets_dir = "secrets"\n',
        encoding="utf-8",
    )
    (directory / "secrets").mkdir()
    (directory / "secrets" / ".env.prod").write_text(f"JWT_SECRET={_JWT_VALUE}\n", encoding="utf-8")
    return error


@pytest.mark.parametrize("case", ["absolute-pattern", "secrets-dir-is-a-file"])
class TestBadSecretsOnlyConfigIsReportedPerEnvironment:
    """A bad secrets-only environment is an error for it alone, as it was before #961."""

    def test_push_reports_it_and_still_pushes_the_other_environment(
        self, git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], case: str
    ) -> None:
        error = _write_bad_secrets_only_config(git_repo, case)

        result = _run_envdrift(
            ["push"],
            cwd=git_repo,
            integration_pythonpath=integration_pythonpath,
            envdrift_cmd=envdrift_cmd,
        )

        out = _flat(result)
        assert result.returncode == 1, out
        assert "Traceback" not in out, out
        assert f"• {error}" in out, out
        assert "Encrypted 1 file(s) in secrets" in out, out
        secret = (git_repo / "secrets" / ".env.prod").read_text(encoding="utf-8")
        assert "JWT_SECRET=encrypted:" in secret, secret
        _assert_ignored(git_repo, "secrets/.env.keys")

    def test_pull_partial_reports_it_and_still_pulls_the_other_environment(
        self, git_repo: Path, integration_pythonpath: str, envdrift_cmd: list[str], case: str
    ) -> None:
        error = _write_bad_secrets_only_config(git_repo, case)

        result = _run_envdrift(
            ["pull-partial"],
            cwd=git_repo,
            integration_pythonpath=integration_pythonpath,
            envdrift_cmd=envdrift_cmd,
        )

        out = _flat(result)
        assert result.returncode == 1, out
        assert "Traceback" not in out, out
        assert f"• {error}" in out, out
        assert "secrets (all 1 file(s) already decrypted)" in out, out


def _symlink_or_skip(link: Path, target: Path) -> None:
    if os.name == "nt":
        pytest.skip("symlinks on Windows")
    try:
        link.symlink_to(os.path.relpath(target, link.parent))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")


def test_push_gitignores_symlinked_key_file_to_external_target(
    git_repo: Path,
    tmp_path_factory: pytest.TempPathFactory,
    integration_pythonpath: str,
    envdrift_cmd: list[str],
) -> None:
    """#1114: after envdrift push with a symlinked config/.env.keys, git add -A --dry-run omits it."""
    shared = tmp_path_factory.mktemp("shared-keys")
    target_keys = shared / "prod.keys"
    target_keys.write_text("", encoding="utf-8")
    _write_combine_config(git_repo)
    link_keys = git_repo / "config" / ".env.keys"
    _symlink_or_skip(link_keys, target_keys)

    result = _run_envdrift(
        ["push"],
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 0, out
    assert link_keys.is_symlink()
    assert "DOTENV_PRIVATE_KEY_PRODUCTION_SECRET=" in target_keys.read_text(encoding="utf-8")
    dry_run = _git(git_repo, "-c", "core.excludesfile=/dev/null", "add", "-A", "--dry-run")
    assert "config/.env.keys" not in dry_run.stdout, dry_run.stdout
    assert "add 'config/.env.production'\n" not in dry_run.stdout, dry_run.stdout


@_EACH_COMMAND
def test_reincluded_symlinked_key_file_stops_the_command(
    git_repo: Path,
    tmp_path_factory: pytest.TempPathFactory,
    integration_pythonpath: str,
    envdrift_cmd: list[str],
    args: list[str],
) -> None:
    """#1114: a ! rule on a symlinked config/.env.keys stops push, pull-partial and pull --merge."""
    shared = tmp_path_factory.mktemp("shared-keys")
    target_keys = shared / "prod.keys"
    target_keys.write_text("", encoding="utf-8")
    _write_command_config(git_repo, args)
    _symlink_or_skip(git_repo / "config" / ".env.keys", target_keys)
    (git_repo / "config" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

    result = _run_envdrift(
        args,
        cwd=git_repo,
        integration_pythonpath=integration_pythonpath,
        envdrift_cmd=envdrift_cmd,
    )

    out = _flat(result)
    assert result.returncode == 1, out
    assert "git does not ignore config/.env.keys" in out, out
    assert target_keys.read_text(encoding="utf-8") == ""

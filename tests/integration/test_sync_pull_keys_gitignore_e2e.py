"""#1096: ``sync`` and ``pull`` keep the keys file they write out of ``git add -A``.

``encrypt``, ``push`` (#1057) and ``lock`` (#1091) make git ignore the keys file they
write. ``sync`` and ``pull`` write the private key they fetch from the vault to the
mapping's ``.env.keys`` too, and nothing made git ignore it: in a repository whose
``.gitignore`` did not cover it, the command said it succeeded and the next
``git add -A`` staged the private key. So did the config-free ``vault-pull`` (#1176).

Each test runs the real ``envdrift`` CLI as a subprocess in a fresh git repository, which
fetches the key with the real ``hvac`` client, and asks git itself what ``git add -A``
would stage. The vault is the KV-v2 stand-in, and the real Vault container as well where
it runs (CI, or ``make test-integration-up``). ``pull`` decrypts with the real dotenvx.
"""

from __future__ import annotations

import contextlib
import shutil
import subprocess
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from tests.helpers import native_path
from tests.integration.conftest import VAULT_ROOT_TOKEN
from tests.integration.dotenvx_cli import Cli
from tests.integration.kv2_standin import TOKEN, KV2StandIn
from tests.lock_helpers import _new_key

from envdrift.integrations.dotenvx_keys import assignment_values

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("git") is None, reason="needs git"),
]

needs_dotenvx = pytest.mark.skipif(
    shutil.which("dotenvx") is None, reason="pull decrypts with dotenvx"
)

KEY_NAME = "DOTENV_PRIVATE_KEY_PRODUCTION"
# The keys file as envdrift names it, and the .gitignore entry it adds, which is POSIX.
KEYS = native_path("svc/.env.keys")
ADDED = "Added svc/.env.keys to .gitignore"

# Each command writes the vault key to the mapping's keys file.
COMMANDS = [
    pytest.param(("sync", "--force"), id="sync"),
    pytest.param(("pull", "--force"), id="pull", marks=needs_dotenvx),
]


@dataclass
class _Vault:
    """A HashiCorp Vault the CLI reads its keys from, and how to store a secret in it."""

    url: str
    token: str
    put: Callable[[str, str], None]
    names: list[str] = field(default_factory=list)

    def secret(self, value: str) -> str:
        """Store ``value`` under a new secret name, and return the name."""
        name = f"envdrift-1096-{uuid.uuid4().hex[:12]}"
        self.put(name, value)
        self.names.append(name)
        return name


@pytest.fixture(params=["stand-in", pytest.param("container", marks=pytest.mark.vault)])
def vault(request: pytest.FixtureRequest) -> Iterator[_Vault]:
    pytest.importorskip("hvac")
    if request.param == "stand-in":
        with KV2StandIn() as standin:
            yield _Vault(
                standin.url, TOKEN, lambda name, value: standin.put(name, {"value": value})
            )
        return
    endpoint = request.getfixturevalue("vault_endpoint")  # skips without the container
    client = request.getfixturevalue("vault_client")
    kv = client.secrets.kv.v2

    def put(name: str, value: str) -> None:
        kv.create_or_update_secret(path=name, secret={"value": value}, mount_point="secret")

    container = _Vault(endpoint, VAULT_ROOT_TOKEN, put)
    yield container
    for name in container.names:
        with contextlib.suppress(Exception):
            kv.delete_metadata_and_all_versions(path=name, mount_point="secret")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    return root


@pytest.fixture
def cli(repo: Path, vault: _Vault, envdrift_cmd: list[str], integration_pythonpath: str) -> Cli:
    runner = Cli(repo, envdrift_cmd, integration_pythonpath)
    runner.env["VAULT_TOKEN"] = vault.token
    return runner


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    identity = ["-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
    return subprocess.run(  # nosec B603, B607
        ["git", *identity, "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def _would_stage(repo: Path) -> str:
    """What ``git add -A`` would stage: git's own ``--dry-run`` listing."""
    return _git(repo, "add", "-A", "--dry-run").stdout


def _write_config(repo: Path, vault: _Vault, *mappings: tuple[str, str]) -> None:
    """Map each (secret, folder) of ``mappings`` to its folder's production env file."""
    sync = "".join(
        f'[[vault.sync.mappings]]\nsecret_name = "{secret}"\nfolder_path = "{folder}"\n'
        'environment = "production"\n'
        for secret, folder in mappings
    )
    (repo / "envdrift.toml").write_text(
        f'[vault]\nprovider = "hashicorp"\n[vault.hashicorp]\nurl = "{vault.url}"\n'
        f"[vault.sync]\n{sync}",
        encoding="utf-8",
    )


def _service(repo: Path, folder: str = "svc") -> Path:
    """A mapped folder with a plaintext production env file; return the env file."""
    env_file = repo / folder / ".env.production"
    env_file.parent.mkdir()
    env_file.write_text("DEBUG=false\n", encoding="utf-8")
    return env_file


def _encrypted_service(cli: Cli, repo: Path, scratch: Path) -> tuple[Path, str]:
    """``svc/.env.production`` encrypted by the real dotenvx, and the key that decrypts it.

    The key is minted outside the repository, so only the vault holds it.
    """
    scratch.mkdir()
    (scratch / ".env.production").write_text("API_TOKEN=onboarded\n", encoding="utf-8")
    minted = cli.dotenvx("encrypt", "-f", ".env.production", "-fk", ".env.keys", cwd=scratch)
    assert minted.returncode == 0, minted.stderr
    keys = (scratch / ".env.keys").read_text(encoding="utf-8")
    env_file = repo / "svc" / ".env.production"
    env_file.parent.mkdir()
    shutil.copyfile(scratch / ".env.production", env_file)
    return env_file, assignment_values(keys, KEY_NAME)[0]


@pytest.mark.parametrize("command", COMMANDS)
def test_the_keys_file_it_writes_is_not_staged(
    cli: Cli, repo: Path, vault: _Vault, command: tuple[str, ...]
) -> None:
    """The issue's check: in a fresh repository, ``git add -A`` staged the synced key.

    ``pull`` then decrypts its file with that key; ``sync`` needs no dotenvx.
    """
    if command[0] == "pull":
        env_file, key = _encrypted_service(cli, repo, repo.parent / "scratch")
    else:
        env_file, key = _service(repo), _new_key()
    _write_config(repo, vault, (vault.secret(f"{KEY_NAME}={key}"), "svc"))

    code, out = cli.run(*command)

    assert code == 0, out
    assert key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert ADDED in out
    staged = _would_stage(repo)
    assert "svc/.env.production" in staged  # the dry run lists what it would stage
    assert ".env.keys" not in staged, staged
    if command[0] == "pull":
        assert "API_TOKEN=onboarded" in env_file.read_text(encoding="utf-8")


@pytest.mark.parametrize("command", COMMANDS)
def test_a_keys_file_git_tracks_fails_the_command(
    cli: Cli, repo: Path, vault: _Vault, command: tuple[str, ...]
) -> None:
    """A ``.gitignore`` entry does not stop ``git add -A`` from staging a tracked file."""
    env_file = _service(repo)
    (repo / "svc" / ".env.keys").write_text(f"{KEY_NAME}={_new_key()}\n", encoding="utf-8")
    _git(repo, "add", "--all")
    _git(repo, "commit", "-q", "-m", "keys")
    vault_key = _new_key()
    _write_config(repo, vault, (vault.secret(f"{KEY_NAME}={vault_key}"), "svc"))

    code, out = cli.run(*command)

    assert code == 1, out
    assert vault_key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert f"git tracks {KEYS}, which holds the private key" in out
    assert "rm --cached" in out and "rotate those keys" in out
    if command[0] == "pull":
        # pull stops before it decrypts anything.
        assert "Decrypting environment files" not in out
        assert "Setup complete" not in out
        assert env_file.read_text(encoding="utf-8") == "DEBUG=false\n"


def test_sync_fails_a_keys_file_a_negation_rule_reincludes(
    cli: Cli, repo: Path, vault: _Vault
) -> None:
    """A ``!`` rule in a deeper ``.gitignore`` overrides the entry sync writes."""
    _service(repo)
    (repo / "svc" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")
    _write_config(repo, vault, (vault.secret(f"{KEY_NAME}={_new_key()}"), "svc"))

    code, out = cli.run("sync", "--force")

    assert code == 1, out
    assert f"git does not ignore {KEYS}, which holds the private key" in out
    assert "re-includes it" in out


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(("sync", "--ci"), id="sync"),
        pytest.param(("pull", "--force"), id="pull", marks=needs_dotenvx),
    ],
)
def test_a_sync_that_fails_still_keeps_the_keys_file_it_wrote_out_of_git(
    cli: Cli, repo: Path, vault: _Vault, command: tuple[str, ...]
) -> None:
    """One mapping's secret is missing: the key written for the other one is still ignored."""
    for folder in ("svc", "gone"):
        _service(repo, folder)
    written = vault.secret(f"{KEY_NAME}={_new_key()}")
    _write_config(repo, vault, (written, "svc"), (f"missing-{uuid.uuid4().hex[:12]}", "gone"))

    code, out = cli.run(*command)

    assert code == 1, out
    assert (repo / "svc" / ".env.keys").is_file()
    assert ADDED in out
    assert ".env.keys" not in _would_stage(repo)


def test_sync_verify_changes_nothing(cli: Cli, repo: Path, vault: _Vault) -> None:
    """``--verify`` is a check: it writes no keys file and no ``.gitignore``."""
    _service(repo)
    _write_config(repo, vault, (vault.secret(f"{KEY_NAME}={_new_key()}"), "svc"))

    code, out = cli.run("sync", "--verify")

    assert code == 1, out  # the local keys file is missing
    assert not (repo / "svc" / ".env.keys").exists()
    assert not (repo / ".gitignore").exists()


def _vault_pull(cli: Cli, vault: _Vault, secret: str, *options: str) -> tuple[int, str]:
    """``vault-pull`` of ``secret`` into ``svc`` for production, with no config file."""
    where = ("-p", "hashicorp", "--vault-url", vault.url)
    return cli.run("vault-pull", "svc", secret, "-e", "production", *where, *options)


@pytest.mark.parametrize(
    "decrypt", [pytest.param(True, marks=needs_dotenvx), False], ids=["decrypt", "no-decrypt"]
)
def test_vault_pull_keeps_the_keys_file_it_writes_out_of_git(
    cli: Cli, repo: Path, vault: _Vault, decrypt: bool
) -> None:
    """#1176's check: in a fresh repository, ``git add -A`` staged the pulled key."""
    if decrypt:
        env_file, key = _encrypted_service(cli, repo, repo.parent / "scratch")
    else:
        env_file, key = _service(repo), _new_key()
    secret = vault.secret(f"{KEY_NAME}={key}")

    code, out = _vault_pull(cli, vault, secret, *(() if decrypt else ("--no-decrypt",)))

    assert code == 0, out
    assert key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert ADDED in out
    staged = _would_stage(repo)
    assert "svc/.env.production" in staged  # the dry run lists what it would stage
    assert ".env.keys" not in staged, staged
    if decrypt:
        assert "API_TOKEN=onboarded" in env_file.read_text(encoding="utf-8")


def test_vault_pull_fails_on_a_keys_file_git_tracks(cli: Cli, repo: Path, vault: _Vault) -> None:
    """``--no-decrypt`` needs no dotenvx: only the tracked keys file fails the command."""
    _service(repo)
    (repo / "svc" / ".env.keys").write_text(f"{KEY_NAME}={_new_key()}\n", encoding="utf-8")
    _git(repo, "add", "--all")
    _git(repo, "commit", "-q", "-m", "keys")
    vault_key = _new_key()
    secret = vault.secret(f"{KEY_NAME}={vault_key}")

    code, out = _vault_pull(cli, vault, secret, "--force", "--no-decrypt")

    assert code == 1, out
    assert vault_key in (repo / "svc" / ".env.keys").read_text(encoding="utf-8")
    assert f"git tracks {KEYS}, which holds the private key" in out
    assert "rm --cached" in out and "rotate those keys" in out

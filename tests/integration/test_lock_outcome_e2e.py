"""End-to-end regression tests for user story #1038: lock reports only what it did.

``envdrift lock`` must not report a success that did not happen. These tests drive the
real ``envdrift`` CLI as a subprocess with the real ``dotenvx`` binary on real files in
``tmp_path``. No vault is contacted: none of them passes ``--verify-vault`` or
``--sync-keys``.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from tests.helpers import native_path, run_printed

from envdrift.integrations.dotenvx_keys import private_key_scalar, public_key_for
from envdrift.sync.operations import EnvKeysFile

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
        env_file = native_path("svc/.env.production")
        assert result.returncode == 1, out
        assert f"{env_file} - skipped (user declined)" in out
        assert "ready to commit" not in out
        assert "Lock complete" not in out
        assert (
            "Not locked: 1 file(s) left in plaintext because encrypting them was declined: "
            f"{env_file}." in out
        )
        assert f"{env_file}: left in plaintext (encryption declined)" in out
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
        env_file = native_path("svc/.env.production")
        assert result.returncode == 1, out
        assert "gone - error: folder does not exist" in out
        assert f"{env_file}: left in plaintext (encryption declined)" in out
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
        assert f"{native_path('api/.env.production')} - encrypted" in out
        assert f"encrypting them was declined: {native_path('web/.env.production')}." in out
        assert f"declined: api{os.sep}" not in out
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


CUSTOM_CONFIG = (
    CONFIG
    + """
[[vault.sync.mappings]]
secret_name = "svc-key"
folder_path = "svc"
environment = "production"
env_file = "custom.env"
"""
)


def _dotenvx(args: list[str], cwd: Path) -> None:
    """Run the real dotenvx in ``cwd`` with no key from the environment."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_")}
    result = subprocess.run(
        ["dotenvx", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stdout + result.stderr


def _other_key() -> str:
    """A fresh dotenvx private key."""
    while True:
        key = secrets.token_hex(32)
        if private_key_scalar(key) is not None:
            return key


class TestCustomEnvFileHeaderPutBack:
    """#1026: a custom ``env_file`` lock does not finish keeps its dotenvx header as it was.

    dotenvx names a ``custom.env`` key ``DOTENV_PUBLIC_KEY_CUSTOMDEVELOPMENT`` and writes a
    ``# custom.env`` line, so lock always has a rename to make before it decides.
    """

    def _project(self, root: Path) -> Path:
        root.mkdir(parents=True)
        (root / "envdrift.toml").write_text(CUSTOM_CONFIG, encoding="utf-8")
        (root / "svc").mkdir()
        return root / "svc"

    def _encrypted_with_another_key(self, svc: Path) -> None:
        """custom.env encrypted with key A plus a new plaintext value; .env.keys holds key B."""
        (svc / "custom.env").write_text("API_TOKEN=secret-a\n", encoding="utf-8")
        _dotenvx(["encrypt", "-f", "custom.env"], svc)
        (svc / ".env.keys").unlink()
        with (svc / "custom.env").open("a", encoding="utf-8") as handle:
            handle.write("NEW_TOKEN=plain-new\n")
        (svc / ".env.keys").write_text(
            f"DOTENV_PRIVATE_KEY_PRODUCTION={_other_key()}\n", encoding="utf-8"
        )

    def _snapshot(self, svc: Path) -> tuple[bytes, bytes]:
        before = ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes())
        assert b"DOTENV_PUBLIC_KEY_CUSTOMDEVELOPMENT" in before[0]
        assert b"# custom.env" in before[0]
        return before

    @pytest.mark.parametrize(
        ("args", "answers"), [(["--force"], None), ([], "y\n")], ids=["force", "interactive"]
    )
    def test_refused_encryption_leaves_both_files_as_they_were(
        self,
        args: list[str],
        answers: str | None,
        tmp_path: Path,
        integration_env: dict[str, str],
        envdrift_cmd: list[str],
    ) -> None:
        svc = self._project(tmp_path / "project")
        self._encrypted_with_another_key(svc)
        before = self._snapshot(svc)

        result = _lock(
            envdrift_cmd, args, tmp_path / "project", _child_env(integration_env), answers
        )

        out = _norm(result)
        assert result.returncode == 1, out
        assert "encrypted with another public key" in out
        assert "Nothing was changed." in out
        assert ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes()) == before

    def test_declined_file_keeps_its_header(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        svc = self._project(tmp_path / "project")
        self._encrypted_with_another_key(svc)
        before = self._snapshot(svc)

        result = _lock(envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), "n\n")

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"{native_path('svc/custom.env')} - skipped (user declined)" in out
        assert ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes()) == before

    def test_declined_file_decrypted_for_editing_keeps_both_key_names(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """Declining also renamed the private key in .env.keys, the user's own file."""
        svc = self._project(tmp_path / "project")
        (svc / "custom.env").write_text("API_TOKEN=secret-a\n", encoding="utf-8")
        _dotenvx(["encrypt", "-f", "custom.env"], svc)
        _dotenvx(["decrypt", "-f", "custom.env"], svc)
        before = self._snapshot(svc)
        assert b"DOTENV_PRIVATE_KEY_CUSTOMDEVELOPMENT=" in before[1]

        result = _lock(envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), "n\n")

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"{native_path('svc/custom.env')} - skipped (user declined)" in out
        assert ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes()) == before

    def test_undone_re_label_leaves_both_files_as_they_were(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """Key A held as STAGING, plus a copied header line of a key that is not held."""
        svc = self._project(tmp_path / "project")
        (svc / "custom.env").write_text("API_TOKEN=secret-a\n", encoding="utf-8")
        _dotenvx(["encrypt", "-f", "custom.env"], svc)
        key_a = EnvKeysFile(svc / ".env.keys").read_key("DOTENV_PRIVATE_KEY_CUSTOMDEVELOPMENT")
        assert key_a
        text = (svc / "custom.env").read_text(encoding="utf-8")
        copied = f'DOTENV_PUBLIC_KEY_PRODUCTION="{public_key_for(_other_key())}"\n'
        (svc / "custom.env").write_text(
            text.replace("API_TOKEN=", copied + "API_TOKEN=", 1), encoding="utf-8"
        )
        (svc / ".env.keys").write_text(f"DOTENV_PRIVATE_KEY_STAGING={key_a}\n", encoding="utf-8")
        before = self._snapshot(svc)

        result = _lock(envdrift_cmd, ["--force"], tmp_path / "project", _child_env(integration_env))

        out = _norm(result)
        assert result.returncode == 1, out
        assert "cannot re-label its key" in out
        assert "nothing was changed" in out
        assert ((svc / "custom.env").read_bytes(), (svc / ".env.keys").read_bytes()) == before

    def test_encrypted_file_still_gets_the_canonical_names(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """When lock finishes the file, the rename stays, as before."""
        svc = self._project(tmp_path / "project")
        (svc / "custom.env").write_text("API_TOKEN=secret-a\n", encoding="utf-8")
        _dotenvx(["encrypt", "-f", "custom.env"], svc)
        _dotenvx(["decrypt", "-f", "custom.env"], svc)

        result = _lock(envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), "y\n")

        out = _norm(result)
        assert result.returncode == 0, out
        env_text = (svc / "custom.env").read_text(encoding="utf-8")
        keys_text = (svc / ".env.keys").read_text(encoding="utf-8")
        assert "encrypted:" in env_text
        assert "DOTENV_PUBLIC_KEY_PRODUCTION=" in env_text
        assert "DOTENV_PUBLIC_KEY_CUSTOMDEVELOPMENT" not in env_text
        assert "DOTENV_PRIVATE_KEY_PRODUCTION=" in keys_text
        assert "DOTENV_PRIVATE_KEY_CUSTOMDEVELOPMENT" not in keys_text


PLAIN_ENV_CONFIG = (
    CONFIG
    + """
[[vault.sync.mappings]]
secret_name = "svc-key"
folder_path = "svc"
"""
)


class TestPlainEnvHeaderPutBack:
    """#1026 for a plain ``.env``, whose key lock renames for its environment (#1015).

    dotenvx names a plain ``.env`` file's keys ``DOTENV_PUBLIC_KEY`` and
    ``DOTENV_PRIVATE_KEY``; lock renames both to the mapping environment's names before it
    decides, so a file it does not finish must get dotenvx's names back.
    """

    def _project(self, root: Path) -> Path:
        root.mkdir(parents=True)
        (root / "envdrift.toml").write_text(PLAIN_ENV_CONFIG, encoding="utf-8")
        svc = root / "svc"
        svc.mkdir()
        (svc / ".env").write_text("API_TOKEN=secret-a\n", encoding="utf-8")
        _dotenvx(["encrypt", "-f", ".env"], svc)
        _dotenvx(["decrypt", "-f", ".env"], svc)
        return svc

    def test_declined_file_keeps_both_key_names(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        svc = self._project(tmp_path / "project")
        before = ((svc / ".env").read_bytes(), (svc / ".env.keys").read_bytes())
        assert b"DOTENV_PUBLIC_KEY=" in before[0]
        assert b"DOTENV_PRIVATE_KEY=" in before[1]

        result = _lock(envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), "n\n")

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"{native_path('svc/.env')} - skipped (user declined)" in out
        assert ((svc / ".env").read_bytes(), (svc / ".env.keys").read_bytes()) == before

    def test_encrypted_file_gets_the_environment_names(
        self, tmp_path: Path, integration_env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """When lock finishes the file, the rename stays (#1015)."""
        svc = self._project(tmp_path / "project")

        result = _lock(envdrift_cmd, [], tmp_path / "project", _child_env(integration_env), "y\n")

        out = _norm(result)
        assert result.returncode == 0, out
        env_text = (svc / ".env").read_text(encoding="utf-8")
        keys_text = (svc / ".env.keys").read_text(encoding="utf-8")
        assert "encrypted:" in env_text
        assert "DOTENV_PUBLIC_KEY_PRODUCTION=" in env_text
        assert "DOTENV_PUBLIC_KEY=" not in env_text
        assert "DOTENV_PRIVATE_KEY_PRODUCTION=" in keys_text
        assert "DOTENV_PRIVATE_KEY=" not in keys_text


PARTIAL_CONFIG = """
[partial_encryption]
enabled = true

[[partial_encryption.environments]]
name = "production"
clear_file = "partial/.env.production.clear"
secret_file = "partial/.env.production.secret"
combined_file = "partial/.env.production"
"""


def _git(repo: Path, env: dict[str, str], *args: str) -> str:
    """Run the real git in ``repo``, failing the test when it fails."""
    result = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        + list(args),
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
class TestKeysFileStaysUnstaged:
    """#1091: lock never leaves the keys file it writes or uses for `git add -A` to stage.

    dotenvx writes a new private key to ``svc/.env.keys`` when the folder holds none.
    lock said the files were ready to commit, with no ``.gitignore`` at all, and the next
    ``git add -A`` staged the key.
    """

    @pytest.fixture
    def env(self, integration_env: dict[str, str]) -> dict[str, str]:
        return {**_child_env(integration_env), "COLUMNS": "1000"}  # no command folded

    @pytest.fixture
    def repo(self, tmp_path: Path, env: dict[str, str]) -> Path:
        root = tmp_path / "project"
        _project(root, ["svc"])
        _git(root, env, "init", "-q")
        return root

    @pytest.mark.parametrize(
        ("args", "answers"), [(["--force"], None), ([], "y\n")], ids=["force", "interactive"]
    )
    def test_the_keys_file_lock_writes_is_gitignored(
        self,
        args: list[str],
        answers: str | None,
        repo: Path,
        env: dict[str, str],
        envdrift_cmd: list[str],
    ) -> None:
        result = _lock(envdrift_cmd, args, repo, env, answers)

        out = _norm(result)
        assert result.returncode == 0, out
        assert "ready to commit" in out
        assert (repo / "svc" / ".env.keys").is_file()
        assert "svc/.env.keys" not in _git(repo, env, "add", "-A", "--dry-run")
        _git(repo, env, "check-ignore", "-q", "svc/.env.keys")

    def test_a_custom_keys_filename_is_gitignored(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """lock writes ``[vault.sync] env_keys_filename``, not always ``.env.keys``."""
        config = repo / "envdrift.toml"
        config.write_text(
            CONFIG
            + '\n[vault.sync]\nenv_keys_filename = ".secrets.keys"\n'
            + MAPPING.format(secret="svc-key", folder="svc"),
            encoding="utf-8",
        )

        result = _lock(envdrift_cmd, ["--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 0, out
        assert (repo / "svc" / ".secrets.keys").is_file()
        assert not (repo / "svc" / ".env.keys").exists()
        assert "svc/.secrets.keys" not in _git(repo, env, "add", "-A", "--dry-run")

    def test_a_tracked_keys_file_fails_closed(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """The key is in the history: lock names the file and how to untrack it."""
        keys_file = repo / "svc" / ".env.keys"
        keys_file.write_text(f"DOTENV_PRIVATE_KEY_PRODUCTION={_other_key()}\n", encoding="utf-8")
        _git(repo, env, "add", "svc/.env.keys")
        _git(repo, env, "commit", "-q", "-m", "keys")

        result = _lock(envdrift_cmd, ["--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"git tracks {native_path('svc/.env.keys')}, which holds the private key" in out
        assert "ready to commit" not in out
        assert "Lock complete" not in out
        untrack = re.search(
            r"Run `(git -C svc --literal-pathspecs rm --cached -- [^`]+)`, commit that", out
        )
        assert untrack, out
        untracked = run_printed(untrack.group(1), repo, env)
        assert untracked.returncode == 0, untracked.stdout + untracked.stderr
        assert "svc/.env.keys" not in _git(repo, env, "add", "-A", "--dry-run")

    def test_the_untrack_advice_untracks_only_the_keys_file_it_names(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """#1123: a keys file named like a pattern took another tracked file with it.

        A git newer than 2.43 read ``git rm --cached -- '[x].keys'`` as a pattern that also
        matched ``x.keys``. git reads the name literally now.
        """
        (repo / "envdrift.toml").write_text(
            CONFIG
            + '\n[vault.sync]\nenv_keys_filename = "[x].keys"\n'
            + MAPPING.format(secret="svc-key", folder="svc"),
            encoding="utf-8",
        )
        keys = f"DOTENV_PRIVATE_KEY_PRODUCTION={_other_key()}\n"
        (repo / "svc" / "[x].keys").write_text(keys, encoding="utf-8")
        (repo / "svc" / "x.keys").write_text("# another file the name fits\n", encoding="utf-8")
        _git(repo, env, "add", "-A")
        _git(repo, env, "commit", "-q", "-m", "keys")

        result = _lock(envdrift_cmd, ["--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 1, out
        assert f"git tracks {native_path('svc/[x].keys')}, which holds the private key" in out
        untrack = re.search(
            r"Run `(git -C svc --literal-pathspecs rm --cached -- [^`]+)`, commit that", out
        )
        assert untrack, out
        untracked = run_printed(untrack.group(1), repo, env)
        assert untracked.returncode == 0, untracked.stdout + untracked.stderr
        assert _git(repo, env, "ls-files", "svc").splitlines() == [
            "svc/.env.production",
            "svc/x.keys",
        ]

    def test_a_re_included_keys_file_fails_closed(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """A deeper ``!.env.keys`` beats the entry lock writes at the root."""
        (repo / "svc" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

        result = _lock(envdrift_cmd, ["--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 1, out
        assert (
            f"git does not ignore {native_path('svc/.env.keys')}, which holds the private key: "
            "a rule in your git ignore files re-includes it"
        ) in out
        assert "ready to commit" not in out
        assert "svc/.env.keys" in _git(repo, env, "add", "-A", "--dry-run")

    def _partial_environment(self, repo: Path, name: str = "partial") -> Path:
        """A partial-encryption environment in the folder ``name``, which holds no key."""
        config = repo / "envdrift.toml"
        config.write_text(
            config.read_text(encoding="utf-8") + PARTIAL_CONFIG.replace('"partial/', f'"{name}/'),
            encoding="utf-8",
        )
        folder = repo / name
        folder.mkdir()
        (folder / ".env.production.clear").write_text("PUBLIC_URL=x\n", encoding="utf-8")
        (folder / ".env.production.secret").write_text("DB_PASSWORD=plain\n", encoding="utf-8")
        return folder

    @pytest.mark.parametrize(
        ("args", "answers"),
        [(["--all", "--force"], None), (["--all"], "y\n")],
        ids=["force", "interactive"],
    )
    def test_the_keys_file_lock_all_writes_for_a_secret_file_is_gitignored(
        self,
        args: list[str],
        answers: str | None,
        repo: Path,
        env: dict[str, str],
        envdrift_cmd: list[str],
    ) -> None:
        """``--all`` encrypts a ``.secret`` file after the mappings, writing a key beside it."""
        folder = self._partial_environment(repo)

        result = _lock(envdrift_cmd, args, repo, env, answers)

        out = _norm(result)
        assert result.returncode == 0, out
        assert f"{native_path('partial/.env.production.secret')} - encrypted" in out
        assert "ready to commit" in out
        assert (folder / ".env.keys").is_file()
        assert "partial/.env.keys" not in _git(repo, env, "add", "-A", "--dry-run")
        _git(repo, env, "check-ignore", "-q", "partial/.env.keys")

    def test_a_re_included_keys_file_of_a_secret_file_fails_closed(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        folder = self._partial_environment(repo)
        (folder / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

        result = _lock(envdrift_cmd, ["--all", "--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 1, out
        assert (
            f"git does not ignore {native_path('partial/.env.keys')}, which holds the private key: "
            "a rule in your git ignore files re-includes it"
        ) in out
        assert "ready to commit" not in out
        assert "partial/.env.keys" in _git(repo, env, "add", "-A", "--dry-run")

    def test_the_keys_file_of_a_secret_file_in_a_folder_with_a_leading_space_is_gitignored(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """The key is beside ``secret_file`` as written, in `` partial``. lock stripped the
        path, made git ignore ``partial/.env.keys``, a file that is not there, and said the
        files were ready to commit while `git add -A` staged the key."""
        folder = self._partial_environment(repo, " partial")
        # The real dotenvx encrypts it from its folder and writes the key beside it.
        subprocess.run(
            ["dotenvx", "encrypt", "-f", ".env.production.secret", "-fk", ".env.keys"],
            cwd=folder,
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )

        result = _lock(envdrift_cmd, ["--all", "--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 0, out
        assert "skipped (already encrypted)" in out
        assert "ready to commit" in out
        assert "DOTENV_PRIVATE_KEY_PRODUCTION_SECRET=" in (folder / ".env.keys").read_text(
            encoding="utf-8"
        )
        assert " partial/.env.keys" not in _git(repo, env, "add", "-A", "--dry-run")
        _git(repo, env, "check-ignore", "-q", " partial/.env.keys")

    def test_a_symlinked_keys_file_is_gitignored_as_the_link(
        self, repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """`git add -A` stages the link itself: its target outside the repository got the
        only check, so lock said the files were ready to commit and the link was staged."""
        if sys.platform == "win32":
            pytest.skip("making a symlink needs privileges on Windows")
        shared = repo.parent / "shared"
        shared.mkdir()
        (shared / "svc.keys").write_bytes(b"")
        link = repo / "svc" / ".env.keys"
        try:
            link.symlink_to(Path("..") / ".." / "shared" / "svc.keys")
        except (OSError, NotImplementedError):
            pytest.skip("symlinks are not permitted here")

        result = _lock(envdrift_cmd, ["--force"], repo, env)

        out = _norm(result)
        assert result.returncode == 0, out
        assert "ready to commit" in out
        assert link.is_symlink(), "the link was replaced by a regular file"
        assert "DOTENV_PRIVATE_KEY_PRODUCTION=" in (shared / "svc.keys").read_text(encoding="utf-8")
        assert "svc/.env.keys" not in _git(repo, env, "add", "-A", "--dry-run")
        _git(repo, env, "check-ignore", "-q", "svc/.env.keys")

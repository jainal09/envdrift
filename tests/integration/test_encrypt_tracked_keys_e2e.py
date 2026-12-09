"""``encrypt`` does not leave a private key that git would stage without a word (#1057).

After an encryption, envdrift adds ``.env.keys`` to ``.gitignore``. That entry has no
effect on a file git already tracks, nor on one that a later ``!`` rule re-includes.
When ``.env.keys`` had been committed, encrypt wrote the new private key into it, said
``[OK]`` with exit 0, and ``git add .`` or ``git commit -a`` staged the key. Now it exits
1 and names the file, with the ``git rm --cached`` that untracks it.

The tests run the real ``envdrift`` CLI, the real dotenvx binary and real git.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from tests.helpers import native_path, run_printed

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed"),
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
]


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)


def _flat(result: subprocess.CompletedProcess[str]) -> str:
    return " ".join((result.stdout + result.stderr).split())


def _git(repo: Path, env: dict[str, str], *args: str) -> str:
    result = _run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        + list(args),
        repo,
        env,
    )
    assert result.returncode == 0, _flat(result)
    return result.stdout


@pytest.fixture
def env(integration_env: dict[str, str]) -> dict[str, str]:
    return {**integration_env, "COLUMNS": "1000"}  # no command is folded mid-word


def test_encrypt_fails_closed_on_a_tracked_keys_file(
    git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """The issue's case: the advice it prints untracks the key, and git then ignores it."""
    (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")
    (git_repo / ".env.keys").write_text("DOTENV_PRIVATE_KEY_T=" + "old\n", encoding="utf-8")
    _git(git_repo, env, "add", ".env.keys")
    _git(git_repo, env, "commit", "-q", "-m", "keys")

    result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    assert "git tracks .env.keys, which holds the private key" in out, out
    assert "encrypted:" in (git_repo / "t.env").read_text(encoding="utf-8")
    untrack = re.search(r"Run `(git --literal-pathspecs rm --cached -- [^`]+)`, commit that", out)
    assert untrack, out
    untracked = run_printed(untrack.group(1), git_repo, env)
    assert untracked.returncode == 0, _flat(untracked)
    assert ".env.keys" not in _git(git_repo, env, "add", "--dry-run", "-A")
    ignored = _run(["git", "check-ignore", "-q", ".env.keys"], git_repo, env)
    assert ignored.returncode == 0, _flat(ignored)


def test_encrypt_fails_closed_when_a_rule_re_includes_the_keys_file(
    git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    """A deeper ``!.env.keys`` beats the entry envdrift writes at the root."""
    (git_repo / "config").mkdir()
    (git_repo / "config" / ".env.production").write_text(
        "API_KEY=" + "abc-" + "123\n", encoding="utf-8"
    )
    (git_repo / "config" / ".gitignore").write_text("!.env.keys\n", encoding="utf-8")

    result = _run([*envdrift_cmd, "encrypt", "config/.env.production"], git_repo, env)

    out = _flat(result)
    assert result.returncode == 1, out
    assert (
        f"git does not ignore {native_path('config/.env.keys')}, which holds the private key: "
        "a rule in your git ignore files re-includes it" in out
    ), out
    assert "config/.env.keys" in _git(git_repo, env, "add", "--dry-run", "-A")


def test_encrypt_still_succeeds_when_git_ignores_the_new_keys_file(
    git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
) -> None:
    (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")

    result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

    assert result.returncode == 0, _flat(result)
    assert ".env.keys" not in _git(git_repo, env, "add", "--dry-run", "-A")


def _symlink(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("making a symlink needs privileges on Windows")
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")


class TestSymlinkedKeysFile:
    """`git add .` stages a symlinked ``.env.keys`` as the link, and its target where that is.

    Only the target was gitignored and checked. A link to a keys file outside the
    repository got no entry at all, encrypt exited 0, and `git add .` staged the link. In
    a clone without that file the link is broken, and dotenvx writes the next private key
    in its place, a tracked path that `git commit -a` commits.
    """

    def test_the_link_to_a_keys_file_outside_the_repository_is_not_staged(
        self,
        git_repo: Path,
        env: dict[str, str],
        envdrift_cmd: list[str],
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        shared = tmp_path_factory.mktemp("shared")
        (shared / ".env.keys").write_bytes(b"")
        _symlink(git_repo / ".env.keys", shared / ".env.keys")
        (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")

        result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

        assert result.returncode == 0, _flat(result)
        assert (git_repo / ".env.keys").is_symlink()
        keys = (shared / ".env.keys").read_text(encoding="utf-8")
        assert re.search(r"^DOTENV_PRIVATE_KEY_\w+=\w", keys, re.MULTILINE), keys
        assert ".env.keys" not in _git(git_repo, env, "add", "--dry-run", "-A")

    def test_a_tracked_target_is_named_and_the_advice_untracks_it(
        self, git_repo: Path, env: dict[str, str], envdrift_cmd: list[str]
    ) -> None:
        """The error named the link: its `git rm --cached -- .env.keys` matched no file."""
        (git_repo / "keys").mkdir()
        (git_repo / "keys" / ".env.keys").write_text(
            "DOTENV_PRIVATE_KEY_T=" + "old\n", encoding="utf-8"
        )
        _git(git_repo, env, "add", "keys/.env.keys")
        _git(git_repo, env, "commit", "-q", "-m", "keys")
        _symlink(git_repo / ".env.keys", Path("keys") / ".env.keys")
        (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")

        result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

        out = _flat(result)
        assert result.returncode == 1, out
        assert (
            "git tracks keys/.env.keys, which holds the private key (.env.keys leads to it "
            "through a symlink)" in out
        ), out
        untrack = re.search(
            r"Run `(git -C keys --literal-pathspecs rm --cached -- [^`]+)`, commit that", out
        )
        assert untrack, out
        untracked = run_printed(untrack.group(1), git_repo, env)
        assert untracked.returncode == 0, _flat(untracked)
        staged = _git(git_repo, env, "add", "--dry-run", "-A")
        assert ".env.keys" not in staged.replace(".gitignore", ""), staged

    def test_a_tracked_link_fails_closed_and_the_advice_untracks_it(
        self,
        git_repo: Path,
        env: dict[str, str],
        envdrift_cmd: list[str],
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        shared = tmp_path_factory.mktemp("shared")
        (shared / ".env.keys").write_bytes(b"")
        _symlink(git_repo / ".env.keys", shared / ".env.keys")
        _git(git_repo, env, "add", ".env.keys")
        _git(git_repo, env, "commit", "-q", "-m", "link")
        (git_repo / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")

        result = _run([*envdrift_cmd, "encrypt", "t.env"], git_repo, env)

        out = _flat(result)
        assert result.returncode == 1, out
        assert "git tracks .env.keys, a symlink to the private-key file" in out, out
        assert "encrypted:" in (git_repo / "t.env").read_text(encoding="utf-8")
        untrack = re.search(
            r"Run `(git --literal-pathspecs rm --cached -- [^`]+)` and commit that", out
        )
        assert untrack, out
        untracked = run_printed(untrack.group(1), git_repo, env)
        assert untracked.returncode == 0, _flat(untracked)
        assert ".env.keys" not in _git(git_repo, env, "add", "--dry-run", "-A")
        assert (git_repo / ".env.keys").is_symlink()


class TestKeysFileInASubmodule:
    """A keys file, or a link to one, that a submodule tracks is untracked in the submodule.

    git is asked in the submodule's repository whether it tracks the file. The
    `git rm --cached` the error gave ran in the superproject, where git refused it: the
    path is in a submodule, so the advice left the key tracked.
    """

    @pytest.fixture
    def upstream(self, tmp_path_factory: pytest.TempPathFactory, env: dict[str, str]) -> Path:
        upstream = tmp_path_factory.mktemp("upstream")
        _git(upstream, env, "init", "-q")
        return upstream

    def _add_submodule(self, git_repo: Path, env: dict[str, str], upstream: Path) -> Path:
        """``upstream`` as the submodule ``services/api`` of ``git_repo``, with a file to encrypt."""
        allow_local = ("-c", "protocol.file.allow=always")  # git refuses a local one otherwise
        _git(git_repo, env, *allow_local, "submodule", "add", "-q", str(upstream), "services/api")
        _git(git_repo, env, "commit", "-q", "-m", "submodule")
        submodule = git_repo / "services" / "api"
        (submodule / "t.env").write_text("API_KEY=" + "abc-" + "123\n", encoding="utf-8")
        return submodule

    def test_a_tracked_keys_file_is_untracked_in_the_submodule(
        self, git_repo: Path, env: dict[str, str], envdrift_cmd: list[str], upstream: Path
    ) -> None:
        (upstream / ".env.keys").write_text("DOTENV_PRIVATE_KEY_T=" + "old\n", encoding="utf-8")
        _git(upstream, env, "add", ".env.keys")
        _git(upstream, env, "commit", "-q", "-m", "keys")
        submodule = self._add_submodule(git_repo, env, upstream)

        result = _run([*envdrift_cmd, "encrypt", "services/api/t.env"], git_repo, env)

        out = _flat(result)
        assert result.returncode == 1, out
        keys = native_path("services/api/.env.keys")
        assert f"git tracks {keys}, which holds the private key" in out, out
        assert "encrypted:" in (submodule / "t.env").read_text(encoding="utf-8")
        untrack = re.search(r"Run `(git [^`]*rm --cached -- [^`]+)`, commit that", out)
        assert untrack, out
        untracked = run_printed(untrack.group(1), git_repo, env)
        assert untracked.returncode == 0, _flat(untracked)
        assert ".env.keys" not in _git(submodule, env, "ls-files")
        assert ".env.keys" not in _git(submodule, env, "add", "--dry-run", "-A")

    def test_a_tracked_link_is_untracked_in_the_submodule(
        self,
        git_repo: Path,
        env: dict[str, str],
        envdrift_cmd: list[str],
        upstream: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        """The command names the link, where git tracks it, not the file it points to."""
        shared = tmp_path_factory.mktemp("shared")
        (shared / ".env.keys").write_bytes(b"")
        _symlink(upstream / ".env.keys", shared / ".env.keys")
        _git(upstream, env, "add", ".env.keys")
        _git(upstream, env, "commit", "-q", "-m", "link")
        submodule = self._add_submodule(git_repo, env, upstream)

        result = _run([*envdrift_cmd, "encrypt", "services/api/t.env"], git_repo, env)

        out = _flat(result)
        assert result.returncode == 1, out
        link = native_path("services/api/.env.keys")
        assert f"git tracks {link}, a symlink to the private-key file" in out, out
        untrack = re.search(r"Run `(git [^`]*rm --cached -- [^`]+)` and commit that", out)
        assert untrack, out
        untracked = run_printed(untrack.group(1), git_repo, env)
        assert untracked.returncode == 0, _flat(untracked)
        assert ".env.keys" not in _git(submodule, env, "ls-files")
        assert ".env.keys" not in _git(submodule, env, "add", "--dry-run", "-A")
        assert (submodule / ".env.keys").is_symlink()

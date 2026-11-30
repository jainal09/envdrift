"""Tests for envdrift.integrations.hook_check."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from envdrift.config import EnvdriftConfig, GitHookCheckConfig
from envdrift.integrations import hook_check
from envdrift.integrations.hook_check import (
    check_direct_hooks,
    check_git_hook_setup,
    check_precommit_hooks,
    ensure_git_hook_setup,
    install_direct_hooks,
    normalize_hook_method,
    resolve_git_hooks_path,
    resolve_precommit_config_path,
)


def _write_hook(path: Path, content: str) -> None:
    path.write_text(content)
    path.chmod(0o700)


# The pre-commit block of an envdrift before #296: between the begin and end lines of the
# one envdrift writes now, but without its guard step. The hooks it wrote still hold it.
_OLDER_PRE_COMMIT_LINES = [
    "# >>> envdrift hook: pre-commit",
    "if ! command -v envdrift >/dev/null 2>&1; then",
    '  echo "envdrift not found; aborting commit" >&2',
    "  exit 1",
    "fi",
    "staged_files=$(git diff --cached --name-only --diff-filter=ACM)",
    'key_files=$(printf "%s\\n" "$staged_files" | grep -E "(^|/)\\.env\\.keys(\\.|$)" || true)',
    'env_files=$(printf "%s\\n" "$staged_files" | grep -E "(^|/)\\.env(\\.|$)" || true)',
    'if [ -n "$key_files" ]; then',
    '  echo "envdrift: refusing to commit .env.keys files" >&2',
    "  exit 1",
    "fi",
    'if [ -n "$env_files" ]; then',
    "  failed=0",
    "  for f in $env_files; do",
    '    envdrift encrypt --check "$f" || failed=1',
    "  done",
    "  if [ $failed -ne 0 ]; then",
    '    echo "envdrift: encryption check failed" >&2',
    "    exit 1",
    "  fi",
    "fi",
    "# <<< envdrift hook: pre-commit",
]
_LINES = hook_check._PRE_COMMIT_HOOK_LINES
# envdrift's begin and end lines around other lines than its checks (cubic, PR #1107).
_NOT_ENVDRIFTS_BLOCKS = {
    "emptied": [_LINES[0], _LINES[-1]],
    "exit-0": [_LINES[0], "exit 0", _LINES[-1]],
    "cut-short": [*_LINES[:5], _LINES[-1]],
    "older-envdrift": _OLDER_PRE_COMMIT_LINES,
}


class TestResolvePrecommitConfigPath:
    """Tests for resolve_precommit_config_path."""

    def test_relative_path_resolves_from_config(self, tmp_path: Path):
        config_path = tmp_path / "envdrift.toml"
        target = resolve_precommit_config_path(config_path, ".pre-commit-config.yaml")
        assert target == (tmp_path / ".pre-commit-config.yaml").resolve()

    def test_missing_precommit_config_returns_none(self, tmp_path: Path):
        config_path = tmp_path / "envdrift.toml"

        assert resolve_precommit_config_path(config_path, None) is None


class TestInjectHookBlock:
    """Tests for hook block insertion."""

    def test_noop_when_the_block_is_current(self):
        content = "#!/bin/sh\n" + hook_check._format_hook_block(_LINES) + "exec true\n"
        new_content, updated = hook_check._inject_hook_block(content, _LINES)

        assert new_content == content
        assert updated is False

    @pytest.mark.parametrize("name", list(_NOT_ENVDRIFTS_BLOCKS))
    def test_replaces_a_block_that_is_not_the_one_envdrift_writes(self, name: str):
        """Its begin and end lines counted as installed and were kept, running no checks."""
        old = "\n".join(_NOT_ENVDRIFTS_BLOCKS[name]) + "\n"
        content = "#!/bin/sh\n# the user's hook\n\n" + old + 'exec true "$@"\n'

        new_content, updated = hook_check._inject_hook_block(content, _LINES)

        assert updated is True
        block = hook_check._format_hook_block(_LINES)
        assert new_content == "#!/bin/sh\n# the user's hook\n\n" + block + 'exec true "$@"\n'

    def test_replaces_a_block_whose_lines_sh_reads_as_one(self):
        """sh breaks lines at ``\\n`` only: joined by form feeds, the block is one comment."""
        content = "#!/bin/sh\n" + "\x0c".join(_LINES) + "\nexec true\n"

        new_content, updated = hook_check._inject_hook_block(content, _LINES)

        assert updated is True
        assert new_content == "#!/bin/sh\n" + hook_check._format_hook_block(_LINES) + "exec true\n"

    def test_puts_the_checks_in_place_of_an_older_block_it_moves_up(self):
        old = hook_check._format_hook_block(_OLDER_PRE_COMMIT_LINES)
        content = '#!/bin/sh\nexec true "$@"\n' + old

        new_content, updated = hook_check._inject_hook_block(content, _LINES)

        assert updated is True
        block = hook_check._format_hook_block(_LINES)
        assert new_content == "#!/bin/sh\n" + block + 'exec true "$@"\n'

    def test_inserts_before_exit_zero(self):
        content = "#!/bin/sh\n\necho ok\nexit 0\n"
        new_content, updated = hook_check._inject_hook_block(
            content, hook_check._PRE_COMMIT_HOOK_LINES
        )

        assert updated is True
        assert "# >>> envdrift hook: pre-commit" in new_content
        assert new_content.index("# >>> envdrift hook: pre-commit") < new_content.index("exit 0")

    def test_inserts_into_empty_content(self):
        new_content, updated = hook_check._inject_hook_block("", hook_check._PRE_COMMIT_HOOK_LINES)

        assert updated is True
        assert new_content.startswith("# >>> envdrift hook: pre-commit")

    def test_keeps_a_last_line_without_newline(self):
        content = "#!/bin/sh\n\necho ok"
        new_content, updated = hook_check._inject_hook_block(
            content, hook_check._PRE_COMMIT_HOOK_LINES
        )

        assert updated is True
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        assert new_content == "#!/bin/sh\n" + block + "\necho ok"

    def test_goes_before_a_final_exec(self):
        """Appended after an ``exec``, the block never ran, yet counted as installed (#940)."""
        content = '#!/usr/bin/env bash\nexec true "$@"\n'
        new_content, updated = hook_check._inject_hook_block(
            content, hook_check._PRE_COMMIT_HOOK_LINES
        )

        assert updated is True
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        assert new_content == "#!/usr/bin/env bash\n" + block + 'exec true "$@"\n'

    def test_moves_a_block_an_older_envdrift_appended(self):
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        content = '#!/bin/sh\nexec true "$@"\n' + block

        new_content, updated = hook_check._inject_hook_block(
            content, hook_check._PRE_COMMIT_HOOK_LINES
        )

        assert updated is True
        assert new_content == "#!/bin/sh\n" + block + 'exec true "$@"\n'

    def test_a_block_after_comments_already_runs_first(self):
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        content = "#!/bin/sh\n# a hook\n\n" + block + "exec true\n"

        assert hook_check._inject_hook_block(content, hook_check._PRE_COMMIT_HOOK_LINES) == (
            content,
            False,
        )

    def test_a_shebang_without_newline_gets_one(self):
        new_content, _ = hook_check._inject_hook_block(
            "#!/bin/sh", hook_check._PRE_COMMIT_HOOK_LINES
        )

        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        assert new_content == "#!/bin/sh\n" + block

    @pytest.mark.parametrize(
        "first_line",
        ["#!/usr/bin/env python3", "#!/usr/bin/node", "#!/usr/bin/env -S perl -w"],
    )
    def test_refuses_a_hook_that_is_not_a_shell_script(self, first_line: str):
        """A shell block in a Python hook is a SyntaxError that refuses every commit."""
        with pytest.raises(hook_check.HookScriptError, match="not a shell"):
            hook_check._inject_hook_block(
                f"{first_line}\nprint(1)\n", hook_check._PRE_COMMIT_HOOK_LINES
            )

    @pytest.mark.parametrize(
        "first_line", ["#!/usr/bin/env -Spython3", "#!/usr/bin/env --split-string=python3"]
    )
    def test_finds_the_program_in_the_value_of_envs_s_option(self, first_line: str):
        """Attached to env's ``-S``, python3 went for an option of env's, and the hook for a
        shell script: the Python hook got the shell lines (CodeRabbit, PR #1107)."""
        with pytest.raises(hook_check.HookScriptError, match="it runs with python3, not a shell"):
            hook_check._inject_hook_block(f"{first_line}\nprint(1)\n", _LINES)

    @pytest.mark.parametrize(
        "first_line",
        [
            "#!/usr/bin/env -S -u bash python3",
            "#!/usr/bin/env -u bash python3",
            "#!/usr/bin/env -ubash python3",
            "#!/usr/bin/env --unset bash python3",
            "#!/usr/bin/env -iu bash python3",
            "#!/usr/bin/env -C bash python3",
            "#!/usr/bin/env -- python3",
        ],
    )
    def test_takes_the_value_of_an_env_option_for_no_program(self, first_line: str):
        """GNU env runs python3 for each of these: ``bash`` is the value of ``-u`` (the
        variable it unsets) or ``-C`` (the folder it runs in). It was taken for the program,
        so set-up wrote its shell block into a Python hook (CodeRabbit, PR #1107)."""
        with pytest.raises(hook_check.HookScriptError, match="it runs with python3, not a shell"):
            hook_check._inject_hook_block(f"{first_line}\nprint(1)\n", _LINES)

    @pytest.mark.parametrize("first_line", ["#!/usr/bin/env -x bash", "#!/usr/bin/env --help"])
    def test_refuses_a_hook_whose_env_option_envdrift_cannot_read(self, first_line: str):
        """An option envdrift does not know may take a value, which would be taken for the
        program, so such a hook is not taken for a shell script."""
        with pytest.raises(hook_check.HookScriptError, match="it runs with env, not a shell"):
            hook_check._inject_hook_block(f"{first_line}\necho ok\n", _LINES)

    @pytest.mark.parametrize(
        "first_line",
        [
            '#!/usr/bin/env -S -u "foo bash bar" python3',
            "#!/usr/bin/env -S -u 'foo bash bar' python3",
            '#!/usr/bin/env --split-string=-u "foo bash bar" python3',
            '#!/usr/bin/env -S bash "-n"',
            "#!/usr/bin/env -S bash ${BASH_OPTIONS}",
            "#!/usr/bin/env -S -u foo\\_python3 bash",
            "#!/usr/bin/env -S -u #x bash",
        ],
    )
    def test_refuses_a_hook_whose_env_split_string_envdrift_cannot_read(self, first_line: str):
        """env reads quotes, backslash escapes, ``${NAME}`` and ``#`` comments in its ``-S``
        string, which on Linux is the rest of the #! line. GNU env runs python3 for ``-S -u
        "foo bash bar" python3``: it unsets a variable named ``foo bash bar``. envdrift split
        the string at its spaces, took bash for the program, and wrote its shell block into a
        Python hook (CodeRabbit, PR #1107). For ``-S -u #x bash`` env unsets a variable named
        after the hook's path and runs nothing, exit 0. envdrift does not read env's quoting,
        so it refuses such a hook."""
        with pytest.raises(hook_check.HookScriptError, match="it runs with env, not a shell"):
            hook_check._inject_hook_block(f"{first_line}\nprint(1)\n", _LINES)

    @pytest.mark.parametrize(
        "first_line", ["#!/usr/bin/env", "#!/usr/bin/env -i", "#!/usr/bin/env -S"]
    )
    def test_refuses_a_hook_whose_env_names_no_program(self, first_line: str):
        """Such an env runs the hook itself again, forever: no shell runs it."""
        with pytest.raises(hook_check.HookScriptError, match="it runs with env, not a shell"):
            hook_check._inject_hook_block(f"{first_line}\necho ok\n", _LINES)

    @pytest.mark.parametrize(
        ("first_line", "command"),
        [
            ("#!/bin/sh -n", "sh -n"),
            ("#!/bin/bash -ne", "bash -n"),
            ("#!/bin/sh -en", "sh -n"),
            ("#!/usr/bin/env -S bash -x -n", "bash -n"),
            ("#!/usr/bin/env -S sh -eo noexec", "sh -o noexec"),
            ("#!/bin/sh -s", "sh -s"),
            ("#!/usr/bin/env -S bash -c true", "bash -c"),
            ("#!/usr/bin/env -S sh -ec true", "sh -c"),
            ("#!/bin/bash -D", "bash -D"),
            ("#!/bin/bash -eD", "bash -D"),
            ("#!/bin/bash --dump-strings", "bash --dump-strings"),
            ("#!/bin/bash --dump-po-strings", "bash --dump-po-strings"),
            ("#!/bin/bash --help", "bash --help"),
            ("#!/usr/bin/env -S bash --pretty-print", "bash --pretty-print"),
            ("#!/bin/bash --version", "bash --version"),
        ],
    )
    def test_refuses_a_shell_that_runs_none_of_the_hook(self, first_line: str, command: str):
        """With -n (noexec) the shell reads the hook and runs none of it, envdrift's checks
        included, yet they counted as installed (CodeRabbit, PR #1107). With -s it reads its
        commands from its standard input instead."""
        with pytest.raises(
            hook_check.HookScriptError, match=f"it runs with {command}, which runs none of its"
        ):
            hook_check._inject_hook_block(f"{first_line}\necho ok\n", _LINES)

    @pytest.mark.parametrize(
        "first_line",
        [
            "#!/bin/sh",
            "#!/bin/bash -e",
            "#!/usr/bin/env bash",
            "#!/usr/bin/env -S zsh -f",
            "#!",
            # Options that run the hook's commands, -n's long look-alikes included.
            "#!/bin/bash -x",
            "#!/bin/sh +n",
            "#!/bin/bash --norc",
            "#!/bin/bash --noprofile",
            "#!/usr/bin/env -S bash -euo pipefail",
            "#!/usr/bin/env -Sbash",
            # env's options with their values, and flags glued to -S.
            "#!/usr/bin/env -vSbash",
            "#!/usr/bin/env -C /tmp bash -e",
            "#!/usr/bin/env --chdir /tmp sh",
            "#!/usr/bin/env -u PYTHONPATH bash",
        ],
    )
    def test_accepts_every_shell(self, first_line: str):
        new_content, updated = hook_check._inject_hook_block(
            f"{first_line}\necho ok\n", hook_check._PRE_COMMIT_HOOK_LINES
        )

        assert updated is True
        assert new_content.startswith(f"{first_line}\n# >>> envdrift hook: pre-commit\n")

    def test_accepts_a_hook_without_a_shebang(self):
        """git runs such a hook with sh."""
        new_content, updated = hook_check._inject_hook_block(
            "echo ok\n", hook_check._PRE_COMMIT_HOOK_LINES
        )

        assert updated is True
        assert new_content.startswith("# >>> envdrift hook: pre-commit\n")
        assert new_content.endswith("echo ok\n")

    def test_refuses_a_block_without_its_end(self):
        content = "#!/bin/sh\necho ok\n# >>> envdrift hook: pre-commit\necho half\n"

        with pytest.raises(hook_check.HookScriptError, match="cannot tell where its checks end"):
            hook_check._inject_hook_block(content, hook_check._PRE_COMMIT_HOOK_LINES)


class TestEnsureHookFile:
    """Tests for _ensure_hook_file and installer helpers."""

    def test_creates_executable_hook(self, tmp_path: Path):
        hook_path = tmp_path / "hooks" / "pre-commit"

        updated = hook_check._ensure_hook_file(hook_path, hook_check._PRE_COMMIT_HOOK_LINES)

        assert updated is True
        assert hook_path.exists()
        assert os.access(hook_path, os.X_OK)
        content = hook_path.read_text()
        assert content.startswith("#!/bin/sh")
        assert "# >>> envdrift hook: pre-commit" in content

    def test_install_direct_hooks_creates_files(self, tmp_path: Path):
        hooks_dir = tmp_path / "hooks"

        result = install_direct_hooks(hooks_dir)

        assert result["pre-commit"] is True
        assert result["pre-push"] is True
        assert (hooks_dir / "pre-commit").exists()
        assert (hooks_dir / "pre-push").exists()


class TestReadGitPath:
    """Tests for _read_git_path handling."""

    def test_strips_git_env(self, monkeypatch, tmp_path: Path):
        work_tree = tmp_path / "worktree"
        git_dir = work_tree / ".git"
        index_file = tmp_path / "index"
        common_dir = tmp_path / "common"

        monkeypatch.setenv("GIT_DIR", str(git_dir))
        monkeypatch.setenv("GIT_WORK_TREE", str(work_tree))
        monkeypatch.setenv("GIT_INDEX_FILE", str(index_file))
        monkeypatch.setenv("GIT_COMMON_DIR", str(common_dir))

        captured: dict[str, Any] = {}

        def fake_run(args, **kwargs):
            captured["env"] = kwargs.get("env")
            return SimpleNamespace(stdout=str(tmp_path / ".git" / "hooks") + "\n")

        monkeypatch.setattr(hook_check.shutil, "which", lambda _name: "/usr/bin/git")
        monkeypatch.setattr(hook_check.subprocess, "run", fake_run)

        result = hook_check._read_git_path("rev-parse", "--git-path", "hooks")

        assert result == tmp_path / ".git" / "hooks"
        assert "GIT_DIR" not in captured["env"]
        assert "GIT_WORK_TREE" not in captured["env"]
        assert "GIT_INDEX_FILE" not in captured["env"]
        assert "GIT_COMMON_DIR" not in captured["env"]

    def test_returns_none_when_git_missing(self, monkeypatch):
        monkeypatch.setattr(hook_check.shutil, "which", lambda _name: None)

        assert hook_check._read_git_path("rev-parse") is None


class TestResolveGitHooksPath:
    """Tests for resolve_git_hooks_path fallback behavior."""

    def test_resolves_gitdir_file(self, monkeypatch, tmp_path: Path):
        git_dir = tmp_path / ".repo"
        hooks_dir = git_dir / "hooks"
        hooks_dir.mkdir(parents=True)

        git_file = tmp_path / ".git"
        git_file.write_text(f"gitdir: {git_dir}\n")

        monkeypatch.setattr(hook_check, "_read_git_path", lambda *args: None)

        resolved = resolve_git_hooks_path(start_dir=tmp_path)

        assert resolved == hooks_dir

    def test_resolves_commondir(self, monkeypatch, tmp_path: Path):
        git_dir = tmp_path / ".git"
        common_dir = tmp_path / ".common"
        common_hooks = common_dir / "hooks"
        common_hooks.mkdir(parents=True)
        git_dir.mkdir()
        (git_dir / "commondir").write_text(str(common_dir))

        monkeypatch.setattr(hook_check, "_read_git_path", lambda *args: None)

        resolved = resolve_git_hooks_path(start_dir=tmp_path)

        assert resolved == common_hooks

    def test_resolves_from_git_command_paths(self, monkeypatch, tmp_path: Path):
        root = tmp_path / "repo"
        root.mkdir()
        hooks_path = Path("custom/hooks")
        (root / hooks_path).mkdir(parents=True)

        def fake_read_git_path(*args):
            if "--show-toplevel" in args:
                return root
            if "--git-path" in args:
                return hooks_path
            return None

        monkeypatch.setattr(hook_check, "_read_git_path", fake_read_git_path)

        resolved = resolve_git_hooks_path(start_dir=root)

        assert resolved == (root / hooks_path).resolve()


class TestCheckPrecommitHooks:
    """Tests for pre-commit hook checks."""

    def test_missing_config_returns_false(self):
        result = check_precommit_hooks(None)

        assert result["envdrift-encryption"] is False
        assert result["envdrift-guard"] is False

    def test_reports_installed_hooks(self, monkeypatch, tmp_path: Path):
        config_path = tmp_path / ".pre-commit-config.yaml"
        config_path.write_text("repos: []\n")
        monkeypatch.setattr(
            hook_check,
            "verify_hooks_installed",
            lambda config_path: {"envdrift-encryption": True},
        )

        result = check_precommit_hooks(config_path)

        assert result["envdrift-encryption"] is True
        assert result["envdrift-guard"] is False

    def test_custom_required_hooks(self, monkeypatch, tmp_path: Path):
        config_path = tmp_path / ".pre-commit-config.yaml"
        config_path.write_text("repos: []\n")
        monkeypatch.setattr(
            hook_check,
            "verify_hooks_installed",
            lambda config_path: {"envdrift-encryption": True, "envdrift-lock": False},
        )

        result = check_precommit_hooks(
            config_path, required_hooks=("envdrift-encryption", "envdrift-lock")
        )

        assert result["envdrift-encryption"] is True
        assert result["envdrift-lock"] is False


class TestLoadConfigForHookCheck:
    """Tests for configuration loading helper."""

    def test_ignores_non_toml_config(self, tmp_path: Path):
        config_file = tmp_path / "config.yaml"

        config, path = hook_check._load_config_for_hook_check(config_file)

        assert config is None
        assert path is None

    def test_missing_config_returns_path(self, tmp_path: Path):
        config_file = tmp_path / "envdrift.toml"

        config, path = hook_check._load_config_for_hook_check(config_file)

        assert config is None
        assert path == config_file

    def test_autodiscovery_returns_none_when_missing(self, monkeypatch):
        monkeypatch.setattr(hook_check, "find_config", lambda *args, **kwargs: None)

        config, path = hook_check._load_config_for_hook_check(None)

        assert config is None
        assert path is None


class TestNormalizeHookMethod:
    """Tests for normalize_hook_method."""

    def test_precommit_aliases(self):
        assert normalize_hook_method("precommit.yaml") == "precommit"
        assert normalize_hook_method("pre-commit") == "precommit"

    def test_direct_aliases(self):
        assert normalize_hook_method("direct git hook") == "direct"
        assert normalize_hook_method("git hooks") == "direct"

    def test_unknown(self):
        assert normalize_hook_method("unknown") is None


class TestCheckDirectHooks:
    """Tests for check_direct_hooks."""

    def test_detects_envdrift_hooks(self, tmp_path: Path):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        pre_commit = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        pre_push = hook_check._format_hook_block(hook_check._PRE_PUSH_HOOK_LINES)
        _write_hook(hooks_dir / "pre-commit", f"#!/bin/sh\n# user hook\n{pre_commit}exec true\n")
        _write_hook(hooks_dir / "pre-push", f"#!/usr/bin/env bash\n\n{pre_push}")

        result = check_direct_hooks(hooks_dir)

        assert result["pre-commit"] is True
        assert result["pre-push"] is True

    @pytest.mark.parametrize(
        "content",
        [
            # Mentioning envdrift is not running its checks.
            "#!/bin/sh\nenvdrift encrypt --check\n",
            # The checks after an exec never run (#940).
            '#!/usr/bin/env bash\nexec true "$@"\n{block}',
            # Nor after the pre-commit framework's if/exec/fi.
            "#!/usr/bin/env bash\nif true; then\n    exec true\nfi\n{block}",
            # A Python hook cannot run shell lines.
            "#!/usr/bin/env python3\n{block}",
            # Nor one whose env has python3 attached to its -S (CodeRabbit, PR #1107).
            "#!/usr/bin/env -Spython3\n{block}",
            # A shell with -n (noexec) or -s runs none of the hook's lines.
            "#!/bin/sh -n\n{block}",
            "#!/usr/bin/env -S sh -o noexec\n{block}",
            "#!/bin/sh -s\n{block}",
            # The block without its end line.
            "#!/bin/sh\n# >>> envdrift hook: pre-commit\n",
        ],
        ids=[
            "mentions-envdrift",
            "after-exec",
            "after-if-exec",
            "python",
            "env-S-python",
            "noexec",
            "env-S-o-noexec",
            "stdin",
            "no-end-line",
        ],
    )
    def test_checks_that_cannot_run_are_not_installed(self, tmp_path: Path, content: str):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        _write_hook(hooks_dir / "pre-commit", content.format(block=block))

        assert check_direct_hooks(hooks_dir)["pre-commit"] is False

    @pytest.mark.parametrize("name", [*_NOT_ENVDRIFTS_BLOCKS, "form-feed"])
    def test_a_block_that_is_not_envdrifts_is_not_installed(self, tmp_path: Path, name: str):
        """Matching the begin and end lines only, a truncated block counted as installed."""
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        separator = "\x0c" if name == "form-feed" else "\n"
        block_lines = _LINES if name == "form-feed" else _NOT_ENVDRIFTS_BLOCKS[name]
        _write_hook(hooks_dir / "pre-commit", "#!/bin/sh\n" + separator.join(block_lines) + "\n")

        assert check_direct_hooks(hooks_dir)["pre-commit"] is False

    def test_the_error_names_a_block_that_is_not_envdrifts(self, tmp_path: Path):
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        pre_push = hook_check._format_hook_block(hook_check._PRE_PUSH_HOOK_LINES)
        _write_hook(hooks_dir / "pre-commit", "#!/bin/sh\n" + "\n".join(_OLDER_PRE_COMMIT_LINES))
        _write_hook(hooks_dir / "pre-push", f"#!/bin/sh\n{pre_push}")
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path, auto_fix=False)

        assert errors == [
            f"Missing envdrift git hook(s) in {hooks_dir.resolve()}: pre-commit (its envdrift "
            "block differs from the one this envdrift writes)"
        ]

    def test_the_error_says_why_each_hook_does_not_count(self, tmp_path: Path):
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        _write_hook(hooks_dir / "pre-commit", f"#!/bin/sh\nexec true\n{block}")
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path, auto_fix=False)

        assert errors == [
            f"Missing envdrift git hook(s) in {hooks_dir.resolve()}: pre-commit (envdrift's "
            "checks come after commands that can end the hook before them), pre-push (not found)"
        ]

    def test_missing_envdrift_hooks(self, tmp_path: Path):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        _write_hook(hooks_dir / "pre-commit", "#!/bin/sh\necho noop\n")

        result = check_direct_hooks(hooks_dir)

        assert result["pre-commit"] is False
        assert result["pre-push"] is False

    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="POSIX exec-bit semantics: Windows has no executable bit and "
        "os.access(X_OK) is always true, so 'skip non-executable hook' cannot hold.",
    )
    def test_non_executable_hooks_are_skipped(self, tmp_path: Path):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        hook_path = hooks_dir / "pre-commit"
        block = hook_check._format_hook_block(hook_check._PRE_COMMIT_HOOK_LINES)
        hook_path.write_text(f"#!/bin/sh\n{block}")
        hook_path.chmod(0o600)

        result = check_direct_hooks(hooks_dir)

        assert result["pre-commit"] is False


class TestEnsureGitHookSetup:
    """Tests for ensure_git_hook_setup."""

    def test_ensure_precommit_installs_hooks(self, tmp_path: Path):
        pytest.importorskip("yaml")
        config = EnvdriftConfig(
            git_hook_check=GitHookCheckConfig(
                method="precommit.yaml",
                precommit_config=".pre-commit-config.yaml",
            )
        )
        config_path = tmp_path / "envdrift.toml"
        config_path.write_text('[git_hook_check]\nmethod = "precommit.yaml"\n')

        errors = ensure_git_hook_setup(config=config, config_path=config_path)

        assert errors == []
        content = (tmp_path / ".pre-commit-config.yaml").read_text()
        assert "envdrift-encryption" in content
        assert "envdrift-guard" in content

    def test_ensure_direct_installs_hooks(self, tmp_path: Path):
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)

        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path)

        assert errors == []
        pre_commit = hooks_dir / "pre-commit"
        pre_push = hooks_dir / "pre-push"
        assert pre_commit.exists()
        assert pre_push.exists()
        assert "envdrift guard --staged --native-only --ci" in pre_commit.read_text()
        assert "envdrift lock --check" in pre_push.read_text()

    def test_unknown_method_returns_error(self):
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="mystery"))

        errors = ensure_git_hook_setup(config=config)

        assert errors
        assert "unknown git_hook_check.method" in errors[0].lower()

    def test_precommit_requires_config_path(self):
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="precommit.yaml"))

        errors = ensure_git_hook_setup(config=config)

        assert errors
        assert "precommit_config is required" in errors[0]

    def test_precommit_missing_file_without_autofix(self, tmp_path: Path):
        config = EnvdriftConfig(
            git_hook_check=GitHookCheckConfig(
                method="precommit.yaml",
                precommit_config=".pre-commit-config.yaml",
            )
        )
        config_path = tmp_path / "envdrift.toml"
        config_path.write_text('[git_hook_check]\nmethod = "precommit.yaml"\n')

        errors = ensure_git_hook_setup(
            config=config,
            config_path=config_path,
            auto_fix=False,
        )

        assert errors
        assert "pre-commit config not found" in errors[0].lower()

    def test_direct_reports_missing_git_dir(self, monkeypatch, tmp_path: Path):
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))
        monkeypatch.setattr(hook_check, "resolve_git_hooks_path", lambda **_: None)

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path)

        assert errors
        assert "git hooks directory not found" in errors[0].lower()

    def test_precommit_install_failure_surfaces_error(self, monkeypatch, tmp_path: Path):
        config = EnvdriftConfig(
            git_hook_check=GitHookCheckConfig(
                method="precommit.yaml",
                precommit_config=".pre-commit-config.yaml",
            )
        )
        config_path = tmp_path / "envdrift.toml"
        config_path.write_text('[git_hook_check]\nmethod = "precommit.yaml"\n')

        def fail_install(*_args, **_kwargs):
            raise OSError("boom")

        monkeypatch.setattr("envdrift.integrations.precommit.install_hooks", fail_install)

        errors = ensure_git_hook_setup(config=config, config_path=config_path)

        assert errors
        assert "failed to update pre-commit config" in errors[0].lower()

    def test_direct_install_failure_surfaces_error(self, monkeypatch, tmp_path: Path):
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)

        def fail_install(*_args, **_kwargs):
            raise OSError("boom")

        monkeypatch.setattr(hook_check, "install_direct_hooks", fail_install)

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path)

        assert errors
        assert "failed to update git hooks" in errors[0].lower()

    def test_direct_refuses_a_hook_it_cannot_run_in(self, tmp_path: Path):
        """Fail loudly instead of counting a Python hook as installed (#940)."""
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        original = "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"
        _write_hook(hooks_dir / "pre-commit", original)
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path)

        hook = hooks_dir.resolve() / "pre-commit"
        assert len(errors) == 1
        assert errors[0].startswith(f"Failed to update git hooks in {hooks_dir.resolve()}: ")
        assert f"{hook}: it runs with python3, not a shell" in errors[0]
        assert (hooks_dir / "pre-commit").read_text() == original

    def test_direct_refuses_a_hook_whose_shell_runs_none_of_it(self, tmp_path: Path):
        """It added its checks after ``#!/bin/bash -ne`` and reported success: none of them ran."""
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        original = "#!/bin/bash -ne\necho ok\n"
        _write_hook(hooks_dir / "pre-commit", original)
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path)

        hook = hooks_dir.resolve() / "pre-commit"
        assert len(errors) == 1
        assert errors[0].startswith(f"Failed to update git hooks in {hooks_dir.resolve()}: ")
        assert f"{hook}: it runs with bash -n, which runs none of its commands" in errors[0]
        assert (hooks_dir / "pre-commit").read_text() == original

    def test_direct_check_names_a_hook_whose_shell_runs_none_of_it(self, tmp_path: Path):
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        pre_push = hook_check._format_hook_block(hook_check._PRE_PUSH_HOOK_LINES)
        _write_hook(
            hooks_dir / "pre-commit", "#!/bin/sh -n\n" + hook_check._format_hook_block(_LINES)
        )
        _write_hook(hooks_dir / "pre-push", f"#!/bin/sh\n{pre_push}")
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path, auto_fix=False)

        assert errors == [
            f"Missing envdrift git hook(s) in {hooks_dir.resolve()}: pre-commit (it runs with "
            "sh -n, which runs none of its commands)"
        ]

    @pytest.mark.parametrize("name", list(_NOT_ENVDRIFTS_BLOCKS))
    def test_direct_puts_its_checks_in_place_of_a_block_that_is_not_envdrifts(
        self, tmp_path: Path, name: str
    ):
        """It kept a truncated block and reported success, with none of its checks run."""
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        old = "\n".join(_NOT_ENVDRIFTS_BLOCKS[name]) + "\n"
        _write_hook(hooks_dir / "pre-commit", "#!/bin/sh\n\n" + old + 'exec true "$@"\n')
        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(config=config, start_dir=tmp_path)

        assert errors == []
        block = hook_check._format_hook_block(_LINES)
        hook = (hooks_dir / "pre-commit").read_text()
        assert hook == "#!/bin/sh\n\n" + block + 'exec true "$@"\n'

    def test_direct_missing_hooks_without_autofix(self, tmp_path: Path):
        hooks_dir = tmp_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        _write_hook(hooks_dir / "pre-commit", "#!/bin/sh\nenvdrift encrypt --check\n")

        config = EnvdriftConfig(git_hook_check=GitHookCheckConfig(method="direct git hook"))

        errors = ensure_git_hook_setup(
            config=config,
            start_dir=tmp_path,
            auto_fix=False,
        )

        assert errors
        assert "missing envdrift git hook" in errors[0].lower()


class TestCheckGitHookSetup:
    """Tests for check_git_hook_setup wrapper."""

    def test_check_git_hook_setup_disables_autofix(self, monkeypatch):
        captured = {}

        def fake_ensure(**kwargs):
            captured["auto_fix"] = kwargs.get("auto_fix")
            return []

        monkeypatch.setattr(hook_check, "ensure_git_hook_setup", fake_ensure)

        errors = check_git_hook_setup(config=EnvdriftConfig())

        assert errors == []
        assert captured["auto_fix"] is False


class TestCheckGitHookConfig:
    """Tests for check_git_hook_config: the errors of the settings, in every checkout."""

    @pytest.mark.parametrize(
        ("section", "error"),
        [
            ('method = "husky"', "Unknown git_hook_check.method value."),
            ('method = "precommit.yaml"', "git_hook_check.precommit_config is required"),
        ],
        ids=["unknown-method", "precommit-without-config"],
    )
    def test_returns_the_errors_of_the_settings(self, tmp_path: Path, section: str, error: str):
        config_file = tmp_path / "envdrift.toml"
        config_file.write_text(f"[git_hook_check]\n{section}\n", encoding="utf-8")

        errors = hook_check.check_git_hook_config(config_file=config_file)

        assert len(errors) == 1
        assert errors[0].startswith(error)

    @pytest.mark.parametrize(
        "section",
        [
            "",
            'method = "direct git hook"',
            'method = "precommit.yaml"\nprecommit_config = "missing.yaml"',
        ],
        ids=["no-method", "direct", "precommit"],
    )
    def test_a_hook_that_is_missing_is_not_an_error_of_the_settings(
        self, tmp_path: Path, section: str
    ):
        """No hook and no pre-commit config exists here: the settings are still right."""
        config_file = tmp_path / "envdrift.toml"
        config_file.write_text(f"[git_hook_check]\n{section}\n", encoding="utf-8")

        assert hook_check.check_git_hook_config(config_file=config_file) == []

    def test_no_config_has_no_errors(self, tmp_path: Path):
        assert hook_check.check_git_hook_config(config_file=tmp_path / "envdrift.toml") == []


class TestHookFileByteExactness:
    """Regression tests for #454: hook scripts are written as UTF-8 with LF.

    ``_ensure_hook_file`` used locale-default ``read_text``/``write_text``,
    which on Windows decodes existing hooks with cp1252 (mangling or raising on
    UTF-8 content) and writes CRLF line endings into a ``#!/bin/sh`` script.
    """

    # UTF-8 content whose encoding includes a byte undefined in cp1252
    # (0x8D in 配 = E9 85 8D), so a locale decode cannot silently round-trip.
    NON_ASCII_LINE = "# café ☕ 配置 — user hook"

    def test_new_hook_files_are_utf8_lf_bytes(self, tmp_path: Path):
        hooks_dir = tmp_path / "hooks"

        install_direct_hooks(hooks_dir)

        for name in ("pre-commit", "pre-push"):
            data = (hooks_dir / name).read_bytes()
            assert data.startswith(b"#!/bin/sh\n")
            # CRLF in a sh script breaks the shebang/exit handling on Windows.
            assert b"\r" not in data
            data.decode("utf-8")  # must be well-formed UTF-8

    def test_existing_non_ascii_hook_preserved_byte_exact(self, tmp_path: Path):
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        user_line = self.NON_ASCII_LINE.encode("utf-8")
        (hooks_dir / "pre-commit").write_bytes(b"#!/bin/sh\n" + user_line + b"\nexit 0\n")

        install_direct_hooks(hooks_dir)

        data = (hooks_dir / "pre-commit").read_bytes()
        assert user_line in data  # UTF-8 user content survives unmangled
        assert hook_check._ENVDRIFT_HOOK_MARKER.encode("utf-8") in data
        assert b"\r" not in data

    def test_existing_non_utf8_hook_preserved_byte_exact(self, tmp_path: Path):
        """A hook containing invalid-UTF-8 bytes must not crash the install.

        A hook written by another Windows tool in the ANSI code page (cp1252
        ``é`` is the single byte 0xE9, invalid as UTF-8) made the strict UTF-8
        ``read_text`` raise UnicodeDecodeError — uncaught through
        ``ensure_git_hook_setup(auto_fix=True)``, whose guard only catches
        OSError — crashing ``envdrift encrypt``/``decrypt``/``sync``.
        """
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        user_line = b"# caf\xe9 user hook"  # 0xE9 is not valid UTF-8
        (hooks_dir / "pre-commit").write_bytes(b"#!/bin/sh\n" + user_line + b"\nexit 0\n")

        install_direct_hooks(hooks_dir)

        data = (hooks_dir / "pre-commit").read_bytes()
        assert user_line in data  # non-UTF-8 user bytes survive byte-exact
        assert hook_check._ENVDRIFT_HOOK_MARKER.encode("utf-8") in data
        assert b"\r" not in data

    def test_hook_update_is_locale_independent(self, tmp_path: Path):
        """install_direct_hooks works under a non-UTF-8 locale encoding (#454).

        Runs the real function in a subprocess with UTF-8 mode off and an
        ASCII locale (POSIX) / the legacy ANSI code page (Windows). Pre-fix
        the locale-default ``read_text`` raised UnicodeDecodeError on the
        existing UTF-8 hook.
        """
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        user_line = self.NON_ASCII_LINE.encode("utf-8")
        (hooks_dir / "pre-commit").write_bytes(b"#!/bin/sh\n" + user_line + b"\nexit 0\n")

        env = os.environ.copy()
        env.update({"PYTHONUTF8": "0", "PYTHONIOENCODING": "utf-8"})
        if sys.platform != "win32":
            env.update({"LC_ALL": "C", "LANG": "C", "PYTHONCOERCECLOCALE": "0"})
        script = (
            "import sys; from pathlib import Path; "
            "from envdrift.integrations.hook_check import install_direct_hooks; "
            "install_direct_hooks(Path(sys.argv[1]))"
        )

        result = subprocess.run(
            [sys.executable, "-c", script, str(hooks_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=60,
        )

        assert result.returncode == 0, f"stderr={result.stderr}"
        data = (hooks_dir / "pre-commit").read_bytes()
        assert user_line in data
        assert hook_check._ENVDRIFT_HOOK_MARKER.encode("utf-8") in data
        assert b"\r" not in data

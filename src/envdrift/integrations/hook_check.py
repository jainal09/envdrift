"""Hook checks for git integrations."""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, NamedTuple

from envdrift.config import (
    ConfigLoadError,
    ConfigNotFoundError,
    EnvdriftConfig,
    GitHookCheckConfig,
    find_config,
    partial_encryption_enabled,
)
from envdrift.integrations.precommit import verify_hooks_installed
from envdrift.utils.git import _without_super_prefix, without_git_location

if TYPE_CHECKING:
    from envdrift.scanner.native import NativeScanner

_PRECOMMIT_METHODS = {
    "precommit",
    "pre-commit",
    "precommit.yaml",
    "precommit.yml",
    ".pre-commit-config.yaml",
    "pre-commit-config.yaml",
}
_DIRECT_METHODS = {
    "direct",
    "direct git hook",
    "direct git hooks",
    "git",
    "git hook",
    "git hooks",
}
_ENVDRIFT_HOOK_MARKER = "# >>> envdrift hook"
# The programs that run envdrift's block as it is written, in POSIX shell syntax. git runs a
# hook that has no ``#!`` line with sh.
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "ksh", "mksh", "zsh"})
# The letters of the shell options that keep a shell from running the hook it is given: with
# -n (noexec) it reads the hook's commands and runs none, with -s it reads its standard input,
# with -c it runs the command string after it (the hook's path is only its $0), and bash's -D
# lists the hook's translatable strings, which implies -n.
_NO_RUN_OPTIONS = "cnsD"
# bash's long options that run no script either: they print something and exit 0.
_NO_RUN_LONG_OPTIONS = frozenset(
    {"--dump-strings", "--dump-po-strings", "--help", "--pretty-print", "--version"}
)
# env's options, GNU's and BSD's, by the value they take. Their value is the rest of the
# option's word or, when that is empty, the next word: in `env -u bash python3`, env unsets
# `bash` and runs python3. Any other option is one envdrift cannot read, so it does not take
# the hook for a shell script (an env --help, say, runs nothing).
_ENV_VALUE_LETTERS = frozenset("CLPUau")
_ENV_FLAG_LETTERS = frozenset("0iv")
_ENV_LONG_VALUE_OPTIONS = frozenset({"--argv0", "--chdir", "--unset"})
_ENV_LONG_FLAGS = frozenset(
    {
        "--block-signal",
        "--debug",
        "--default-signal",
        "--ignore-environment",
        "--ignore-signal",
        "--list-signal-handling",
        "--null",
    }
)
# What env's -S reads in its string besides the spaces between words: quotes, backslash
# escapes (`\_` is a space between words) and ${NAME}, the value of a variable. A word that
# starts with # starts a comment, to the end of the string.
_ENV_SPLIT_SYNTAX = frozenset("\"'\\$")
_PRE_COMMIT_HOOK_LINES = [
    "# >>> envdrift hook: pre-commit",
    "if ! command -v envdrift >/dev/null 2>&1; then",
    '  echo "envdrift not found; aborting commit" >&2',
    "  exit 1",
    "fi",
    "staged_files=$(git diff --cached --name-only --diff-filter=ACM)",
    'key_files=$(printf "%s\\n" "$staged_files" | grep -E "(^|/)\\.env\\.keys(\\.|$)" || true)',
    'if [ -n "$key_files" ]; then',
    '  echo "envdrift: refusing to commit .env.keys files" >&2',
    "  exit 1",
    "fi",
    "# Run the config-aware guard over staged files so vault.sync env_file",
    "# mappings are enforced even when filenames do not match .env*.",
    "if ! envdrift guard --staged --native-only --ci; then",
    '  echo "envdrift: guard scan failed" >&2',
    "  exit 1",
    "fi",
    "# <<< envdrift hook: pre-commit",
]
_PRE_PUSH_HOOK_LINES = [
    "# >>> envdrift hook: pre-push",
    "if ! command -v envdrift >/dev/null 2>&1; then",
    '  echo "envdrift not found; aborting push" >&2',
    "  exit 1",
    "fi",
    # git gives the refs being pushed on stdin: check every commit they push (#1168), then
    # give the same lines back to the rest of the hook. $1 is the remote pushed to: the
    # commits it already has are the ones not checked.
    # A read that fails leaves no refs: that is not a push of nothing, so it is refused.
    "if ! envdrift_push_refs=$(cat); then",
    '  echo "envdrift: could not read the refs being pushed" >&2',
    "  exit 1",
    "fi",
    "if ! envdrift lock --check; then",
    '  echo "envdrift: lock --check failed" >&2',
    "  exit 1",
    "fi",
    'if ! printf "%s\\n" "$envdrift_push_refs" | envdrift pre-push-check -- "$1"; then',
    '  echo "envdrift: pushed commits check failed" >&2',
    "  exit 1",
    "fi",
    "exec 0<<ENVDRIFT_PUSH_REFS",
    "$envdrift_push_refs",
    "ENVDRIFT_PUSH_REFS",
    "# <<< envdrift hook: pre-push",
]
_HOOK_BLOCKS = {"pre-commit": _PRE_COMMIT_HOOK_LINES, "pre-push": _PRE_PUSH_HOOK_LINES}


class HookScriptError(OSError):
    """A git hook that envdrift cannot put its checks in where they would run.

    An OSError, so ``ensure_git_hook_setup``, which stops on a hook it cannot write,
    stops on this too instead of counting the hook as installed (#940).
    """


def normalize_hook_method(value: str | None) -> str | None:
    """Normalize hook method values to 'precommit' or 'direct'."""
    if not value:
        return None
    normalized = value.strip().lower()
    if normalized in _PRECOMMIT_METHODS:
        return "precommit"
    if normalized in _DIRECT_METHODS:
        return "direct"
    return None


def resolve_precommit_config_path(
    config_path: Path | None, precommit_config: str | None
) -> Path | None:
    """Resolve a pre-commit config path relative to the TOML file."""
    if not precommit_config:
        return None
    path = Path(precommit_config)
    if config_path and not path.is_absolute():
        return (config_path.parent / path).resolve()
    return path


def _format_hook_block(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def _program_name(word: str) -> str:
    """The file name of the program ``word`` names, without a Windows ``.exe``."""
    name = word.replace("\\", "/").rsplit("/", 1)[-1]
    return name[:-4] if name.lower().endswith(".exe") else name


def _hook_command(first_line: str) -> tuple[str, list[str]] | None:
    """The program a hook's first line, ``#!...``, runs it with, and that program's options.

    None when the line names no program: git runs the hook with sh. For ``#!/usr/bin/env bash``
    the program is the one env runs (``bash``), read by ``_env_command``.
    """
    if not first_line.startswith("#!"):
        return None
    words = first_line[2:].split()
    if not words:
        return None
    if _program_name(words[0]) != "env":
        return _program_name(words[0]), words[1:]
    return _env_command(words[1:])


def _env_command(words: list[str]) -> tuple[str, list[str]]:
    """The program env runs, and its options, from env's arguments ``words``.

    That is the first word past env's options (with their values) and variable assignments,
    or the one after ``--``. The value of env's ``-S`` (``--split-string``) is more of them, a
    word of its own or not: ``-S python3``, ``-Spython3`` and ``--split-string=python3`` all
    run python3. When envdrift finds no program, or an option it cannot read, or a ``-S``
    string it cannot read (``_take_split_string``), the program is env, so the hook is not
    taken for a shell script: an env that names no program runs the hook itself again, and
    never a shell.
    """
    words = list(words)
    while words and words[0] != "--":
        word = words.pop(0)
        if word.startswith("-") and len(word) > 1:
            if not _take_env_option(word, words):
                return "env", []
        elif "=" not in word:
            return _program_name(word), words
    words = words[1:]  # past the "--", if any
    return (_program_name(words[0]), words[1:]) if words else ("env", [])


def _take_env_option(option: str, words: list[str]) -> bool:
    """Take env's option ``option``, and its value from ``words`` when it is the next word.

    The value of ``-S`` goes back into ``words``, split, as env does with it. False for an
    option envdrift cannot read (``_ENV_FLAG_LETTERS``, ``_ENV_VALUE_LETTERS``), or a ``-S``
    string (``_take_split_string``).
    """
    if option.startswith("--"):
        return _take_long_env_option(option, words)
    return _take_env_letters(option[1:], words)


def _take_split_string(value: str, words: list[str]) -> bool:
    """Put the words of ``value``, the string of env's ``-S``, back into ``words``.

    env splits that string at its spaces, but also reads quotes, backslash escapes,
    ``${NAME}`` and a ``#`` comment in it (``_ENV_SPLIT_SYNTAX``), and on Linux the string is
    the rest of the #! line: ``words`` too. envdrift does not read them, so with any of them
    it does not know which program env runs: for ``-S -u "foo bash bar" python3`` env unsets
    a variable named ``foo bash bar`` and runs python3, not bash, and for ``-S -u #x bash``
    it unsets one named after the hook's path and runs nothing. False then.
    """
    if any(
        word.startswith("#") or not _ENV_SPLIT_SYNTAX.isdisjoint(word) for word in (value, *words)
    ):
        return False
    words[:0] = value.split()
    return True


def _take_long_env_option(option: str, words: list[str]) -> bool:
    """``_take_env_option`` for a long option, such as ``--unset NAME`` or ``--chdir=DIR``."""
    name, attached, value = option.partition("=")
    if name == "--split-string":
        return _take_split_string(value if attached else _next_word(words), words)
    if name in _ENV_LONG_VALUE_OPTIONS and not attached:
        _next_word(words)
    return name in _ENV_LONG_VALUE_OPTIONS or name in _ENV_LONG_FLAGS


def _take_env_letters(letters: str, words: list[str]) -> bool:
    """``_take_env_option`` for a group of short options, such as ``-iu NAME`` or ``-vSbash``.

    A letter that takes a value takes the rest of the group, or the next word when the group
    ends with it.
    """
    for index, letter in enumerate(letters, start=1):
        if letter == "S" or letter in _ENV_VALUE_LETTERS:
            value = letters[index:] or _next_word(words)
            return letter != "S" or _take_split_string(value, words)
        if letter not in _ENV_FLAG_LETTERS:
            return False
    return True


def _next_word(words: list[str]) -> str:
    """Take the first of ``words``: the value an option takes as a word of its own."""
    return words.pop(0) if words else ""


def _non_shell_interpreter(lines: list[str]) -> str | None:
    """The program the hook ``lines`` runs with when it is not a shell, else None."""
    command = _hook_command(lines[0]) if lines else None
    return None if command is None or command[0] in _SHELLS else command[0]


def _shell_that_runs_none(lines: list[str]) -> str | None:
    """The command, such as ``sh -n``, the shell hook ``lines`` runs with, if it runs none of it.

    That is a shell given ``-n`` (also ``-o noexec``), which reads the hook's commands and runs
    none, ``-s``, which reads its standard input instead, or ``-c``, which runs the command
    string after it (``_NO_RUN_OPTIONS``), by itself or among other letters (``-ne``,
    ``-ec``), or one of bash's options that print something and exit 0,
    such as ``-D`` or ``--version`` (``_NO_RUN_LONG_OPTIONS``): envdrift's checks in the hook
    never run. None for any other hook: options that run its commands, such as ``-e``, ``-x``
    or ``+n``, are not these, nor are long ones such as ``--norc``.
    """
    command = _hook_command(lines[0]) if lines else None
    if command is None:
        return None
    program, options = command
    for index, option in enumerate(options):
        named = _option_that_runs_none(option, options[index + 1 : index + 2])
        if named is not None:
            return f"{program} {named}"
    return None


def _option_that_runs_none(option: str, following: list[str]) -> str | None:
    """``option``, as ``_shell_that_runs_none`` names it, when it keeps a shell from running.

    ``following`` is the word after it: ``-o`` (alone or among letters) takes it as its value.
    """
    if option in _NO_RUN_LONG_OPTIONS:
        return option
    if not option.startswith("-") or option.startswith("--"):
        return None
    letter = next((letter for letter in _NO_RUN_OPTIONS if letter in option), None)
    if letter is not None:
        return f"-{letter}"
    if "o" in option and following == ["noexec"]:
        return "-o noexec"
    return None


def _block_span(lines: list[str], block_lines: list[str]) -> tuple[int, int | None] | None:
    """Where envdrift's block is in the hook ``lines``: the index of its first and last line.

    None when the block is not there; the last is None when its end line is missing.
    """
    begin, end = block_lines[0], block_lines[-1]
    for start, line in enumerate(lines):
        if line.strip() == begin:
            stop = next((i for i in range(start + 1, len(lines)) if lines[i].strip() == end), None)
            return start, stop
    return None


def _runs_first(lines: list[str], start: int) -> bool:
    """Whether only the ``#!`` line, comments and blank lines come before line ``start``.

    Then no command of the hook (an ``exec``, an ``exit``, a sourced script that exits)
    can end it before that line runs.
    """
    return all(not line.strip() or line.lstrip().startswith("#") for line in lines[:start])


def _block_is_current(block: list[str], block_lines: list[str]) -> bool:
    """Whether ``block``, the lines of envdrift's block in a hook, are the ones envdrift writes.

    Its begin and end lines alone run none of its checks: a block cut short, emptied, edited,
    or left by an older envdrift (one without the guard step) has them too. ``block`` keeps
    its line breaks, and each line is compared up to its ``\\n``, as sh reads it: a break
    that Python splits lines at but sh does not, such as a form feed, is part of the line.
    """
    return [line.removesuffix("\n") for line in block] == block_lines


def _inject_hook_block(content: str, block_lines: list[str]) -> tuple[str, bool]:
    """``content``, the text of a hook, with envdrift's block where it runs, and whether it changed.

    The block goes right after the ``#!`` line, before every command of the hook. Appended
    after them, it never ran in a hook that ended first: in an ``exec``, as the pre-commit
    framework's hook does, in an ``exit``, or in a sourced script that exits (#940). A block
    that an older envdrift appended there is moved up. The lines from its begin line to its
    end line are envdrift's: when they are not the ones it writes (``_block_is_current``),
    they are replaced with them, where they run.

    Raises:
        HookScriptError: the hook is not run with a shell, or with one that runs none of its
            commands (``_shell_that_runs_none``), or its envdrift block has no end.
    """
    block = _format_hook_block(block_lines)
    if not content:
        return block, True
    lines = content.splitlines(keepends=True)
    interpreter = _non_shell_interpreter(lines)
    if interpreter is not None:
        raise HookScriptError(
            f"it runs with {interpreter}, not a shell, so envdrift cannot add its checks, "
            "which are shell commands, to it. Run that program from a shell hook, or set "
            'git_hook_check.method to "precommit.yaml".'
        )
    idle_shell = _shell_that_runs_none(lines)
    if idle_shell is not None:
        raise HookScriptError(
            f"it runs with {idle_shell}, which runs none of its commands, so envdrift's "
            "checks would not run in it either. Take that option out of its #! line, or set "
            'git_hook_check.method to "precommit.yaml".'
        )
    span = _block_span(lines, block_lines)
    if span is not None:
        start, stop = span
        if stop is None:
            raise HookScriptError(
                f"it has the line '{block_lines[0]}' but no '{block_lines[-1]}' after it, "
                "so envdrift cannot tell where its checks end. Delete that line and run "
                "envdrift again."
            )
        if _runs_first(lines, start):
            if _block_is_current(lines[start : stop + 1], block_lines):
                return content, False
            lines[start : stop + 1] = [block]
            return "".join(lines), True
        del lines[start : stop + 1]
    head = 1 if lines and lines[0].startswith("#!") else 0
    if head and not lines[0].endswith(("\n", "\r")):
        lines[0] += "\n"
    lines.insert(head, block)
    return "".join(lines), True


def _ensure_hook_file(path: Path, block_lines: list[str]) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)

    if path.exists():
        # Hook scripts are UTF-8 regardless of the platform locale (#454);
        # the locale default (cp1252 on Windows) would mangle or raise on
        # existing UTF-8 user content. surrogateescape lets a hook written
        # by another tool with non-UTF-8 bytes (e.g. a cp1252 0xE9) round-trip
        # byte-exactly instead of raising UnicodeDecodeError.
        content = path.read_text(encoding="utf-8", errors="surrogateescape")
        try:
            new_content, updated = _inject_hook_block(content, block_lines)
        except HookScriptError as exc:
            raise HookScriptError(f"{path}: {exc}") from None
    else:
        new_content = "#!/bin/sh\n\n" + _format_hook_block(block_lines)
        updated = True

    if updated:
        # newline="" disables newline translation so a `#!/bin/sh` hook never
        # gains CRLF endings on Windows (#454); surrogateescape re-encodes any
        # non-UTF-8 bytes from the existing hook back to their original values.
        path.write_text(new_content, encoding="utf-8", errors="surrogateescape", newline="")

    try:
        mode = path.stat().st_mode
        if not (mode & 0o111):
            path.chmod(mode | 0o111)
    except OSError:
        pass  # Best-effort; hook may not be executable on some filesystems.

    return updated


def install_direct_hooks(hooks_dir: Path) -> dict[str, bool]:
    """Install or update direct git hook scripts with envdrift checks."""
    hooks_dir.mkdir(parents=True, exist_ok=True)
    return {
        "pre-commit": _ensure_hook_file(hooks_dir / "pre-commit", _PRE_COMMIT_HOOK_LINES),
        "pre-push": _ensure_hook_file(hooks_dir / "pre-push", _PRE_PUSH_HOOK_LINES),
    }


def _load_config_for_hook_check(
    config_file: Path | None,
) -> tuple[EnvdriftConfig | None, Path | None]:
    if config_file is not None and config_file.suffix.lower() != ".toml":
        return None, None

    config_path = config_file or find_config()
    if not config_path:
        return None, None

    try:
        from envdrift.config import load_config

        return load_config(config_path), config_path
    except (ConfigNotFoundError, ConfigLoadError):
        # Hook checking is best-effort: the commands that consume the config
        # (encrypt/decrypt/sync/pull/lock) already fail loudly on a broken
        # config before reaching this gate (#491). load_config converts every
        # OSError into ConfigLoadError, so no OSError arm is needed here.
        return None, config_path


def _read_git_path(*args: str) -> Path | None:
    git_path = shutil.which("git")
    if not git_path:
        return None
    env = without_git_location()
    try:
        result = subprocess.run(  # nosec B603
            [git_path, *args],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    output = result.stdout.strip()
    if not output:
        return None
    return Path(output)


def resolve_git_hooks_path(start_dir: Path | None = None) -> Path | None:
    """Resolve the git hooks directory using git metadata if available."""
    start_dir = start_dir or Path.cwd()

    root_path = _read_git_path("-C", str(start_dir), "rev-parse", "--show-toplevel")
    hooks_path = _read_git_path("-C", str(start_dir), "rev-parse", "--git-path", "hooks")

    if root_path and hooks_path:
        if hooks_path.is_absolute():
            return hooks_path
        return (root_path / hooks_path).resolve()

    git_dir = _find_git_dir(start_dir)
    if not git_dir:
        return None

    hooks_dir = git_dir / "hooks"
    if hooks_dir.exists():
        return hooks_dir

    commondir = git_dir / "commondir"
    if commondir.exists():
        common_root = _resolve_commondir(git_dir, commondir)
        if common_root:
            common_hooks = common_root / "hooks"
            if common_hooks.exists():
                return common_hooks

    return None


def _find_git_dir(start_dir: Path) -> Path | None:
    current = start_dir.resolve()
    while True:
        git_path = current / ".git"
        if git_path.is_dir():
            return git_path
        if git_path.is_file():
            git_dir = _parse_gitdir_file(current, git_path)
            if git_dir:
                return git_dir
        if current == current.parent:
            return None
        current = current.parent


def _parse_gitdir_file(root: Path, git_file: Path) -> Path | None:
    try:
        content = git_file.read_text().strip()
    except OSError:
        return None
    if not content.startswith("gitdir:"):
        return None
    path_value = content.split(":", 1)[1].strip()
    git_dir = Path(path_value)
    if not git_dir.is_absolute():
        git_dir = (root / git_dir).resolve()
    return git_dir


def _resolve_commondir(git_dir: Path, commondir_file: Path) -> Path | None:
    try:
        content = commondir_file.read_text().strip()
    except OSError:
        return None
    if not content:
        return None
    common_dir = Path(content)
    if not common_dir.is_absolute():
        common_dir = (git_dir / common_dir).resolve()
    return common_dir


def _hook_problem(hook_path: Path, block_lines: list[str]) -> str | None:
    """Why envdrift's checks do not run in the git hook ``hook_path``; None when they do.

    They run when the hook is an executable shell script whose envdrift block, the lines
    envdrift writes, comes before every command in it. A hook that only mentions envdrift
    does not count, nor one whose block comes after a command that can end the hook first,
    such as an ``exec`` (#940), nor one whose block has envdrift's begin and end lines around
    other lines: cut short, edited, or an older envdrift's. Nor does one whose shell runs none
    of its commands (``_shell_that_runs_none``).
    """
    if not hook_path.is_file():
        return "not found"
    if not os.access(hook_path, os.X_OK):
        return "not executable"
    try:
        text = hook_path.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError as exc:
        return f"cannot be read: {exc.strerror or exc}"
    lines = text.splitlines(keepends=True)
    interpreter = _non_shell_interpreter(lines)
    if interpreter is not None:
        return f"it runs with {interpreter}, not a shell"
    idle_shell = _shell_that_runs_none(lines)
    if idle_shell is not None:
        return f"it runs with {idle_shell}, which runs none of its commands"
    start, stop = _block_span(lines, block_lines) or (0, None)
    if stop is None:
        return "envdrift's checks are not in it"
    if not _runs_first(lines, start):
        return "envdrift's checks come after commands that can end the hook before them"
    if not _block_is_current(lines[start : stop + 1], block_lines):
        return "its envdrift block differs from the one this envdrift writes"
    return None


def _direct_hook_problems(hooks_dir: Path | None) -> dict[str, str]:
    """Why envdrift's checks do not run, by the name of each hook in ``hooks_dir`` concerned."""
    problems: dict[str, str] = {}
    for hook_name, block_lines in _HOOK_BLOCKS.items():
        if not hooks_dir or not hooks_dir.exists():
            problems[hook_name] = "not found"
            continue
        problem = _hook_problem(hooks_dir / hook_name, block_lines)
        if problem is not None:
            problems[hook_name] = problem
    return problems


def check_direct_hooks(hooks_dir: Path | None) -> dict[str, bool]:
    """Whether envdrift's checks run in each direct git hook (``_hook_problem``)."""
    problems = _direct_hook_problems(hooks_dir)
    return {hook_name: hook_name not in problems for hook_name in _HOOK_BLOCKS}


def check_precommit_hooks(
    precommit_path: Path | None, required_hooks: Iterable[str] | None = None
) -> dict[str, bool]:
    """Check for envdrift hooks in a pre-commit config."""
    if required_hooks is None:
        required_hooks = ("envdrift-encryption", "envdrift-guard")
    required = dict.fromkeys(required_hooks, False)

    if not precommit_path:
        return required

    installed = verify_hooks_installed(config_path=precommit_path)
    for hook_id in required:
        required[hook_id] = installed.get(hook_id, False)
    return required


def _hook_config_errors(hook_check: GitHookCheckConfig) -> list[str]:
    """The errors of the ``[git_hook_check]`` settings themselves.

    They are wrong in every checkout, so every command fails on them, ``lock --check`` and
    ``sync --verify`` too: unlike a hook that is missing, which a CI clone has (#942).
    """
    method = normalize_hook_method(hook_check.method)
    if not method and hook_check.method:
        return ["Unknown git_hook_check.method value. Use 'precommit.yaml' or 'direct git hook'."]
    if method == "precommit" and not hook_check.precommit_config:
        return ["git_hook_check.precommit_config is required for precommit checks."]
    return []


def ensure_git_hook_setup(
    *,
    config: EnvdriftConfig | None = None,
    config_path: Path | None = None,
    config_file: Path | None = None,
    start_dir: Path | None = None,
    auto_fix: bool = True,
) -> list[str]:
    """Ensure git hook setup based on configuration and return errors."""
    if config is None:
        config, config_path = _load_config_for_hook_check(config_file)
    if not config:
        return []

    hook_check: GitHookCheckConfig = config.git_hook_check
    errors = _hook_config_errors(hook_check)
    method = normalize_hook_method(hook_check.method)
    if errors or not method:
        return errors

    if method == "precommit":
        precommit_path = resolve_precommit_config_path(config_path, hook_check.precommit_config)
        if not precommit_path:
            return ["Pre-commit config path could not be resolved."]

        if auto_fix:
            # Two try blocks (not one) because pyrefly flags PrecommitConfigError
            # as possibly-unbound in a merged `except` clause when the import and
            # the call share a try.
            try:
                from envdrift.integrations.precommit import (
                    PrecommitConfigError,
                    install_hooks,
                )
            except ImportError as e:
                return [str(e)]
            try:
                install_hooks(config_path=precommit_path, create_if_missing=True)
            except ImportError as e:
                return [str(e)]
            except (PrecommitConfigError, OSError) as e:
                return [f"Failed to update pre-commit config: {e}"]
        elif not precommit_path.exists():
            return [f"Pre-commit config not found: {precommit_path}"]

        required = check_precommit_hooks(precommit_path)
        missing = [hook_id for hook_id, ok in required.items() if not ok]
        if missing:
            hooks_list = ", ".join(missing)
            return [f"Missing envdrift pre-commit hook(s) in {precommit_path}: {hooks_list}"]
        return []

    hooks_dir = resolve_git_hooks_path(start_dir=start_dir)
    if not hooks_dir:
        return ["Git hooks directory not found; cannot verify direct hooks."]

    if auto_fix:
        try:
            install_direct_hooks(hooks_dir)
        except OSError as e:
            return [f"Failed to update git hooks in {hooks_dir}: {e}"]

    problems = _direct_hook_problems(hooks_dir)
    if problems:
        hooks_list = ", ".join(f"{name} ({problem})" for name, problem in problems.items())
        return [f"Missing envdrift git hook(s) in {hooks_dir}: {hooks_list}"]

    return []


def check_git_hook_config(*, config_file: Path | None = None) -> list[str]:
    """The errors of the ``[git_hook_check]`` settings in ``config_file`` (``_hook_config_errors``).

    ``check_git_hook_setup`` returns them too, among the problems of the hooks themselves;
    a check that sets up no hook fails on these and warns about the others.
    """
    config, _ = _load_config_for_hook_check(config_file)
    return _hook_config_errors(config.git_hook_check) if config else []


def check_git_hook_setup(
    *,
    config: EnvdriftConfig | None = None,
    config_path: Path | None = None,
    config_file: Path | None = None,
    start_dir: Path | None = None,
) -> list[str]:
    """Check git hook setup without modifying files."""
    return ensure_git_hook_setup(
        config=config,
        config_path=config_path,
        config_file=config_file,
        start_dir=start_dir,
        auto_fix=False,
    )


class PushRangeError(Exception):
    """The commits a push sends cannot be worked out, so the push is refused (#1168)."""


def _git(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run git in the hook's directory, with the repository location git gave the hook.

    Not GIT_INTERNAL_SUPER_PREFIX, which git exports to a hook it runs in a submodule and
    git before 2.40 refuses in these commands: the push was refused for it (#1169).
    """
    return subprocess.run(  # nosec B603 B607
        ["git", *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=_without_super_prefix(None),
    )


def _git_out(args: list[str]) -> str:
    result = _git(args)
    if result.returncode != 0:
        raise PushRangeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def _git_bytes(args: list[str], lines: list[str]) -> bytes:
    """``_git_out`` in bytes, for a git that reads ``lines``, object names, on its standard input.

    The content of a file is in any encoding, or in none.
    """
    given = "".join(f"{line}\n" for line in lines).encode()
    result = subprocess.run(  # nosec B603 B607
        ["git", *args],
        input=given,
        capture_output=True,
        check=False,
        env=_without_super_prefix(None),
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise PushRangeError(f"git {' '.join(args)} failed: {detail}")
    return result.stdout


def _is_object_name(sha: str) -> bool:
    """Whether ``sha`` is a full SHA-1 or SHA-256 object name, never an option."""
    return len(sha) in (40, 64) and all(c in "0123456789abcdef" for c in sha)


def _config_values(key: str) -> set[str]:
    """Every value git's configuration holds for ``key``; none when it is not set."""
    result = _git(["config", "--get-all", key])
    if result.returncode not in (0, 1):  # 1: the key is not set
        raise PushRangeError(f"git config --get-all {key} failed: {result.stderr.strip()}")
    return set(result.stdout.splitlines())


def _pushes_where_it_fetches(remote: str) -> bool:
    """Whether a push to ``remote`` goes to the repository its remote-tracking refs are of.

    ``remote.<name>.pushurl`` sends a push elsewhere than the fetches come from. The refs
    then say what the repository fetched from holds, not the one pushed to: with a private
    repository mirrored to a public one, a plaintext commit the first had went to the second
    unchecked. Only a ``pushurl`` that is one of the fetch URLs leaves the two the same.
    """
    return _config_values(f"remote.{remote}.pushurl") <= _config_values(f"remote.{remote}.url")


def _already_pushed(remote_sha: str, remote: str | None) -> list[str]:
    """What ``rev-list --not`` leaves out: the commits the remote being pushed to already has.

    Those of the ref the push replaces, unless it is new (all-zero remote sha) or a commit
    this repository never fetched, and those of every remote-tracking ref of ``remote``, the
    name git gives the hook: a commit merged from another branch of that remote is not the
    push's to answer for. Another remote's refs say nothing about this one, so a commit only
    ``origin`` has is checked on its way to a second remote. Nothing more is left out for a
    push to a URL, which has no remote-tracking ref, for a remote that pushes elsewhere than
    it fetches (``_pushes_where_it_fetches``), or without a name (the hook of an envdrift
    that gave none): every commit of the pushed ref is checked then.
    """
    # Never an empty pattern: `--remotes=` is every remote's refs.
    exclude = [f"--remotes={remote}"] if remote and _pushes_where_it_fetches(remote) else []
    if set(remote_sha) != {"0"} and _git(["cat-file", "-e", remote_sha]).returncode == 0:
        exclude.append(remote_sha)
    return exclude


def pushed_commits(ref_lines: str, remote: str | None = None) -> list[str]:
    """The commits a push sends, from the ``<lref> <lsha> <rref> <rsha>`` lines git gives.

    ``remote`` is the remote pushed to, as git names it to the hook (``_already_pushed``).
    A deleted ref (all-zero local sha) sends nothing. Any line or range envdrift cannot
    read raises. git ends a line with a newline and separates its fields with one space:
    a ref name can hold other whitespace, such as a no-break space, and is read whole.
    """
    commits: list[str] = []
    for line in ref_lines.split("\n"):
        line = line.rstrip("\r")
        if not line.strip(" \t"):
            continue
        parts = line.split(" ")
        if len(parts) != 4 or not all(_is_object_name(sha) for sha in parts[1::2]):
            raise PushRangeError(f"unreadable pre-push line: {line!r}")
        local_sha, remote_sha = parts[1::2]
        if set(local_sha) == {"0"}:
            continue
        out = _git_out(["rev-list", local_sha, "--not", *_already_pushed(remote_sha, remote)])
        commits.extend(out.split())
    return list(dict.fromkeys(commits))


class _PushRules(NamedTuple):
    """What the check of the pushed commits judges an env file by, from envdrift.toml."""

    # The native scanner, which applies the pre-commit guard's rules to a file.
    scanner: NativeScanner
    # The path patterns that waive each of its two rules: ``[guard] ignore_paths``, and the
    # rule's own in ``[guard.ignore_rules]``.
    waived: dict[str, list[str]]
    # The partial-encryption combined files, whose clear lines are plaintext by design.
    combined: frozenset[Path]
    # Whether a ``_PLAIN`` key is left as it is: with dotenvx, in a commit that holds no
    # ``Envfile`` (``_judged_in``). As `lock --check` reads it for the checkout.
    plain_keys: bool


def _partial_files(config: EnvdriftConfig) -> tuple[list[str], frozenset[Path]]:
    """Each ``clear_file`` and ``combined_file`` of ``[partial_encryption]``, when it is enabled.

    As the guard and `lock --check` read them. An ``enabled`` that is not a boolean refuses
    the push, as it fails the guard (#945).
    """
    try:
        enabled = partial_encryption_enabled(config.partial_encryption)
    except ValueError as exc:
        raise PushRangeError(str(exc)) from exc
    environments = config.partial_encryption.environments if enabled else []
    clear = [env.clear_file for env in environments if env.clear_file]
    combined = [Path(env.combined_file).resolve() for env in environments if env.combined_file]
    return clear, frozenset(combined)


def _env_file_rules() -> _PushRules:
    """The pre-commit guard's rules for which files must be encrypted, from envdrift.toml."""
    from envdrift.scanner.native import NativeScanner

    config, _ = _load_config_for_hook_check(None)
    if config is None:
        return _PushRules(NativeScanner(), {}, frozenset(), True)
    guard = config.guard
    waived = {
        rule: [*guard.ignore_paths, *guard.ignore_rules.get(rule, [])]
        for rule in ("unencrypted-env-file", "unencrypted-secret-file")
    }
    clear, combined = _partial_files(config)
    scanner = NativeScanner(
        additional_ignore_patterns=guard.ignore_paths,
        allowed_clear_files=clear,
        mapped_env_files=[
            str(Path(mapping.folder_path) / mapping.env_file)
            for mapping in config.vault.sync.mappings
            if mapping.env_file
        ],
    )
    return _PushRules(scanner, waived, combined, config.encryption.backend.lower() == "dotenvx")


def _is_key_file(path: str) -> bool:
    """Whether ``path`` is a dotenvx private key file, by the names the pre-commit hook refuses."""
    name = path.rsplit("/", 1)[-1]
    return name == ".env.keys" or name.startswith(".env.keys.")


def _must_be_encrypted(rules: NativeScanner, waived: dict[str, list[str]], path: str) -> bool:
    """Whether the pre-commit guard refuses the file ``path`` of the repository in plaintext."""
    from envdrift.scanner.ignores import PathForms

    file = Path.cwd() / path
    if not rules._is_env_file(file) or rules._is_clear_file(file):
        return False
    if rules._is_allowed_clear_file(file):
        return False
    # The scanner's own patterns by file name, as for a staged file, which the guard scans as
    # a scan path of its own: `packages/**` or `build/**` never matches one. The config's by
    # the repository path.
    if rules._matches_any(rules._ignore_patterns, Path(file.name), file.name):
        return False
    if rules._matches_any(rules._additional_ignore_patterns, Path(path), file.name):
        return False
    rule = "unencrypted-secret-file" if rules._is_secret_file(file) else "unencrypted-env-file"
    return not PathForms.of(PurePosixPath(path)).match(waived.get(rule, []))


def _blob_text(raw: bytes) -> str | None:
    """The text of a committed file as the guard reads a staged one: None when it scans none.

    That is a binary file, such as gpg's or age's output under an env-like name, and an
    empty one. UTF-16 text is read as text.
    """
    from envdrift.scanner.native import _decode_scannable_text

    text = _decode_scannable_text(raw)
    # Without the stray NULs of a text file, as the guard reads it.
    text = text.replace("\x00", "") if text is not None else ""
    return text if text.strip() else None


def _plaintext_in(rules: _PushRules, path: str, content: str) -> str | None:
    """How ``content``, the env file ``path`` in a commit, holds plaintext; None when it holds none.

    With no encryption marker, it is a plaintext file. With one, a value can still be in
    plaintext next to the encrypted ones: the file `lock --check` refuses as "partially
    encrypted, plaintext values remain", by the same test. A commit with such a file passed
    as encrypted, and went to the remote once a later commit had encrypted the value
    (#1168). A partial-encryption combined file is not judged so: its clear lines are meant
    to be plaintext, and `lock --check` skips it.
    """
    from envdrift.core.partial_encryption import content_has_plaintext_secret_value

    if not rules.scanner._is_encrypted(content):
        return f"holds the plaintext env file {path}"
    if (Path.cwd() / path).resolve() in rules.combined:
        return None
    if content_has_plaintext_secret_value(content, plain_keys=rules.plain_keys):
        return f"holds plaintext values in the partially encrypted env file {path}"
    return None


def _changed_files(commits: list[str]) -> list[tuple[str, str, str]]:
    """Each file the ``commits`` add or change, in git's order: its commit, path and blob.

    From one ``git diff-tree`` for all of them: a process for each commit made the first
    push of a long branch take seconds, and minutes on Windows. A merge is listed by what it
    changes itself (``-c``). git passes over a commit it cannot read with exit 0, so it
    lists every commit (``--always``), and one it did not list raises.
    """
    if not commits:
        return []
    options = ["-r", "-z", "--root", "-c", "--raw", "--no-abbrev", "--diff-filter=ACMR"]
    out = _git_bytes(["diff-tree", "--stdin", "--always", *options], commits)
    listed: list[str] = []
    changes: list[tuple[str, str, str]] = []
    # A commit, then for each of its files a line that starts with ":" and ends with the
    # blob and the status, and the path: each ends with a NUL.
    fields = iter(out.decode("utf-8", errors="replace").split("\0"))
    for field in fields:
        if field.startswith(":") and listed:
            changes.append((listed[-1], next(fields, ""), field.split()[-2]))
        elif field:
            listed.append(field)
    if listed != commits:
        raise PushRangeError("git diff-tree did not list every commit being pushed")
    return changes


# What ``git cat-file --batch`` writes before a blob's content: its name, type and size.
_BLOB_HEADER = re.compile(rb"\S+ blob (\d+)")


def _blobs(names: list[str]) -> dict[str, bytes]:
    """The content of each blob of ``names``, from one ``git cat-file --batch``.

    git answers ``<name> missing`` for one it cannot read, with exit 0: that raises.
    """
    names = list(dict.fromkeys(names))
    out = _git_bytes(["cat-file", "--batch"], names) if names else b""
    blobs: dict[str, bytes] = {}
    start = 0
    for name in names:
        end = out.find(b"\n", start)
        header = _BLOB_HEADER.fullmatch(out, start, max(end, start))
        if header is None:
            raise PushRangeError(f"git cat-file could not read the file {name}")
        start = end + 1 + int(header[1]) + 1
        blobs[name] = out[end + 1 : start - 1]
    return blobs


def _judged_paths(rules: _PushRules, changes: list[tuple[str, str, str]]) -> set[str]:
    """The paths of ``changes`` that are env files the pre-commit guard wants encrypted."""
    paths = dict.fromkeys(path for _, path, _ in changes)
    return {
        path
        for path in paths
        if not _is_key_file(path) and _must_be_encrypted(rules.scanner, rules.waived, path)
    }


def _file_problem(rules: _PushRules, path: str, raw: bytes | None) -> str | None:
    """Why the file ``path`` of a commit must not be pushed; None when it can be.

    ``raw`` is its content there when it is an env file to judge (``_judged_paths``).
    """
    if _is_key_file(path):
        return f"holds the private key file {path}"
    text = _blob_text(raw) if raw is not None else None
    return _plaintext_in(rules, path, text) if text is not None else None


def _commits_with_an_envfile(commits: list[str]) -> set[str]:
    """The ``commits`` that hold dotenvx's ``Envfile``, from one ``git cat-file``.

    In a project with one, dotenvx encrypts the ``_PLAIN`` keys too (``plain_keys_apply``).
    Today's checkout decided for every commit: a ``_PLAIN`` value left plain under an
    Envfile was let through once a later commit removed the file, and one that is plain by
    design was refused once a later commit added it. Any entry under the name counts.
    """
    from envdrift.integrations.dotenvx_keys import ENVFILE_NAME

    commits = list(dict.fromkeys(commits))
    if not commits:
        return set()
    names = [f"{commit}:{ENVFILE_NAME}" for commit in commits]
    answers = _git_bytes(["cat-file", "--batch-check"], names).decode("utf-8", "replace")
    lines = answers.splitlines()
    if len(lines) != len(commits):
        raise PushRangeError("git cat-file could not say which commits hold an Envfile")
    return {
        commit for commit, line in zip(commits, lines, strict=True) if not line.endswith(" missing")
    }


def _judged_in(rules: _PushRules, commit: str, with_envfile: set[str]) -> _PushRules:
    """``rules`` for the files of ``commit``: its own ``Envfile`` decides its ``_PLAIN`` keys."""
    return rules._replace(plain_keys=rules.plain_keys and commit not in with_envfile)


def plaintext_files_in_commits(commits: Iterable[str]) -> list[str]:
    """What each commit adds or changes that must not be pushed, one line per file.

    A dotenvx private key file, and an env file the pre-commit guard wants encrypted
    whose content in that commit is not, or not all of it (``_plaintext_in``). A merge is
    judged by what it changes itself.
    """
    rules = _env_file_rules()
    changes = _changed_files(list(commits))
    judged = _judged_paths(rules, changes)
    blobs = _blobs([blob for _, path, blob in changes if path in judged])
    read = [commit for commit, path, _ in changes if path in judged] if rules.plain_keys else []
    with_envfile = _commits_with_an_envfile(read)
    found: list[str] = []
    for commit, path, blob in changes:
        in_commit = _judged_in(rules, commit, with_envfile)
        problem = _file_problem(in_commit, path, blobs[blob] if path in judged else None)
        if problem is not None:
            found.append(f"commit {commit[:12]} {problem}")
    return list(dict.fromkeys(found))

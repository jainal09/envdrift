"""The commands envdrift prints name each path as one shell word (#1000).

Unquoted, ``Run: envdrift encrypt my dir/.env.production`` ran ``envdrift encrypt my``
with a second argument ``dir/.env.production``. A POSIX shell reads ``shlex.quote``;
cmd.exe and PowerShell read double quotes. Each test runs for both, by standing in for
the platform with ``envdrift.utils.shell._WINDOWS`` (``os.name`` is read by pathlib
too), and splits each printed command into the arguments the shell would pass. The
integration twin, ``test_printed_commands_e2e``, runs the printed commands for real.

Inside double quotes PowerShell still expands ``$HOME`` and cmd.exe ``%HOMEPATH%``, and
no quoting stops both, so on Windows a printed command that names such a word comes
with a note that says so. Each test runs for a path that needs none (``my dir``) and
one that needs it (``my $HOME dir``).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.encryption import EncryptionDetector
from envdrift.core.parser import EnvParser
from envdrift.encryption.sops import SOPSEncryptionBackend
from envdrift.scanner.base import EXIT_CRITICAL_FINDINGS, EXIT_HIGH_FINDINGS
from envdrift.scanner.native import NativeScanner
from envdrift.utils import shell
from envdrift.vault.base import SecretValue
from tests.helpers import run_printed
from tests.scanner.finding_paths_helpers import symlink

runner = CliRunner()

SPACED = Path("my dir") / ".env.production"
# PowerShell expands ``$HOME`` even in double quotes, so this path needs the note there.
DOLLAR = Path("my $HOME dir") / ".env.production"
# Wider than a terminal of 80 columns, with a space a line could be broken at.
LONG = Path("my " + "x" * 70) / ".env.production"
NARROW = 80

_SECRET = "API_KEY=" + "sk_" + "live_" + "abcdef1234567890\n"

_SOPS_FILE = (
    "DB_PASSWORD=ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n"
    "sops_age__list_0__map_recipient=age1abc\n"
    "sops_lastmodified=2026-06-01T00:00:00Z\n"
    "sops_mac=ENC[AES256_GCM,data:mac,iv:def,tag:ghi,type:str]\n"
    "sops_unencrypted_suffix=_unencrypted\n"
    "sops_version=3.13.1\n"
)

_IDENTITY = ["-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
_IDENTITY += ["-c", "commit.gpgsign=false"]


@pytest.fixture(params=["posix", "windows"])
def windows(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    """Stand in for the shell the user pastes into: POSIX, or cmd.exe and PowerShell."""
    on_windows = request.param == "windows"
    monkeypatch.setattr(shell, "_WINDOWS", on_windows)
    return on_windows


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The cwd, ``my project``, with ``my dir/`` and ``my $HOME dir/`` in it.

    Every printed path holds a space.
    """
    root = tmp_path / "my project"
    for path in (SPACED, DOLLAR):
        (root / path.parent).mkdir(parents=True)
    monkeypatch.chdir(root)
    return root


@pytest.fixture(params=[SPACED, DOLLAR], ids=["spaced", "dollar"])
def env_path(request: pytest.FixtureRequest) -> Path:
    """The file a printed command names: one a Windows shell keeps, one it changes."""
    return request.param


def _argv(command: str) -> list[str]:
    """The arguments a shell that keeps each character passes for ``command``.

    The POSIX single quotes and the Windows double quotes printed here both split this
    way: no printed word holds a backslash escape, and ``shlex`` expands no ``$``.
    """
    return shlex.split(command)


def _flat(text: str) -> str:
    return " ".join(text.split())


def _noted(text: str) -> bool:
    """Whether ``text`` warns that a Windows shell changes a name in its commands."""
    return "cmd.exe or PowerShell can change even in double quotes" in _flat(text)


def _needs_note(windows: bool, *names: object) -> bool:
    """Whether a command that names ``names`` must warn: on Windows, for a ``$`` in one."""
    return windows and any("$" in str(name) for name in names)


def _invoke(*args: str, columns: int = 250):
    return runner.invoke(app, list(args), env={"COLUMNS": str(columns)})


def _quoted_commands(text: str) -> list[str]:
    """The commands written in backticks in ``text``: not the characters the note names."""
    return [c for c in re.findall(r"`([^`]+)`", _flat(text)) if " " in c]


def _line_after(text: str, label: str) -> str:
    """What follows ``label`` on its line in ``text``."""
    for line in text.splitlines():
        if label in line:
            return line.split(label, 1)[1].strip()
    raise AssertionError(f"no line holds {label!r}:\n{text}")


@pytest.mark.parametrize(
    ("text", "posix", "windows_form"),
    [
        ("plain.env", "plain.env", "plain.env"),
        ("my dir/.env", "'my dir/.env'", '"my dir/.env"'),
        ("a&b.env", "'a&b.env'", '"a&b.env"'),
        ("it's.env", "'it'\"'\"'s.env'", '"it\'s.env"'),
        ("my $HOME app.env", "'my $HOME app.env'", '"my $HOME app.env"'),
    ],
)
def test_a_word_is_quoted_for_the_shell_it_is_pasted_into(
    windows: bool, text: str, posix: str, windows_form: str
) -> None:
    word = shell.shell_word(text)

    assert word == (windows_form if windows else posix)
    assert _argv(word) == [text]
    assert bool(shell.expansion_note(word)) is _needs_note(windows, text)


def test_a_path_that_starts_with_a_dash_is_named_from_the_current_folder(windows: bool) -> None:
    """``envdrift encrypt -prod.env`` reads ``-prod.env`` as an option."""
    assert _argv(shell.path_word(Path("-prod env"))) == [f"{os.curdir}{os.sep}-prod env"]


def test_a_double_quote_in_a_windows_word_comes_with_the_note(windows: bool) -> None:
    """A git ref can hold ``"``: doubled, cmd.exe and PowerShell 7 read it as one, but
    Windows PowerShell 5.1 drops it when it runs a program, so the command says to check."""
    word = shell.shell_word('release"blue')

    assert bool(shell.expansion_note(word)) is windows
    assert not shell.expansion_note(shell.shell_word("my dir/.env"))


def test_a_backslash_before_a_double_quote_is_doubled_too() -> None:
    """A Windows program reads a backslash before a double quote as escaping it.

    ``a\\"b`` came out as ``"a\\""b"``, which a program reads as ``a"b``. Doubled, two
    backslashes and ``""`` read as one backslash and one double quote.
    """
    assert shell.windows_word('a\\"b') == '"a\\\\""b"'
    assert shell.windows_word('a\\\\"b') == '"a\\\\\\\\""b"'


def test_the_double_quote_note_says_what_windows_powershell_5_1_needs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single quotes do not help there: 5.1 passes ``release"blue`` on as it is, and git
    reads ``releaseblue``. The note says to write ``\\"`` there, not only to check."""
    monkeypatch.setattr(shell, "_WINDOWS", True)

    note = " ".join(shell.expansion_note(shell.shell_word('release"blue')).split())

    assert "Windows PowerShell 5.1" in note
    assert 'write the name in single quotes with `\\"` for each double quote in it' in note
    # The note for `%` and `$` (put the name in single quotes) does not apply to it.
    assert not _noted(note)


def test_a_command_with_a_dollar_and_a_double_quote_gets_both_notes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shell, "_WINDOWS", True)

    note = shell.expansion_note(
        shell.shell_word("my $HOME app.env"), shell.shell_word('release"blue')
    )

    assert _noted(note)
    assert "Windows PowerShell 5.1" in note


def test_two_quoted_words_are_not_read_as_a_double_quote(windows: bool) -> None:
    """Joined, the closing quote of ``git -C "my repo"`` met the opening one of the name."""
    git = f"git -C {shell.path_word('my repo')}"

    assert shell.expansion_note(git, shell.path_word("my file.env")) == ""


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("git") is None,
    reason="runs the printed git command; Windows names cannot hold a '*'",
)
def test_guard_untrack_advice_untracks_only_the_file_it_names(project: Path) -> None:
    """A git newer than 2.43 read ``svc*/.env.keys`` as a pathspec that matched ``svc-other``."""
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    for folder in ("svc*", "svc-other"):
        (project / folder).mkdir()
        (project / folder / ".env.keys").write_text(
            "DOTENV_PRIVATE_KEY=" + "a" * 64 + "\n", encoding="utf-8"
        )
    subprocess.run(["git", "add", "--force", "--all"], cwd=project, check=True)

    findings = _guard_findings("svc*", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    assert "--literal-pathspecs" in _argv(untrack)
    ran = subprocess.run(_argv(untrack), cwd=project, capture_output=True, text=True)
    assert ran.returncode == 0, ran.stderr
    listed = subprocess.run(["git", "ls-files"], cwd=project, capture_output=True, text=True)
    assert listed.stdout == "svc-other/.env.keys\n"


def test_a_path_that_starts_with_a_colon_is_named_from_the_current_folder(windows: bool) -> None:
    """git reads a path that starts with ``:`` as pathspec magic: ``:(bogus)`` is refused."""
    assert _argv(shell.path_word(Path(":(x) env"))) == [f"{os.curdir}{os.sep}:(x) env"]


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("git") is None,
    reason="runs the printed git command; Windows names cannot hold a ':'",
)
def test_guard_untrack_advice_runs_for_a_path_git_reads_as_magic(project: Path) -> None:
    """``git rm --cached ':(bogus)/.env.keys'`` was refused: git read ``:(`` as pathspec magic."""
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    keys = Path(":(bogus)") / ".env.keys"
    keys.parent.mkdir()
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--force", "--", f":(literal){keys}"], cwd=project, check=True)

    findings = _guard_findings(".", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    ran = subprocess.run(_argv(untrack), cwd=project, capture_output=True, text=True)
    assert ran.returncode == 0, ran.stderr
    listed = subprocess.run(["git", "ls-files"], cwd=project, capture_output=True, text=True)
    assert listed.stdout == ""


def test_encrypt_check_advice_names_the_file_as_one_argument(
    windows: bool, project: Path, env_path: Path
) -> None:
    """The #1000 repro: ``Run: envdrift encrypt my dir/.env.production``."""
    env_path.write_text(_SECRET, encoding="utf-8")

    result = _invoke("encrypt", str(env_path), "--check")

    assert result.exit_code == 1, result.output
    assert _argv(_line_after(result.output, "Run:")) == ["envdrift", "encrypt", str(env_path)]
    assert _noted(result.output) is _needs_note(windows, env_path), result.output


@pytest.mark.parametrize(
    ("content", "flags"),
    [(_SECRET, []), (_SOPS_FILE + "LATE_SECRET=plaintext\n", ["--backend", "sops"])],
    ids=["dotenvx", "sops"],
)
def test_encrypt_check_advice_stays_on_one_line_in_a_narrow_terminal(
    windows: bool, project: Path, content: str, flags: list[str]
) -> None:
    """Rich broke the ``Run:`` line at the terminal's width, inside the quoted path."""
    LONG.parent.mkdir()
    LONG.write_text(content, encoding="utf-8")

    result = _invoke("encrypt", str(LONG), "--check", columns=NARROW)

    assert result.exit_code == 1, result.output
    assert _argv(_line_after(result.output, "Run:")) == ["envdrift", "encrypt", *flags, str(LONG)]


@pytest.mark.parametrize(("backend", "flags"), [("dotenvx", []), ("sops", ["--backend", "sops"])])
def test_the_recommendations_name_the_file_as_one_argument(
    windows: bool, project: Path, env_path: Path, backend: str, flags: list[str]
) -> None:
    env_path.write_text(_SECRET, encoding="utf-8")
    detector = EncryptionDetector()
    report = detector.analyze(EnvParser().parse(env_path))

    recommendations = detector.get_recommendations(report, backend=backend)

    (run,) = [r for r in recommendations if r.startswith("Run: ")]
    assert _argv(run.removeprefix("Run: ")) == ["envdrift", "encrypt", *flags, str(env_path)]
    notes = [r for r in recommendations if _noted(r)]
    assert len(notes) == _needs_note(windows, env_path), recommendations


def test_cross_backend_refusal_names_the_file_as_one_argument(
    windows: bool, project: Path, env_path: Path
) -> None:
    env_path.write_text(_SOPS_FILE, encoding="utf-8")

    result = _invoke("encrypt", str(env_path), "--backend", "dotenvx")

    assert result.exit_code == 1, result.output
    assert "envdrift decrypt" in _flat(result.output), result.output
    decrypt = next(c for c in _quoted_commands(result.output) if c.startswith("envdrift decrypt"))
    assert _argv(decrypt) == ["envdrift", "decrypt", str(env_path), "--backend", "sops"]
    assert _noted(result.output) is _needs_note(windows, env_path), result.output
    assert env_path.read_text(encoding="utf-8") == _SOPS_FILE


def _sops_backend(monkeypatch: pytest.MonkeyPatch) -> SOPSEncryptionBackend:
    """SOPS as found on PATH; the checks under test run before sops would."""
    backend = SOPSEncryptionBackend()
    monkeypatch.setattr(backend, "is_installed", lambda: True)

    def no_sops(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("sops must not run for an already-encrypted file")

    monkeypatch.setattr(backend, "_run", no_sops)
    return backend


def test_sops_plaintext_advice_names_the_file_as_one_argument(
    windows: bool, project: Path, env_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_path.write_text(_SOPS_FILE + "LATE_SECRET=plaintext\n", encoding="utf-8")

    result = _sops_backend(monkeypatch).encrypt(env_path)

    assert result.success is False
    commands = [_argv(c) for c in _quoted_commands(result.message)]
    assert commands == [
        ["sops", "edit", str(env_path)],
        ["envdrift", "decrypt", str(env_path)],
        ["envdrift", "encrypt", str(env_path)],
    ], result.message
    assert _noted(result.message) is _needs_note(windows, env_path), result.message


def test_sops_recipient_advice_names_the_file_as_one_argument(
    windows: bool, project: Path, env_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_path.write_text(_SOPS_FILE, encoding="utf-8")

    result = _sops_backend(monkeypatch).encrypt(env_path, age_recipients="age1newteammate")

    assert result.success is False
    rotate = next(c for c in _quoted_commands(result.message) if c.startswith("sops rotate"))
    assert _argv(rotate)[-1] == str(env_path), result.message
    assert _noted(result.message) is _needs_note(windows, env_path), result.message


class _Vault:
    def __init__(self, secrets: dict[str, str]) -> None:
        self.secrets = secrets

    def authenticate(self) -> None:
        return None

    def ensure_authenticated(self) -> None:
        return None

    def get_secret(self, name: str) -> SecretValue:
        return SecretValue(name=name, value=self.secrets[name])


def _verify_vault_fails(monkeypatch: pytest.MonkeyPatch, env_path: Path, columns: int = 250):
    """Run ``decrypt --verify-vault`` for ``env_path`` with a vault key that cannot decrypt it.

    dotenvx's verdict is replaced by the failure it gives a key that does not match; the
    CLI and the vault flow are real, the vault a stand-in.
    """
    from envdrift.integrations.dotenvx import DotenvxError, DotenvxWrapper

    def refuse(*_args: object, **_kwargs: object) -> int:
        raise DotenvxError("dotenvx decryption failed: could not decrypt API_TOKEN")

    vault = _Vault({"app-key": "DOTENV_PRIVATE_KEY_PRODUCTION=" + "b" * 64})
    monkeypatch.setattr("envdrift.vault.get_vault_client", lambda *_a, **_k: vault)
    monkeypatch.setattr(DotenvxWrapper, "is_installed", lambda _self: True)
    monkeypatch.setattr(DotenvxWrapper, "check_decryption", refuse)
    return _invoke(
        *["decrypt", str(env_path), "--verify-vault", "-p", "aws", "--region", "us-east-1"],
        *["--secret", "app-key"],
        columns=columns,
    )


def test_verify_vault_repair_commands_name_each_value_as_one_argument(
    windows: bool, project: Path, env_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``git restore`` and the re-encrypt step named ``my dir/.env.production`` unquoted."""
    (project / "envdrift.toml").write_text('[encryption]\nbackend = "dotenvx"\n', encoding="utf-8")
    env_path.write_text(
        'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n', encoding="utf-8"
    )

    result = _verify_vault_fails(monkeypatch, env_path)

    assert result.exit_code == 1, result.output
    assert "Vault key CANNOT decrypt this file!" in _flat(result.output)
    restore = _argv(_line_after(result.output, "1. Restore the encrypted file:"))
    sync = _argv(_line_after(result.output, "2. Restore vault key locally:"))
    encrypt = _argv(_line_after(result.output, "3. Re-encrypt with the vault key:"))
    # git reads the path literally, not as a pathspec that could name other files too.
    assert restore == ["git", "--literal-pathspecs", "restore", str(env_path)]
    assert sync[:4] == ["envdrift", "sync", "--force", "-c"]
    assert Path(sync[4]).resolve() == (project / "envdrift.toml").resolve()
    assert sync[5:] == ["-p", "aws", "--region", "us-east-1"]
    assert encrypt == ["envdrift", "encrypt", str(env_path)]
    assert _noted(result.output) is _needs_note(windows, env_path), result.output


def test_verify_vault_repair_commands_stay_on_one_line_in_a_narrow_terminal(
    windows: bool, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rich broke each repair command at the terminal's width, inside the quoted path."""
    (project / "envdrift.toml").write_text('[encryption]\nbackend = "dotenvx"\n', encoding="utf-8")
    LONG.parent.mkdir()
    LONG.write_text(
        'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n', encoding="utf-8"
    )

    result = _verify_vault_fails(monkeypatch, LONG, columns=NARROW)

    assert result.exit_code == 1, result.output
    restore = _argv(_line_after(result.output, "1. Restore the encrypted file:"))
    sync = _argv(_line_after(result.output, "2. Restore vault key locally:"))
    encrypt = _argv(_line_after(result.output, "3. Re-encrypt with the vault key:"))
    assert restore == ["git", "--literal-pathspecs", "restore", str(LONG)]
    assert Path(sync[4]).resolve() == (project / "envdrift.toml").resolve()
    assert sync[5:] == ["-p", "aws", "--region", "us-east-1"]
    assert encrypt == ["envdrift", "encrypt", str(LONG)]


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None or shutil.which("git") is None,
    reason="runs the printed git command in a POSIX shell",
)
def test_verify_vault_git_restore_runs_as_printed(
    project: Path, env_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The printed ``git restore`` restores the file it names, pasted into a shell."""
    committed = 'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n'
    env_path.write_text(committed, encoding="utf-8")
    for args in (["init", "-q"], ["add", "-A"], [*_IDENTITY, "commit", "-q", "-m", "base"]):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)
    env_path.write_text(committed.replace("QUJD", "WFla"), encoding="utf-8")

    result = _verify_vault_fails(monkeypatch, env_path)
    restore = _line_after(result.output, "1. Restore the encrypted file:")
    ran = subprocess.run(["sh", "-c", restore], cwd=project, capture_output=True, text=True)

    assert ran.returncode == 0, ran.stderr
    assert env_path.read_text(encoding="utf-8") == committed


_UNTRACK = re.compile(r"`(git (?:-C .+? )?--literal-pathspecs rm --cached -- [^`]+)`")


@pytest.mark.skipif(shutil.which("git") is None, reason="asks git whether it tracks the file")
def test_the_untrack_advice_for_a_tracked_keys_file_warns_about_its_name(
    windows: bool, project: Path, env_path: Path
) -> None:
    """encrypt and lock print a ``git rm --cached`` for a keys file git tracks (#1057).

    git runs in the keys file's folder, so the folder is a printed word too, and reads the
    name literally (#1123).
    """
    from envdrift.cli_commands.encryption import protect_keys_file

    keys = env_path.parent / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc\n", encoding="utf-8")
    for args in (["init", "-q"], ["add", "-A"], [*_IDENTITY, "commit", "-q", "-m", "base"]):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)

    problem = protect_keys_file(keys) or ""

    untrack = _UNTRACK.search(_flat(problem))
    assert untrack, problem
    argv = _argv(untrack.group(1))
    git = ["git", "-C", str(keys.parent), "--literal-pathspecs"]
    assert argv == [*git, "rm", "--cached", "--", keys.name], problem
    assert _noted(problem) is _needs_note(windows, keys), problem


@pytest.mark.skipif(shutil.which("git") is None, reason="asks git whether it tracks the link")
def test_the_untrack_advice_for_a_tracked_keys_link_warns_about_its_name(
    windows: bool, project: Path, env_path: Path, tmp_path: Path
) -> None:
    """The ``git rm --cached`` for a tracked link to a keys file carries the note too."""
    from envdrift.cli_commands.encryption import protect_keys_file

    target = tmp_path / "shared.keys"
    target.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc\n", encoding="utf-8")
    link = env_path.parent / ".env.keys"
    symlink(link, target)
    for args in (["init", "-q"], ["add", "-A"], [*_IDENTITY, "commit", "-q", "-m", "base"]):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)

    problem = protect_keys_file(link) or ""

    untrack = _UNTRACK.search(_flat(problem))
    assert untrack, problem
    argv = _argv(untrack.group(1))
    git = ["git", "-C", str(link.parent), "--literal-pathspecs"]
    assert argv == [*git, "rm", "--cached", "--", link.name], problem
    assert _noted(problem) is _needs_note(windows, link), problem


@pytest.mark.skipif(shutil.which("git") is None, reason="runs the printed git command")
@pytest.mark.parametrize("kind", ["file", "link"])
def test_the_untrack_advice_untracks_only_the_keys_file_it_names(
    project: Path, tmp_path: Path, kind: str
) -> None:
    """A git newer than 2.43 read ``[x].keys`` as a pathspec that matched ``x.keys`` too (#1123).

    The untrack advice of encrypt and lock named a keys file (or a link to one, the name of
    ``[vault.sync] env_keys_filename`` say) as a pathspec, so ``git rm --cached`` unstaged
    every tracked file the name fits as a pattern. git reads it literally now.
    """
    from envdrift.cli_commands.encryption import protect_keys_file

    keys = Path("svc") / "[x].keys"
    keys.parent.mkdir()
    (keys.parent / "x.keys").write_text("# another file the name fits\n", encoding="utf-8")
    if kind == "file":
        keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc\n", encoding="utf-8")
    else:
        target = tmp_path / "shared.keys"
        target.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=abc\n", encoding="utf-8")
        symlink(project / keys, target)
    for args in (["init", "-q"], ["add", "-A"], [*_IDENTITY, "commit", "-q", "-m", "base"]):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)

    problem = protect_keys_file(keys) or ""

    untrack = _UNTRACK.search(_flat(problem))
    assert untrack, problem
    assert _argv(untrack.group(1))[3] == "--literal-pathspecs", problem
    ran = run_printed(untrack.group(1), project)
    assert ran.returncode == 0, ran.stderr
    listed = subprocess.run(["git", "ls-files"], cwd=project, capture_output=True, text=True)
    assert listed.stdout == "svc/x.keys\n"


@pytest.mark.parametrize("env_name", ["my app.env", "my $HOME app.env"])
def test_init_next_command_names_each_argument_as_one_word(
    windows: bool, project: Path, env_name: str
) -> None:
    """``--schema my settings:Settings`` gave ``validate`` an extra argument."""
    Path(env_name).write_text("APP_NAME=shop\n", encoding="utf-8")
    (project / "my out").mkdir()

    result = _invoke("init", env_name, "--output", str(Path("my out") / "my settings.py"))

    assert result.exit_code == 0, result.output
    next_step = _line_after(result.output, "validate your .env against it —")
    assert _argv(next_step) == [
        *["envdrift", "validate", env_name, "--schema", "my settings:Settings"],
        *["--service-dir", "my out"],
    ]
    assert _noted(result.output) is _needs_note(windows, env_name), result.output


def test_init_next_command_stays_on_one_line_in_a_narrow_terminal(
    windows: bool, project: Path
) -> None:
    """Rich broke the suggested ``validate`` command at the terminal's width."""
    Path("my app.env").write_text("APP_NAME=shop\n", encoding="utf-8")
    LONG.parent.mkdir()

    result = _invoke(
        "init", "my app.env", "--output", str(LONG.parent / "settings.py"), columns=NARROW
    )

    assert result.exit_code == 0, result.output
    next_step = _line_after(result.output, "validate your .env against it —")
    assert _argv(next_step) == [
        *["envdrift", "validate", "my app.env", "--schema", "settings:Settings"],
        *["--service-dir", str(LONG.parent)],
    ]


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("base_ref", ["feature/a&b", "feature/$HOME"])
def test_guard_fetch_hint_names_the_base_ref_as_one_word(
    windows: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, base_ref: str
) -> None:
    """A base ref holding ``&`` split the suggested fetch in two."""
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", *_IDENTITY, "commit", "-q", "--allow-empty", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    monkeypatch.chdir(tmp_path)

    result = _invoke("guard", "--native-only", "--pr-base", base_ref)

    assert result.exit_code == 6, result.output
    fetch = next(c for c in _quoted_commands(result.output) if c.startswith("git fetch"))
    assert _argv(fetch) == ["git", "fetch", "origin", base_ref]
    assert _noted(result.output) is _needs_note(windows, base_ref), result.output


def _guard_findings(*args: str, exit_code: int = EXIT_HIGH_FINDINGS) -> dict[str, str]:
    """The description of each native finding ``guard --json`` reports, by rule."""
    result = _invoke("guard", "--native-only", "--json", *args)
    assert result.exit_code == exit_code, result.output
    return {f["rule_id"]: f["description"] for f in json.loads(result.output)["findings"]}


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_guard_findings_name_the_file_as_one_argument(
    windows: bool, project: Path, env_path: Path
) -> None:
    """Both commands a guard finding gives warn about a name a Windows shell changes.

    Native reports the resolved path of the folder it walks; guard shows it relative. The
    ``git rm --cached`` runs git in the key file's folder, which is the word that holds the
    name (#1122).
    """
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    env_path.write_text(_SECRET, encoding="utf-8")
    keys = env_path.parent / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--force", str(keys)], cwd=project, check=True)

    findings = _guard_findings(".", exit_code=EXIT_CRITICAL_FINDINGS)

    encrypt = next(c for c in _quoted_commands(findings["unencrypted-env-file"]))
    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    assert _argv(encrypt) == ["envdrift", "encrypt", str(env_path)]
    git = ["git", "-C", str(keys.parent), "--literal-pathspecs"]
    assert _argv(untrack) == [*git, "rm", "--cached", keys.name]
    for rule in ("unencrypted-env-file", "committed-private-key"):
        assert _noted(findings[rule]) is _needs_note(windows, env_path), findings[rule]


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("through", ["link", "linked folder"])
def test_guard_untrack_advice_names_the_file_git_tracks(
    windows: bool, project: Path, env_path: Path, through: str
) -> None:
    """Through a symlink, the key file's ``git rm --cached`` named a path git does not track.

    git tracks the file the link leads to, so ``git rm --cached alias/.env.keys`` matched no
    file, and the key stayed in the index. The command names that file, in its folder. Below
    a symlinked scan path guard shows the file through the link, and renamed the path the
    command named to that one, which git does not track either (#1122): the command now
    names the folder and the file apart, and guard renames neither.
    """
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    keys = env_path.parent / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--force", str(keys)], cwd=project, check=True)
    if through == "link":
        (project / "alias").mkdir()
        symlink(project / "alias" / ".env.keys", project / keys)
    else:
        symlink(project / "alias", project / keys.parent)

    findings = _guard_findings("alias", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    git = ["git", "-C", str(keys.parent), "--literal-pathspecs"]
    assert _argv(untrack) == [*git, "rm", "--cached", keys.name]
    note = _noted(findings["committed-private-key"])
    assert note is _needs_note(windows, keys), findings["committed-private-key"]


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_guard_staged_untrack_advice_names_the_staged_file(
    windows: bool, project: Path, env_path: Path
) -> None:
    """``guard --staged`` scans a copy of the key file: the command names the staged file.

    The copy is in a temporary folder, deleted after the scan, so the command runs git in
    the staged file's folder, never in the copy's (#1122).
    """
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    keys = env_path.parent / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--force", str(keys)], cwd=project, check=True)

    findings = _guard_findings("--staged", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    git = ["git", "-C", str(keys.parent), "--literal-pathspecs"]
    assert _argv(untrack) == [*git, "rm", "--cached", keys.name]
    note = _noted(findings["committed-private-key"])
    assert note is _needs_note(windows, keys), findings["committed-private-key"]


@pytest.mark.skipif(shutil.which("git") is None, reason="runs the printed git command")
def test_guard_staged_untrack_advice_runs_after_its_folder_is_deleted(project: Path) -> None:
    """A key file staged in a folder deleted since: git cannot enter that folder.

    ``git -C 'my svc'`` failed (``cannot change to 'my svc'``) and the key stayed staged, so the
    command runs git in the nearest folder that still exists and names the path below it.
    """
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    keys = Path("my svc") / ".env.keys"
    keys.parent.mkdir()
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--force", str(keys)], cwd=project, check=True)
    shutil.rmtree(keys.parent)

    findings = _guard_findings("--staged", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    assert _argv(untrack) == ["git", "--literal-pathspecs", "rm", "--cached", str(keys)]
    ran = run_printed(untrack, project)
    assert ran.returncode == 0, ran.stderr
    listed = subprocess.run(["git", "ls-files"], cwd=project, capture_output=True, text=True)
    assert listed.stdout == ""


@pytest.mark.skipif(shutil.which("git") is None, reason="runs the printed git command")
def test_guard_staged_untrack_advice_untracks_a_key_file_at_the_root(project: Path) -> None:
    """A staged key file in the working directory: git runs there, as it does for ``guard``."""
    subprocess.run(["git", "init", "-q"], cwd=project, check=True, capture_output=True)
    keys = project / ".env.keys"
    keys.write_text("DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "--force", ".env.keys"], cwd=project, check=True)

    findings = _guard_findings("--staged", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    assert _argv(untrack) == ["git", "--literal-pathspecs", "rm", "--cached", ".env.keys"]
    ran = run_printed(untrack, project)
    assert ran.returncode == 0, ran.stderr
    listed = subprocess.run(["git", "ls-files"], cwd=project, capture_output=True, text=True)
    assert listed.stdout == ""
    assert keys.exists()


@pytest.mark.skipif(shutil.which("git") is None, reason="runs the printed git command")
def test_guard_untrack_advice_untracks_a_key_file_in_a_submodule(
    project: Path, tmp_path: Path
) -> None:
    """git refuses a path inside a submodule from the superproject (#1122).

    Scanned from the superproject, the command named ``my sub/.env.keys``, which matched no
    file git tracks there, so the key stayed in the submodule's index. It runs git in the
    key file's folder, where git finds the submodule's repository.
    """
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    (upstream / ".env.keys").write_text(
        "DOTENV_PRIVATE_KEY_PRODUCTION=" + "a" * 64 + "\n", encoding="utf-8"
    )
    for args in (["init", "-q"], ["add", "--force", ".env.keys"], ["commit", "-q", "-m", "k"]):
        subprocess.run(["git", *_IDENTITY, *args], cwd=upstream, check=True, capture_output=True)
    allow_local = ["-c", "protocol.file.allow=always"]  # git refuses a local one otherwise
    for args in (["init", "-q"], [*allow_local, "submodule", "add", "-q", str(upstream), "my sub"]):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)

    findings = _guard_findings("my sub", exit_code=EXIT_CRITICAL_FINDINGS)

    untrack = next(c for c in _quoted_commands(findings["committed-private-key"]))
    git = ["git", "-C", "my sub", "--literal-pathspecs"]
    assert _argv(untrack) == [*git, "rm", "--cached", ".env.keys"]
    ran = run_printed(untrack, project)
    assert ran.returncode == 0, ran.stderr
    listed = subprocess.run(
        ["git", "ls-files"], cwd=project / "my sub", capture_output=True, text=True
    )
    assert listed.stdout == ""


def test_guard_warns_about_a_name_only_the_shown_path_holds(windows: bool, project: Path) -> None:
    """Scanned through ``link $HOME``, native names the real folder, which holds no ``$``.

    Guard shows the file below the link it was given, so its command names ``$HOME``:
    the note follows the name the command prints.
    """
    (project / "real").mkdir()
    (project / "real" / ".env").write_text(_SECRET, encoding="utf-8")
    symlink(project / "link $HOME", project / "real")

    description = _guard_findings("link $HOME")["unencrypted-env-file"]

    encrypt = next(c for c in _quoted_commands(description))
    assert _argv(encrypt) == ["envdrift", "encrypt", str(Path("link $HOME") / ".env")]
    assert _noted(description) is windows, description


def test_guard_drops_the_note_for_a_name_the_shown_path_no_longer_holds(
    windows: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``$`` in a folder above the cwd is in native's path, not in the one guard shows."""
    cwd = tmp_path / "Bob $HOME" / "proj"
    cwd.mkdir(parents=True)
    (cwd / ".env").write_text(_SECRET, encoding="utf-8")
    monkeypatch.chdir(cwd)

    description = _guard_findings(".")["unencrypted-env-file"]

    assert _argv(next(c for c in _quoted_commands(description))) == ["envdrift", "encrypt", ".env"]
    assert not _noted(description), description


@pytest.mark.parametrize(
    ("mirror_folder", "display"),
    [("mirror", Path("repo $HOME") / "app.env"), ("tmp $HOME", Path("app.env"))],
    ids=["gained", "lost"],
)
def test_a_staged_finding_warns_about_the_name_it_shows(
    windows: bool, tmp_path: Path, mirror_folder: str, display: Path
) -> None:
    """``guard --staged`` scans copies in a temporary folder and shows the staged paths.

    The note follows the path the command names once it is shown, not the copy's path.
    """
    from envdrift.cli_commands.guard import _remap_finding_paths
    from envdrift.scanner.base import AggregatedScanResult

    mirror_file = tmp_path / mirror_folder / "app.env"
    mirror_file.parent.mkdir()
    mirror_file.write_text(_SECRET, encoding="utf-8")
    scanned = NativeScanner().scan([mirror_file])
    result = AggregatedScanResult(
        results=[scanned],
        total_findings=len(scanned.findings),
        unique_findings=list(scanned.findings),
        scanners_used=["native"],
        total_duration_ms=1,
    )

    remapped = _remap_finding_paths(result, {mirror_file.resolve(): display})

    (description,) = [
        f.description for f in remapped.unique_findings if f.rule_id == "unencrypted-env-file"
    ]
    encrypt = next(c for c in _quoted_commands(description))
    assert _argv(encrypt) == ["envdrift", "encrypt", str(display)]
    assert _noted(description) is _needs_note(windows, display), description


def test_a_renamed_word_ends_with_the_note_it_needs(windows: bool) -> None:
    """The note of the old word goes, the new word's comes, and never twice."""
    plain, dollar = shell.path_word("app.env"), shell.path_word("my $HOME app.env")
    note = shell.expansion_note(dollar)
    assert bool(note) is windows

    # Renamed from the $ word to the plain one: the note it ended with goes.
    assert shell.renamed_note(f"Run `x {plain}`.{note}", dollar, plain) == f"Run `x {plain}`."
    # Renamed from the plain word to the $ word: the note comes, once.
    noted = f"Run `x {dollar}`.{note}"
    assert shell.renamed_note(f"Run `x {dollar}`.", plain, dollar) == noted
    assert shell.renamed_note(noted, plain, dollar) == noted

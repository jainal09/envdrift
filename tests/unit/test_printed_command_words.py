"""The commands envdrift prints name each path as one shell word (#1000).

Unquoted, ``Run: envdrift encrypt my dir/.env.production`` ran ``envdrift encrypt my``
with a second argument ``dir/.env.production``. A POSIX shell reads ``shlex.quote``;
cmd.exe and PowerShell read double quotes. Each test runs for both, by standing in for
the platform with ``envdrift.utils.shell._WINDOWS`` (``os.name`` is read by pathlib
too), and splits each printed command into the arguments the shell would pass. The
integration twin, ``test_printed_commands_e2e``, runs the printed commands for real.
"""

from __future__ import annotations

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
from envdrift.utils import shell
from envdrift.vault.base import SecretValue

runner = CliRunner()

SPACED = Path("my dir") / ".env.production"

_SOPS_FILE = (
    "DB_PASSWORD=ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n"
    "sops_age__list_0__map_recipient=age1abc\n"
    "sops_lastmodified=2026-06-01T00:00:00Z\n"
    "sops_mac=ENC[AES256_GCM,data:mac,iv:def,tag:ghi,type:str]\n"
    "sops_unencrypted_suffix=_unencrypted\n"
    "sops_version=3.13.1\n"
)


@pytest.fixture(params=["posix", "windows"])
def windows(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    """Stand in for the shell the user pastes into: POSIX, or cmd.exe and PowerShell."""
    on_windows = request.param == "windows"
    monkeypatch.setattr(shell, "_WINDOWS", on_windows)
    return on_windows


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The cwd, ``my project``, with ``my dir/`` in it: every printed path holds a space."""
    root = tmp_path / "my project"
    (root / "my dir").mkdir(parents=True)
    monkeypatch.chdir(root)
    return root


def _argv(command: str) -> list[str]:
    """The arguments a shell passes for ``command``.

    The POSIX single quotes and the Windows double quotes printed here both split this
    way: no printed word holds ``$``, a backtick or a backslash escape.
    """
    return shlex.split(command)


def _flat(text: str) -> str:
    return " ".join(text.split())


def _invoke(*args: str):
    return runner.invoke(app, list(args), env={"COLUMNS": "250"})


def _quoted_commands(text: str) -> list[str]:
    """The commands written in backticks in ``text``."""
    return re.findall(r"`([^`]+)`", _flat(text))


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
    ],
)
def test_a_word_is_quoted_for_the_shell_it_is_pasted_into(
    windows: bool, text: str, posix: str, windows_form: str
) -> None:
    word = shell.shell_word(text)

    assert word == (windows_form if windows else posix)
    assert _argv(word) == [text]


def test_a_path_that_starts_with_a_dash_is_named_from_the_current_folder(windows: bool) -> None:
    """``envdrift encrypt -prod.env`` reads ``-prod.env`` as an option."""
    assert _argv(shell.path_word(Path("-prod env"))) == [f"{os.curdir}{os.sep}-prod env"]


def test_encrypt_check_advice_names_the_file_as_one_argument(windows: bool, project: Path) -> None:
    """The #1000 repro: ``Run: envdrift encrypt my dir/.env.production``."""
    SPACED.write_text("API_KEY=" + "sk_" + "live_" + "abcdef1234567890\n", encoding="utf-8")

    result = _invoke("encrypt", str(SPACED), "--check")

    assert result.exit_code == 1, result.output
    assert _argv(_line_after(result.output, "Run:")) == ["envdrift", "encrypt", str(SPACED)]


@pytest.mark.parametrize(("backend", "flags"), [("dotenvx", []), ("sops", ["--backend", "sops"])])
def test_the_recommendations_name_the_file_as_one_argument(
    windows: bool, project: Path, backend: str, flags: list[str]
) -> None:
    SPACED.write_text("API_KEY=" + "sk_" + "live_" + "abcdef1234567890\n", encoding="utf-8")
    detector = EncryptionDetector()
    report = detector.analyze(EnvParser().parse(SPACED))

    recommendations = detector.get_recommendations(report, backend=backend)

    (run,) = [r for r in recommendations if r.startswith("Run: ")]
    assert _argv(run.removeprefix("Run: ")) == ["envdrift", "encrypt", *flags, str(SPACED)]


def test_cross_backend_refusal_names_the_file_as_one_argument(windows: bool, project: Path) -> None:
    SPACED.write_text(_SOPS_FILE, encoding="utf-8")

    result = _invoke("encrypt", str(SPACED), "--backend", "dotenvx")

    assert result.exit_code == 1, result.output
    assert "envdrift decrypt" in _flat(result.output), result.output
    decrypt = next(c for c in _quoted_commands(result.output) if c.startswith("envdrift decrypt"))
    assert _argv(decrypt) == ["envdrift", "decrypt", str(SPACED), "--backend", "sops"]
    assert SPACED.read_text(encoding="utf-8") == _SOPS_FILE


def _sops_backend(monkeypatch: pytest.MonkeyPatch) -> SOPSEncryptionBackend:
    """SOPS as found on PATH; the checks under test run before sops would."""
    backend = SOPSEncryptionBackend()
    monkeypatch.setattr(backend, "is_installed", lambda: True)

    def no_sops(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("sops must not run for an already-encrypted file")

    monkeypatch.setattr(backend, "_run", no_sops)
    return backend


def test_sops_plaintext_advice_names_the_file_as_one_argument(
    windows: bool, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    SPACED.write_text(_SOPS_FILE + "LATE_SECRET=plaintext\n", encoding="utf-8")

    result = _sops_backend(monkeypatch).encrypt(SPACED)

    assert result.success is False
    commands = [_argv(c) for c in _quoted_commands(result.message)]
    assert commands == [
        ["sops", "edit", str(SPACED)],
        ["envdrift", "decrypt", str(SPACED)],
        ["envdrift", "encrypt", str(SPACED)],
    ], result.message


def test_sops_recipient_advice_names_the_file_as_one_argument(
    windows: bool, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    SPACED.write_text(_SOPS_FILE, encoding="utf-8")

    result = _sops_backend(monkeypatch).encrypt(SPACED, age_recipients="age1newteammate")

    assert result.success is False
    rotate = next(c for c in _quoted_commands(result.message) if c.startswith("sops rotate"))
    assert _argv(rotate)[-1] == str(SPACED), result.message


class _Vault:
    def __init__(self, secrets: dict[str, str]) -> None:
        self.secrets = secrets

    def authenticate(self) -> None:
        return None

    def ensure_authenticated(self) -> None:
        return None

    def get_secret(self, name: str) -> SecretValue:
        return SecretValue(name=name, value=self.secrets[name])


def _verify_vault_fails(monkeypatch: pytest.MonkeyPatch):
    """Run ``decrypt --verify-vault`` for ``SPACED`` with a vault key that cannot decrypt it.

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
        *["decrypt", str(SPACED), "--verify-vault", "-p", "aws", "--region", "us-east-1"],
        *["--secret", "app-key"],
    )


def test_verify_vault_repair_commands_name_each_value_as_one_argument(
    windows: bool, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``git restore`` and the re-encrypt step named ``my dir/.env.production`` unquoted."""
    (project / "envdrift.toml").write_text('[encryption]\nbackend = "dotenvx"\n', encoding="utf-8")
    SPACED.write_text(
        'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n', encoding="utf-8"
    )

    result = _verify_vault_fails(monkeypatch)

    assert result.exit_code == 1, result.output
    assert "Vault key CANNOT decrypt this file!" in _flat(result.output)
    restore = _argv(_line_after(result.output, "1. Restore the encrypted file:"))
    sync = _argv(_line_after(result.output, "2. Restore vault key locally:"))
    encrypt = _argv(_line_after(result.output, "3. Re-encrypt with the vault key:"))
    assert restore == ["git", "restore", str(SPACED)]
    assert sync[:4] == ["envdrift", "sync", "--force", "-c"]
    assert Path(sync[4]).resolve() == (project / "envdrift.toml").resolve()
    assert sync[5:] == ["-p", "aws", "--region", "us-east-1"]
    assert encrypt == ["envdrift", "encrypt", str(SPACED)]


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None or shutil.which("git") is None,
    reason="runs the printed git command in a POSIX shell",
)
def test_verify_vault_git_restore_runs_as_printed(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The printed ``git restore`` restores the file it names, pasted into a shell."""
    committed = 'DOTENV_PUBLIC_KEY_PRODUCTION="03abc"\nAPI_TOKEN=encrypted:QUJD\n'
    SPACED.write_text(committed, encoding="utf-8")
    identity = ["-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
    identity += ["-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "-A"], [*identity, "commit", "-q", "-m", "base"]):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)
    SPACED.write_text(committed.replace("QUJD", "WFla"), encoding="utf-8")

    result = _verify_vault_fails(monkeypatch)
    restore = _line_after(result.output, "1. Restore the encrypted file:")
    ran = subprocess.run(["sh", "-c", restore], cwd=project, capture_output=True, text=True)

    assert ran.returncode == 0, ran.stderr
    assert SPACED.read_text(encoding="utf-8") == committed


def test_init_next_command_names_each_argument_as_one_word(windows: bool, project: Path) -> None:
    """``--schema my settings:Settings`` gave ``validate`` an extra argument."""
    Path("my app.env").write_text("APP_NAME=shop\n", encoding="utf-8")
    (project / "my out").mkdir()

    result = _invoke("init", "my app.env", "--output", str(Path("my out") / "my settings.py"))

    assert result.exit_code == 0, result.output
    next_step = _flat(result.output).split("validate your .env against it — ", 1)[1]
    assert _argv(next_step) == [
        *["envdrift", "validate", "my app.env", "--schema", "my settings:Settings"],
        *["--service-dir", "my out"],
    ]


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_guard_fetch_hint_names_the_base_ref_as_one_word(
    windows: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A base ref holding ``&`` split the suggested fetch in two."""
    identity = ["-c", "user.name=envdrift", "-c", "user.email=envdrift@example.invalid"]
    identity += ["-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", *identity, "commit", "-q", "--allow-empty", "-m", "base"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    monkeypatch.chdir(tmp_path)

    result = _invoke("guard", "--native-only", "--pr-base", "feature/a&b")

    assert result.exit_code == 6, result.output
    fetch = next(c for c in _quoted_commands(result.output) if c.startswith("git fetch"))
    assert _argv(fetch) == ["git", "fetch", "origin", "feature/a&b"]

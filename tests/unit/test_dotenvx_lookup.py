"""Looking for dotenvx changes nothing on disk, and fails on nothing (#1100 review)."""

from pathlib import Path

import pytest

from envdrift.integrations.dotenvx import DotenvxWrapper


def _found_as_a_virtual_environment(entry: str) -> bool:
    """Whether ``get_venv_bin_dir`` takes the ``sys.path`` entry for a virtual environment's."""
    parts = Path(entry).parts
    return (
        ".venv" in parts
        or "venv" in parts
        or ("uv" in parts and "tools" in parts)
        or ("pipx" in parts and "venvs" in parts)
    )


@pytest.fixture
def no_dotenvx(tmp_path, monkeypatch):
    """No virtual environment to find, no dotenvx anywhere, and a fresh user home."""
    import sys

    import envdrift.cli_commands.sync_run_helpers  # noqa: F401  # imported before sys.path shrinks

    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))  # the Windows user bin folder's root
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "no-binaries"))
    monkeypatch.chdir(tmp_path)  # no .venv here
    entries = [entry for entry in sys.path if not _found_as_a_virtual_environment(entry)]
    monkeypatch.setattr(sys, "path", entries)
    return home


def test_looking_for_dotenvx_creates_nothing_in_the_user_home(no_dotenvx: Path):
    """The lookup made ``~/.local/bin`` when it found no virtual environment.

    Since #1100, ``sync --check-decryption`` asks the wrapper at start-up, so a run that
    only reported the missing binary changed the user's home first.
    """
    from typer.testing import CliRunner

    from envdrift.cli import app

    assert DotenvxWrapper().is_installed() is False

    result = CliRunner().invoke(app, ["sync", "--check-decryption"])

    assert result.exit_code == 1, result.output
    assert "dotenvx is not installed" in " ".join(result.output.split())
    assert list(no_dotenvx.iterdir()) == []


def test_looking_for_dotenvx_does_not_fail_on_a_home_it_cannot_write(no_dotenvx: Path, monkeypatch):
    """Creating the folder raised, so sync crashed instead of reporting the missing binary."""
    blocked = no_dotenvx / "file"
    blocked.write_text("not a folder\n", encoding="utf-8")
    for name in ("HOME", "USERPROFILE", "APPDATA"):
        monkeypatch.setenv(name, str(blocked))

    assert DotenvxWrapper().is_installed() is False


@pytest.mark.parametrize(
    ("blocked", "auto_install"),
    [(False, False), (True, False), (True, True)],
    ids=["fresh-home", "home-it-cannot-write", "auto-install-to-a-home-it-cannot-write"],
)
def test_looking_for_sops_creates_nothing_and_fails_on_no_home(
    no_dotenvx: Path, monkeypatch, blocked: bool, auto_install: bool
):
    """The sops lookup made the user bin folder too, and crashed where it could not (#1185).

    ``encrypt`` with the sops backend asks whether sops is installed: it reports the missing
    binary, with the home as it was, and with no ``NotADirectoryError`` from a home that is
    a file. Nor from the auto-install, which made its folder outside the errors it reports.
    """
    from typer.testing import CliRunner

    from envdrift.cli import app

    if blocked:
        home = no_dotenvx / "file"
        home.write_text("not a folder\n", encoding="utf-8")
        for name in ("HOME", "USERPROFILE", "APPDATA"):
            monkeypatch.setenv(name, str(home))
    if auto_install:
        Path("envdrift.toml").write_text(
            "[encryption.sops]\nauto_install = true\n", encoding="utf-8"
        )
    Path(".env").write_text("API_TOKEN=value\n", encoding="utf-8")
    before = sorted(no_dotenvx.iterdir())

    result = CliRunner().invoke(app, ["encrypt", ".env", "--backend", "sops"])

    out = " ".join(result.output.split()).lower()
    assert result.exit_code == 1, result.output
    assert not isinstance(result.exception, OSError), repr(result.exception)
    assert "sops is not installed" in out
    assert ("auto-install failed" in out) is auto_install
    assert sorted(no_dotenvx.iterdir()) == before

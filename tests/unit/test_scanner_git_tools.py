"""Unit tests for git-secrets scanner integration."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from envdrift.scanner.base import FindingSeverity
from envdrift.scanner.git_secrets import (
    GitSecretsInstaller,
    GitSecretsInstallError,
    GitSecretsNotFoundError,
    GitSecretsScanner,
    _existing_binary,
    _get_git_secrets_commit,
    _installed_binary,
    _portable_pattern,
    get_venv_bin_dir,
)


@pytest.fixture
def no_installed_git_secrets():
    """Keep a git-secrets in this machine's install directory out of a test.

    ``_find_binary`` also looks where the installer puts git-secrets (#908), so on a machine whose
    venv holds one, a test that mocks "not installed" would find it.
    """
    with patch("envdrift.scanner.git_secrets._installed_binary", return_value=None):
        yield


@pytest.fixture(autouse=True)
def _posix_platform(monkeypatch):
    """Run these tests as on Linux, whatever runs them.

    They stub git-secrets at a POSIX path, with no extension. On Windows the lookup passes over
    such a file, a Bash script that runs there only as `git secrets`; the tests of that patch
    platform.system themselves.
    """
    monkeypatch.setattr(platform, "system", lambda: "Linux")


class TestGetVenvBinDir:
    """Tests for get_venv_bin_dir function."""

    def test_returns_venv_bin_when_virtual_env_set(self) -> None:
        """Test returns venv/bin when VIRTUAL_ENV is set."""
        with patch.dict("os.environ", {"VIRTUAL_ENV": "/path/to/venv"}):
            with patch("platform.system", return_value="Linux"):
                result = get_venv_bin_dir()
                assert result == Path("/path/to/venv/bin")

    def test_returns_venv_scripts_on_windows(self) -> None:
        """Test returns venv/Scripts on Windows."""
        with patch.dict("os.environ", {"VIRTUAL_ENV": "C:\\path\\to\\venv"}):
            with patch("platform.system", return_value="Windows"):
                result = get_venv_bin_dir()
                assert result == Path("C:\\path\\to\\venv/Scripts")

    def test_returns_local_bin_when_no_venv(self) -> None:
        """Test returns ~/.local/bin when no venv."""
        with patch.dict("os.environ", {}, clear=True):
            with patch("platform.system", return_value="Linux"):
                with patch("pathlib.Path.home", return_value=Path("/home/user")):
                    with patch("pathlib.Path.mkdir"):
                        result = get_venv_bin_dir()
                        assert result == Path("/home/user/.local/bin")

    def test_raises_on_windows_without_venv(self) -> None:
        """Test raises RuntimeError on Windows without venv."""
        import pytest

        with patch.dict("os.environ", {}, clear=True):
            with patch("platform.system", return_value="Windows"):
                with pytest.raises(RuntimeError, match="Cannot find suitable bin directory"):
                    get_venv_bin_dir()


class TestGitSecretsInstaller:
    """Tests for GitSecretsInstaller."""

    def test_install_returns_existing_when_already_installed(self) -> None:
        """Test install returns existing path when already installed."""
        with patch("shutil.which", return_value="/usr/local/bin/git-secrets"):
            installer = GitSecretsInstaller()
            result = installer.install()
            assert result == Path("/usr/local/bin/git-secrets")

    def test_install_homebrew_on_darwin(self) -> None:
        """Test install uses homebrew on macOS."""
        with patch("shutil.which") as mock_which:
            mock_which.side_effect = lambda x: (
                "/usr/local/bin/brew"
                if x == "brew"
                else ("/usr/local/bin/git-secrets" if x == "git-secrets" else None)
            )
            with patch("platform.system", return_value="Darwin"):
                with patch("subprocess.run") as mock_run:
                    mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
                    installer = GitSecretsInstaller()
                    result = installer.install(force=True)
                    assert result == Path("/usr/local/bin/git-secrets")


@pytest.mark.usefixtures("no_installed_git_secrets")
class TestGitSecretsScanner:
    """Tests for GitSecretsScanner."""

    def test_scanner_name(self) -> None:
        """Test scanner name property."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner.name == "git-secrets"

    def test_scanner_description(self) -> None:
        """Test scanner description property."""
        scanner = GitSecretsScanner(auto_install=False)
        assert "AWS" in scanner.description or "git-secrets" in scanner.description

    def test_is_installed_returns_false_when_not_found(self) -> None:
        """Test is_installed returns False when binary not found."""
        with patch("shutil.which", return_value=None), patch("subprocess.run") as mock_run:
            mock_run.side_effect = FileNotFoundError()
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.is_installed() is False

    def test_is_installed_returns_true_when_found(self) -> None:
        """Test is_installed returns True when binary is in PATH."""
        with patch("shutil.which", return_value="/usr/local/bin/git-secrets"):
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.is_installed() is True

    def test_scan_returns_error_when_not_installed(self) -> None:
        """Test scan returns error result when scanner not installed."""
        with patch("shutil.which", return_value=None), patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 1
            mock_run.return_value.stdout = ""
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.scan([Path()])
            assert result.error is not None
            assert "not found" in result.error.lower()

    def test_get_version_returns_none(self) -> None:
        """Test get_version returns None (git-secrets has no version flag)."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner.get_version() is None

    def test_detect_rule_type_aws_access_key(self) -> None:
        """Test _detect_rule_type correctly identifies AWS access keys."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("AKIAIOSFODNN7EXAMPLE") == "aws-access-key"
        assert scanner._detect_rule_type("ASIAIOSFODNN7EXAMPLE") == "aws-access-key"

    @pytest.mark.parametrize("prefix", ["A3TA", "A3T0", "AKIA", "ABIA", "ACCA", "ASIA"])
    def test_detect_rule_type_every_access_key_id_prefix(self, prefix: str) -> None:
        """Each access key ID prefix, with its 16 characters, is an AWS access key."""
        scanner = GitSecretsScanner(auto_install=False)
        key_id = prefix + "ABCDEFGHIJ" + "012345"
        assert scanner._detect_rule_type(f"AWS_KEY={key_id}") == "aws-access-key"
        assert scanner._detect_rule_type(f"{key_id},{key_id}") == "aws-access-key"

    @pytest.mark.parametrize(
        ("line", "expected"),
        [
            # A GCP region is not an AWS key: the letters "asia" alone must not make one.
            ("password=asia-northeast1", "password"),
            ("region=asia-south1", "generic-secret"),
            ("api_token=nakia", "token"),
            # An AWS prefix without the 16 characters after it is not a key ID either, nor is
            # one inside a longer run of key characters, nor in lower case.
            ("AWS_KEY=AKIA1234", "generic-secret"),
            ("AWS_KEY=" + "AKIA" + "ABCDEFGHIJ012345" + "EXTRA", "generic-secret"),
            ("AWS_KEY=" + "X" + "AKIA" + "ABCDEFGHIJ012345", "generic-secret"),
            ("AWS_KEY=akiaabcdefghij012345", "generic-secret"),
            # git-secrets flags IAM entity IDs too; they are identifiers, not credentials.
            ("AWS_USER=" + "AIDA" + "ABCDEFGHIJ012345", "generic-secret"),
            ("AWS_ROLE=" + "AROA" + "ABCDEFGHIJ012345", "generic-secret"),
        ],
    )
    def test_detect_rule_type_key_id_letters_alone_are_not_an_aws_key(
        self, line: str, expected: str
    ) -> None:
        """The type decides the severity, so only a real key ID is an AWS access key (CRITICAL)."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type(line) == expected

    def test_a_region_name_is_graded_as_a_password_not_as_an_aws_key(self, tmp_path: Path) -> None:
        """git-secrets flagged the line for its password pattern; "asia" must not raise it."""
        scanner = GitSecretsScanner(auto_install=False)
        region = scanner._create_finding("app.cfg", 1, "password=asia-northeast1", tmp_path)
        key = scanner._create_finding(
            "app.cfg", 2, "AWS_KEY=" + "AKIA" + "Z9Q8W7E6R5T4Y3U2", tmp_path
        )
        assert (region.rule_id, region.severity) == ("git-secrets-password", FindingSeverity.HIGH)
        assert (key.rule_id, key.severity) == (
            "git-secrets-aws-access-key",
            FindingSeverity.CRITICAL,
        )

    @pytest.mark.parametrize(
        ("line", "rule_id"),
        [
            # A line that names a key it does not hold: the word is no credential.
            ("private_key_path = /etc/ssl/private/server.pem", "private-key"),
            ("PRIVATE_KEY_FILE=./keys/dev.pem", "private-key"),
            ("private_key_id = 123", "private-key"),
            ("aws_secret_access_key_file = /root/.aws/credentials", "aws-secret-key"),
            ("secret_access_key_rotation_days = 90", "aws-secret-key"),
            # A 40-character value that belongs to another field of the same line.
            (
                "aws_secret_access_key_file=/root/.aws/credentials checksum="
                + "0123456789abcdef" * 2
                + "01234567",
                "aws-secret-key",
            ),
            (
                "secret_access_key_rotation_days=90 build_id="
                + "0123456789abcdef" * 2
                + "01234567",
                "aws-secret-key",
            ),
            # A long value that is an identifier or a fingerprint, not the key.
            ("private_key_id = " + "0123456789abcdef" * 4, "private-key"),
            ("private_key_fingerprint: " + "0123456789abcdef" * 4, "private-key"),
        ],
    )
    def test_a_line_that_only_names_a_key_is_not_critical(
        self, line: str, rule_id: str, tmp_path: Path
    ) -> None:
        """The type comes from the words in the line, so CRITICAL needs the key itself."""
        scanner = GitSecretsScanner(auto_install=False)

        finding = scanner._create_finding("app.cfg", 1, line, tmp_path)

        assert finding.rule_id == f"git-secrets-{rule_id}"
        assert finding.severity == FindingSeverity.HIGH

    @pytest.mark.parametrize(
        ("line", "rule_id"),
        [
            (
                "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
                "aws-secret-key",
            ),
            (
                '"secret_access_key": "' + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + 'CYEXAMPLEKEY"',
                "aws-secret-key",
            ),
            # The value follows the name directly, with or without spaces and quotes.
            (
                "aws_secret_access_key=" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
                "aws-secret-key",
            ),
            (
                'AWS_SECRET_ACCESS_KEY="' + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + 'CYEXAMPLEKEY"',
                "aws-secret-key",
            ),
            (
                "aws_secret_access_key: " + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
                "aws-secret-key",
            ),
            (
                "AWS_SECRET_KEY=" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
                "aws-secret-key",
            ),
            ("aws_secret=" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY", "aws-secret-key"),
            (
                "export AWS_SECRET_ACCESS_KEY=" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
                "aws-secret-key",
            ),
            # Puppet, Ruby and PHP assign with a hash rocket, which git-secrets' own AWS pattern
            # matches too, so the line it flags is graded like the one with ``=``.
            (
                "aws_secret_access_key => '" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY',",
                "aws-secret-key",
            ),
            (
                ':aws_secret_access_key => "' + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + 'CYEXAMPLEKEY"',
                "aws-secret-key",
            ),
            (
                "'secret_access_key' => '" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY',",
                "aws-secret-key",
            ),
            ("private_key => '" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3 + "'", "private-key"),
            ("-----BEGIN RSA PRIVATE KEY-----", "private-key"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "private-key"),
            ("private_key = " + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3, "private-key"),
            ("private_key=" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3, "private-key"),
            ('"private_key": "' + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3 + '"', "private-key"),
            ("PRIVATE_KEY='" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3 + "'", "private-key"),
        ],
    )
    def test_a_line_that_holds_the_key_is_critical(
        self, line: str, rule_id: str, tmp_path: Path
    ) -> None:
        scanner = GitSecretsScanner(auto_install=False)

        finding = scanner._create_finding("app.cfg", 1, line, tmp_path)

        assert finding.rule_id == f"git-secrets-{rule_id}"
        assert finding.severity == FindingSeverity.CRITICAL

    def test_detect_rule_type_password(self) -> None:
        """Test _detect_rule_type correctly identifies passwords."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("password=secret123") == "password"
        assert scanner._detect_rule_type("PASSWD=mypass") == "password"

    def test_detect_rule_type_token(self) -> None:
        """Test _detect_rule_type correctly identifies tokens."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("api_token=abc123") == "token"

    def test_detect_rule_type_api_key(self) -> None:
        """Test _detect_rule_type correctly identifies API keys."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("api_key=xyz789") == "api-key"
        assert scanner._detect_rule_type("APIKEY=abc") == "api-key"

    def test_detect_rule_type_private_key(self) -> None:
        """Test _detect_rule_type correctly identifies private keys."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("private_key=secret_value") == "private-key"

    def test_detect_rule_type_generic(self) -> None:
        """Test _detect_rule_type returns generic for unknown patterns."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("some_value=xyz") == "generic-secret"

    def test_get_rule_description(self) -> None:
        """Test _get_rule_description returns correct descriptions."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._get_rule_description("aws-access-key") == "AWS Access Key ID"
        assert scanner._get_rule_description("password") == "Password or Credential"
        assert scanner._get_rule_description("unknown") == "Secret Pattern Match"

    def test_extract_secret_aws_access_key(self) -> None:
        """Test _extract_secret extracts AWS access key."""
        scanner = GitSecretsScanner(auto_install=False)
        content = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        result = scanner._extract_secret(content)
        assert "AKIA" in result

    def test_extract_secret_with_quotes(self) -> None:
        """Test _extract_secret handles quoted values."""
        scanner = GitSecretsScanner(auto_install=False)
        content = 'password="mysecretpassword"'
        result = scanner._extract_secret(content)
        assert result == "mysecretpassword"

    @pytest.mark.parametrize(
        ("content", "value"),
        [
            (
                "aws_secret_access_key => '" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY',",
                None,
            ),
            (
                ':aws_secret_access_key => "' + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + 'CYEXAMPLEKEY"',
                None,
            ),
            ("'secret_access_key' => '" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY',", None),
            ("private_key => '" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3 + "'", None),
            ("password => 'hunter2hunter2'", "hunter2hunter2"),
        ],
    )
    def test_extract_secret_after_a_hash_rocket(self, content: str, value: str | None) -> None:
        """Puppet, Ruby and PHP assign with ``=>``: the value is the secret, not the ``>``."""
        scanner = GitSecretsScanner(auto_install=False)

        result = scanner._extract_secret(content)

        if value is None:
            value = content.split("=>")[1].strip(" ',\"")
        assert result == value
        assert result != ">"

    def test_extract_secret_truncates_long_content(self) -> None:
        """Test _extract_secret truncates long content without patterns."""
        scanner = GitSecretsScanner(auto_install=False)
        long_content = "x" * 100
        result = scanner._extract_secret(long_content)
        assert len(result) == 50

    def test_find_binary_uses_cached_path(self) -> None:
        """Test _find_binary returns cached path if available."""
        scanner = GitSecretsScanner(auto_install=False)
        scanner._binary_path = Path("/cached/git-secrets")
        with patch.object(Path, "exists", return_value=True):
            result = scanner._find_binary()
            assert result == Path("/cached/git-secrets")

    def test_install_method_returns_path(self) -> None:
        """Test install method returns installed path."""
        with patch.object(
            GitSecretsInstaller, "install", return_value=Path("/installed/git-secrets")
        ):
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.install()
            assert result == Path("/installed/git-secrets")

    def test_run_git_secrets_runs_the_binary_it_found(self, tmp_path: Path) -> None:
        """The binary _find_binary found runs, its directory first on the child's PATH (#908).

        PATH need not hold it, and git-secrets runs its `git secrets ...` providers through git.
        """
        binary = tmp_path / "bin" / "git-secrets"
        binary.parent.mkdir()
        binary.touch()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            scanner._binary_path = binary
            scanner._run_git_secrets(["--list"], tmp_path)

        assert mock_run.call_args[0][0] == [str(binary), "--list"]
        assert mock_run.call_args.kwargs["env"]["PATH"].split(os.pathsep)[0] == str(binary.parent)

    def test_run_git_secrets_falls_back_to_git_subcommand(self) -> None:
        """Test _run_git_secrets falls back to git subcommand."""
        with patch("shutil.which", return_value=None), patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            scanner._run_git_secrets(["--list"], Path("/tmp"))
            mock_run.assert_called_once()
            assert mock_run.call_args[0][0][0] == "git"
            assert mock_run.call_args[0][0][1] == "secrets"


class TestGitSecretsInstalledBinary:
    """A git-secrets in the installer's directory is found though PATH does not hold it (#908)."""

    def test_find_binary_finds_an_install_that_is_not_on_path(self, tmp_path: Path) -> None:
        """No `git secrets --list` probe and no second install: the installed binary is used."""
        installed = tmp_path / "git-secrets"
        installed.touch(mode=0o755)
        with (
            patch("shutil.which", return_value=None),
            patch("envdrift.scanner.git_secrets.get_venv_bin_dir", return_value=tmp_path),
            patch("platform.system", return_value="Linux"),
            patch("subprocess.run") as mock_run,
        ):
            scanner = GitSecretsScanner(auto_install=True)
            assert scanner._find_binary() == installed
        mock_run.assert_not_called()

    def test_install_finds_an_install_that_is_not_on_path(self, tmp_path: Path) -> None:
        """The installer does not clone and build again over the git-secrets it put there."""
        installed = tmp_path / "git-secrets"
        installed.touch(mode=0o755)
        with (
            patch("shutil.which", return_value=None),
            patch("envdrift.scanner.git_secrets.get_venv_bin_dir", return_value=tmp_path),
            patch("platform.system", return_value="Linux"),
            patch("subprocess.run") as mock_run,
        ):
            assert GitSecretsInstaller().install() == installed
        mock_run.assert_not_called()

    def test_no_install_directory_means_no_installed_binary(self) -> None:
        """Windows without a venv has no install directory: the lookup moves on."""
        with patch(
            "envdrift.scanner.git_secrets.get_venv_bin_dir",
            side_effect=RuntimeError("Cannot find suitable bin directory for installation"),
        ):
            assert _installed_binary() is None

    def test_an_empty_install_directory_has_no_installed_binary(self, tmp_path: Path) -> None:
        with patch("envdrift.scanner.git_secrets.get_venv_bin_dir", return_value=tmp_path):
            assert _installed_binary() is None

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows has no execute permission")
    def test_a_file_that_cannot_run_is_no_installed_binary(self, tmp_path: Path) -> None:
        """As shutil.which() passes one over on PATH: the scanner cannot run it, so it reinstalls."""
        (tmp_path / "git-secrets").write_text("#!/usr/bin/env bash\n")
        (tmp_path / "git-secrets").chmod(0o644)
        with patch("envdrift.scanner.git_secrets.get_venv_bin_dir", return_value=tmp_path):
            assert _installed_binary() is None

    @pytest.mark.skipif(
        sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
        reason="Windows has no execute permission; root reads any file",
    )
    def test_a_file_this_user_cannot_read_is_no_installed_binary(self, tmp_path: Path) -> None:
        """Bash reads the script it runs: one this user may run but not read cannot run either."""
        (tmp_path / "git-secrets").write_text("#!/usr/bin/env bash\n")
        (tmp_path / "git-secrets").chmod(0o311)
        with patch("envdrift.scanner.git_secrets.get_venv_bin_dir", return_value=tmp_path):
            assert _installed_binary() is None

    def test_windows_has_no_installed_binary(self, tmp_path: Path) -> None:
        """git-secrets is a Bash script: Windows runs it only as `git secrets`, not by its path.

        The extensionless script in the venv's Scripts was taken for a binary to run, and
        install() returned it instead of saying Windows has no automatic install.
        """
        (tmp_path / "git-secrets").touch(mode=0o755)
        with (
            patch("platform.system", return_value="Windows"),
            patch("envdrift.scanner.git_secrets.get_venv_bin_dir", return_value=tmp_path),
        ):
            assert _installed_binary() is None

    def test_windows_passes_over_the_bash_script_on_path(self, tmp_path: Path) -> None:
        """shutil.which() of Python 3.12 matches the extensionless script, which Windows cannot run.

        upstream's install.ps1 puts that script on PATH: it was run as a program, and every scan
        failed. A wrapper with an extension Windows runs is still used.
        """
        with patch("platform.system", return_value="Windows"):
            with patch("shutil.which", return_value=str(tmp_path / "git-secrets")):
                assert _existing_binary() is None
            with patch("shutil.which", return_value=str(tmp_path / "git-secrets.cmd")):
                assert _existing_binary() == tmp_path / "git-secrets.cmd"

    @pytest.mark.parametrize("suffix", [".ps1", ".vbs", ".js"])
    def test_windows_runs_git_secrets_past_a_script_that_needs_an_interpreter(
        self, tmp_path: Path, suffix: str
    ) -> None:
        """PATHEXT can list .ps1 or .vbs: such a match was run as a program, and each scan failed.

        Windows starts only a program or a batch file. git-secrets now runs as `git secrets`.
        """
        with (
            patch("platform.system", return_value="Windows"),
            patch("shutil.which", return_value=str(tmp_path / f"git-secrets{suffix}")),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner()
            assert scanner._find_binary() == Path("git-secrets-subcommand")
            scanner._run_git_secrets(["--scan"], tmp_path)
        assert mock_run.call_args.args[0] == ["git", "secrets", "--scan"]

    def test_windows_reads_an_extension_in_any_case(self, tmp_path: Path) -> None:
        """Windows extensions have no case: GIT-SECRETS.EXE is a program to run."""
        with (
            patch("platform.system", return_value="Windows"),
            patch("shutil.which", return_value=str(tmp_path / "GIT-SECRETS.EXE")),
        ):
            assert _existing_binary() == tmp_path / "GIT-SECRETS.EXE"

    @pytest.mark.skipif(sys.platform == "win32", reason="~/.local/bin is a POSIX install directory")
    def test_an_install_creates_the_install_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The installer's call creates ~/.local/bin, which ``make install`` writes to."""
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert get_venv_bin_dir() == tmp_path / ".local" / "bin"
        assert (tmp_path / ".local" / "bin").is_dir()

    @pytest.mark.skipif(sys.platform == "win32", reason="~/.local/bin is a POSIX install directory")
    def test_a_lookup_does_not_create_the_install_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only an install creates ~/.local/bin: looking for git-secrets there does not."""
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert _installed_binary() is None
        assert not (tmp_path / ".local").exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="~/.local/bin is a POSIX install directory")
    def test_an_install_directory_it_cannot_look_in_has_no_installed_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An OSError while looking in the install directory means no binary there, not a crash.

        The home directory's name is too long for the filesystem, so looking in it fails with
        ENAMETOOLONG: like a home directory the user may not read, it is neither missing nor a
        file. The lookup used to create ~/.local/bin and raised that error out of is_installed().
        """
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path / ("x" * 300)))
        assert _installed_binary() is None


class TestGitSecretsParseOutput:
    """Tests for git-secrets output parsing."""

    def test_parse_output_with_findings(self) -> None:
        """Test _parse_output correctly parses finding lines."""
        scanner = GitSecretsScanner(auto_install=False)
        output = "test.env:5:AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        findings = scanner._parse_output(output, Path("/repo"))
        assert len(findings) == 1
        assert findings[0].line_number == 5
        assert "AKIA" in findings[0].secret_preview or "AKIA" in findings[0].description

    def test_parse_output_with_commit_sha(self) -> None:
        """Test _parse_output handles history scan output with commit."""
        scanner = GitSecretsScanner(auto_install=False)
        output = "abc123def:test.env:10:password=secret\n"
        findings = scanner._parse_output(output, Path("/repo"))
        assert len(findings) == 1
        assert findings[0].commit_sha == "abc123def"

    def test_parse_output_ignores_non_finding_lines(self) -> None:
        """Test _parse_output ignores lines without proper format."""
        scanner = GitSecretsScanner(auto_install=False)
        output = "Some informational message\ntest.env:5:secret=value\nAnother message\n"
        findings = scanner._parse_output(output, Path("/repo"))
        # Should only find the properly formatted line
        assert len(findings) >= 1

    def test_parse_output_empty_string(self) -> None:
        """Test _parse_output handles empty output."""
        scanner = GitSecretsScanner(auto_install=False)
        findings = scanner._parse_output("", Path("/repo"))
        assert findings == []


class TestScanCapturesStderrFindings:
    """Regression tests for issue #322.

    git-secrets writes its ``path:line:content`` finding lines to STDERR (with a
    non-zero exit code and an ``[ERROR] Matched...`` trailer), leaving stdout
    empty. ``scan()`` must therefore recover findings from stderr.
    """

    def test_scan_parses_findings_from_stderr_with_empty_stdout(self, tmp_path: Path) -> None:
        """Findings emitted on stderr (stdout empty) are captured by scan().

        Mirrors real git-secrets output: rc=1, empty stdout, finding +
        ``[ERROR]`` trailer on stderr. No mock is used for the stderr-parsing
        logic under test - only the subprocess invocation is replaced with the
        exact bytes a real git-secrets run emits.
        """
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        leak = repo / "leak.txt"
        leak.write_text("AWS_KEY=AKIAZ9Q8W7E6R5T4Y3U2\n")

        scanner = GitSecretsScanner(auto_install=False)
        # The logic under test is stderr parsing, not binary discovery. Stub
        # _find_binary so the test does not depend on git-secrets being
        # installed in the environment (it is absent in CI).
        binary = Path("git-secrets-subcommand")

        def fake_run(args: list[str], cwd: Path) -> MagicMock:
            # --list / --register-aws bookkeeping calls succeed quietly.
            if "--scan" not in args:
                return MagicMock(returncode=0, stdout="", stderr="")
            # Real git-secrets: finding on STDERR, empty stdout, rc=1.
            return MagicMock(
                returncode=1,
                stdout="",
                stderr=(
                    "leak.txt:1:AWS_KEY=AKIAZ9Q8W7E6R5T4Y3U2\n"
                    "\n[ERROR] Matched one or more prohibited patterns\n"
                ),
            )

        with (
            patch.object(scanner, "_find_binary", return_value=binary),
            patch.object(scanner, "_run_git_secrets", side_effect=fake_run),
        ):
            result = scanner.scan([repo])

        assert result.error is None
        assert len(result.findings) == 1, (
            f"expected stderr finding to be captured, got {result.findings}"
        )
        finding = result.findings[0]
        assert finding.line_number == 1
        assert finding.rule_id == "git-secrets-aws-access-key"

    def test_scan_does_not_duplicate_when_both_streams_have_finding(self, tmp_path: Path) -> None:
        """Identical findings on stdout and stderr are de-duplicated."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        (repo / "leak.txt").write_text("AWS_KEY=AKIAZ9Q8W7E6R5T4Y3U2\n")

        scanner = GitSecretsScanner(auto_install=False)
        # Stub binary discovery; the dedup logic under test is independent of
        # whether git-secrets is installed in the environment (absent in CI).
        binary = Path("git-secrets-subcommand")
        line = "leak.txt:1:AWS_KEY=AKIAZ9Q8W7E6R5T4Y3U2\n"

        def fake_run(args: list[str], cwd: Path) -> MagicMock:
            if "--scan" not in args:
                return MagicMock(returncode=0, stdout="", stderr="")
            return MagicMock(returncode=1, stdout=line, stderr=line)

        with (
            patch.object(scanner, "_find_binary", return_value=binary),
            patch.object(scanner, "_run_git_secrets", side_effect=fake_run),
        ):
            result = scanner.scan([repo])

        assert len(result.findings) == 1


class TestScanEngineIntegration:
    """Tests for scanner integration with ScanEngine."""

    def test_engine_can_use_git_secrets(self) -> None:
        """Test ScanEngine can be configured to use git-secrets."""
        from envdrift.scanner.engine import GuardConfig

        config = GuardConfig(
            use_native=False,
            use_gitleaks=False,
            use_git_secrets=True,
        )
        assert config.use_git_secrets is True

    def test_config_from_dict_parses_git_secrets(self) -> None:
        """Test GuardConfig.from_dict correctly parses git-secrets."""
        from envdrift.scanner.engine import GuardConfig

        config_dict = {
            "guard": {
                "scanners": ["native", "git-secrets"],
            }
        }
        config = GuardConfig.from_dict(config_dict)
        assert config.use_native is True
        assert config.use_git_secrets is True
        assert config.use_gitleaks is False

    def test_config_from_dict_without_guard_section(self) -> None:
        """Test GuardConfig.from_dict handles missing guard section."""
        from envdrift.scanner.engine import GuardConfig

        config_dict = {}
        config = GuardConfig.from_dict(config_dict)
        # Should use defaults
        assert config.use_native is True

    def test_config_all_scanners_disabled(self) -> None:
        """Test GuardConfig with all scanners disabled."""
        from envdrift.scanner.engine import GuardConfig

        config = GuardConfig(
            use_native=False,
            use_gitleaks=False,
            use_trufflehog=False,
            use_detect_secrets=False,
            use_kingfisher=False,
            use_git_secrets=False,
        )
        assert config.use_native is False
        assert config.use_git_secrets is False


# ---------------------------------------------------------------------------
# Installer path coverage (lines 134-238)
# ---------------------------------------------------------------------------


class TestGitSecretsInstallerPaths:
    """Tests for GitSecretsInstaller installation paths."""

    def test_install_linux_uses_from_source(self) -> None:
        """Test install delegates to _install_from_source on Linux."""
        with (
            patch("shutil.which", return_value=None),
            patch("platform.system", return_value="Linux"),
            patch.object(
                GitSecretsInstaller,
                "_install_from_source",
                return_value=Path("/usr/local/bin/git-secrets"),
            ) as mock_src,
        ):
            installer = GitSecretsInstaller()
            result = installer.install(force=True)
            mock_src.assert_called_once()
            assert result == Path("/usr/local/bin/git-secrets")

    def test_install_unsupported_platform_raises(self) -> None:
        """Test install raises GitSecretsInstallError on unsupported platforms."""
        with (
            patch("shutil.which", return_value=None),
            patch("platform.system", return_value="FreeBSD"),
        ):
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="not supported"):
                installer.install(force=True)

    def test_install_homebrew_no_brew_raises(self) -> None:
        """Test _install_homebrew raises when brew is not in PATH."""
        with patch("shutil.which", return_value=None):
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="Homebrew not found"):
                installer._install_homebrew()

    def test_install_homebrew_already_installed_in_stderr(self) -> None:
        """Test _install_homebrew handles 'already installed' message in stderr."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: (
                "/usr/local/bin/brew"
                if x == "brew"
                else ("/usr/local/bin/git-secrets" if x == "git-secrets" else None)
            )
            mock_run.return_value = MagicMock(
                returncode=1, stdout="", stderr="Warning: git-secrets already installed"
            )
            installer = GitSecretsInstaller()
            result = installer._install_homebrew()
            assert result == Path("/usr/local/bin/git-secrets")

    def test_install_homebrew_already_installed_in_stdout(self) -> None:
        """Test _install_homebrew handles 'already installed' message in stdout."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: (
                "/usr/local/bin/brew"
                if x == "brew"
                else ("/usr/local/bin/git-secrets" if x == "git-secrets" else None)
            )
            mock_run.return_value = MagicMock(
                returncode=1, stdout="git-secrets already installed", stderr=""
            )
            installer = GitSecretsInstaller()
            result = installer._install_homebrew()
            assert result == Path("/usr/local/bin/git-secrets")

    def test_install_homebrew_nonzero_no_already_installed_raises(self) -> None:
        """Test _install_homebrew raises when brew fails without 'already installed'."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: "/usr/local/bin/brew" if x == "brew" else None
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="Some brew error")
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="Homebrew installation failed"):
                installer._install_homebrew()

    def test_install_homebrew_binary_not_found_after_install_raises(self) -> None:
        """Test _install_homebrew raises when git-secrets is absent after install."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: "/usr/local/bin/brew" if x == "brew" else None
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="not found after installation"):
                installer._install_homebrew()

    def test_install_homebrew_timeout_raises(self) -> None:
        """Test _install_homebrew raises GitSecretsInstallError on timeout."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: "/usr/local/bin/brew" if x == "brew" else None
            mock_run.side_effect = subprocess.TimeoutExpired(cmd=["brew"], timeout=300)
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="timed out"):
                installer._install_homebrew()

    def test_install_homebrew_subprocess_error_raises(self) -> None:
        """Test _install_homebrew raises GitSecretsInstallError on SubprocessError."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: "/usr/local/bin/brew" if x == "brew" else None
            mock_run.side_effect = subprocess.SubprocessError("pipe broken")
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="Homebrew installation failed"):
                installer._install_homebrew()

    def test_install_from_source_no_git_raises(self) -> None:
        """Test _install_from_source raises when git is not installed."""
        with patch("shutil.which", return_value=None):
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="git not found"):
                installer._install_from_source()

    def test_install_from_source_no_make_raises(self) -> None:
        """Test _install_from_source raises when make is not installed."""
        with patch("shutil.which") as mock_which:
            mock_which.side_effect = lambda x: "/usr/bin/git" if x == "git" else None
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="make not found"):
                installer._install_from_source()

    def test_install_from_source_success(self, tmp_path: Path) -> None:
        """Test _install_from_source returns the installed binary path."""
        fake_bin = tmp_path / "bin" / "git-secrets"
        fake_bin.parent.mkdir()
        fake_bin.touch()
        with (
            patch("shutil.which") as mock_which,
            patch("subprocess.run") as mock_run,
            patch(
                "envdrift.scanner.git_secrets.get_venv_bin_dir",
                return_value=tmp_path / "bin",
            ),
        ):
            mock_which.side_effect = lambda x: (
                "/usr/bin/git" if x == "git" else ("/usr/bin/make" if x == "make" else None)
            )
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            installer = GitSecretsInstaller()
            result = installer._install_from_source()
            assert result == fake_bin

    def test_install_from_source_found_in_system_path(self, tmp_path: Path) -> None:
        """Test _install_from_source falls back to shutil.which when binary missing from target dir."""
        with (
            patch("shutil.which") as mock_which,
            patch("subprocess.run") as mock_run,
            patch(
                "envdrift.scanner.git_secrets.get_venv_bin_dir",
                return_value=tmp_path / "bin",
            ),
        ):
            mock_which.side_effect = lambda x: (
                "/usr/bin/git"
                if x == "git"
                else (
                    "/usr/bin/make"
                    if x == "make"
                    else ("/usr/local/bin/git-secrets" if x == "git-secrets" else None)
                )
            )
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            installer = GitSecretsInstaller()
            result = installer._install_from_source()
            assert result == Path("/usr/local/bin/git-secrets")

    def test_install_from_source_binary_not_found_raises(self, tmp_path: Path) -> None:
        """Test _install_from_source raises when binary cannot be located after build."""
        with (
            patch("shutil.which") as mock_which,
            patch("subprocess.run") as mock_run,
            patch(
                "envdrift.scanner.git_secrets.get_venv_bin_dir",
                return_value=tmp_path / "bin",
            ),
        ):
            mock_which.side_effect = lambda x: (
                "/usr/bin/git" if x == "git" else ("/usr/bin/make" if x == "make" else None)
            )
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="not found after installation"):
                installer._install_from_source()

    def test_install_from_source_called_process_error_raises(self) -> None:
        """Test _install_from_source raises on CalledProcessError from git/make."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: (
                "/usr/bin/git" if x == "git" else ("/usr/bin/make" if x == "make" else None)
            )
            mock_run.side_effect = subprocess.CalledProcessError(1, "git", stderr="clone failed")
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="Installation failed"):
                installer._install_from_source()

    def test_install_from_source_timeout_raises(self) -> None:
        """Test _install_from_source raises on TimeoutExpired from git/make."""
        with patch("shutil.which") as mock_which, patch("subprocess.run") as mock_run:
            mock_which.side_effect = lambda x: (
                "/usr/bin/git" if x == "git" else ("/usr/bin/make" if x == "make" else None)
            )
            mock_run.side_effect = subprocess.TimeoutExpired(cmd=["git"], timeout=120)
            installer = GitSecretsInstaller()
            with pytest.raises(GitSecretsInstallError, match="timed out"):
                installer._install_from_source()

    @pytest.mark.skipif(sys.platform == "win32", reason="~/.local/bin is a POSIX install directory")
    def test_install_from_source_reports_a_filesystem_error_as_an_install_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The scanner's auto-install reports a GitSecretsInstallError: an OSError escaped it.

        The home directory is a file, so ~/.local/bin, where the install goes, cannot be made.
        """
        home = tmp_path / "home"
        home.write_text("a file, not a directory")
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
        monkeypatch.setenv("HOME", str(home))
        with (
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            with pytest.raises(GitSecretsInstallError, match="Installation failed") as raised:
                GitSecretsInstaller()._install_from_source()
        assert isinstance(raised.value.__cause__, NotADirectoryError), "not ~/.local/bin's error"

    def test_install_from_source_reports_a_temporary_directory_it_cannot_make(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The clone goes in a temporary directory, whose OSError escaped the auto-install too."""
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "missing"))
        with (
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            with pytest.raises(GitSecretsInstallError, match="Installation failed") as raised:
                GitSecretsInstaller()._install_from_source()
        assert isinstance(raised.value.__cause__, FileNotFoundError), "not the temp directory's"
        mock_run.assert_not_called()  # nothing was cloned

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows has no execute permission")
    def test_an_install_over_a_write_only_file_can_run(self, tmp_path: Path) -> None:
        """``cp -f`` keeps the mode 0200 of the file it writes over, and no one could read it.

        Execute was added only where read was allowed, so nothing was, and the installer returned
        a git-secrets that could not run.
        """
        (tmp_path / "git-secrets").write_text("#!/usr/bin/env bash\n")
        (tmp_path / "git-secrets").chmod(0o200)
        installed = GitSecretsInstaller()._installed_script(tmp_path)
        assert installed == tmp_path / "git-secrets"
        assert os.access(installed, os.R_OK | os.X_OK), (
            "the install left a git-secrets that cannot run"
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows has no execute permission")
    def test_an_install_that_still_cannot_run_is_an_install_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """As on a file system mounted noexec, or one that ignores chmod: the install fails loud."""
        (tmp_path / "git-secrets").write_text("#!/usr/bin/env bash\n")
        (tmp_path / "git-secrets").chmod(0o644)
        monkeypatch.setattr(Path, "chmod", lambda self, mode: None)  # a mode that does not take
        with pytest.raises(GitSecretsInstallError, match="cannot run"):
            GitSecretsInstaller()._installed_script(tmp_path)

    def test_install_from_source_checks_out_the_pinned_commit(self, tmp_path: Path) -> None:
        """The source install builds the commit constants.json pins, not master (#902).

        It cloned the default branch with ``--depth 1`` and installed whatever master held that
        day. The real clone and build are in tests/integration/test_scanner_git_tools.py.
        """
        (tmp_path / "bin").mkdir()
        (tmp_path / "bin" / "git-secrets").touch()
        with (
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("subprocess.run") as mock_run,
            patch(
                "envdrift.scanner.git_secrets.get_venv_bin_dir",
                return_value=tmp_path / "bin",
            ),
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            GitSecretsInstaller()._install_from_source()

        clone, checkout, make = mock_run.call_args_list
        repo = Path(clone.args[0][-1])
        assert clone.args[0][:2] == ["git", "clone"]
        assert "--depth" not in clone.args[0]
        assert checkout.args[0] == [
            "git",
            "checkout",
            "--quiet",
            "--detach",
            _get_git_secrets_commit(),
        ]
        assert checkout.kwargs["cwd"] == repo
        assert checkout.kwargs["check"] is True
        assert make.args[0][:2] == ["make", "install"]
        assert make.kwargs["cwd"] == repo

    @pytest.mark.parametrize("pin", ["", "master", "1.3.0", "7d6b970", None, 123])
    def test_install_from_source_refuses_a_pin_that_is_not_a_commit(self, pin: object) -> None:
        """Only a full commit ID pins the install: a branch or tag name can move.

        A pin that is not a string fails the install too, rather than raising a TypeError.
        """
        with (
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("subprocess.run") as mock_run,
            patch("envdrift.scanner.git_secrets._get_git_secrets_commit", return_value=pin),
        ):
            with pytest.raises(GitSecretsInstallError, match="which is not a commit ID"):
                GitSecretsInstaller()._install_from_source()
        mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# _find_binary extra paths (lines 328-329, 338-343)
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_installed_git_secrets")
class TestGitSecretsScannerFindBinaryExtra:
    """Extra _find_binary paths not covered by the basic tests."""

    def test_find_binary_via_git_subcommand(self) -> None:
        """Test _find_binary marks binary as available via git subcommand."""
        with patch("shutil.which", return_value=None), patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner._find_binary()
            assert result == Path("git-secrets-subcommand")

    def test_find_binary_auto_install_success(self) -> None:
        """Test _find_binary auto-installs when binary is not found in PATH."""
        with (
            patch("shutil.which", return_value=None),
            patch("subprocess.run") as mock_run,
            patch.object(
                GitSecretsInstaller,
                "install",
                return_value=Path("/installed/git-secrets"),
            ),
        ):
            mock_run.return_value = MagicMock(returncode=1)
            scanner = GitSecretsScanner(auto_install=True)
            result = scanner._find_binary()
            assert result == Path("/installed/git-secrets")

    def test_find_binary_auto_install_fails_raises(self) -> None:
        """Test _find_binary raises GitSecretsNotFoundError when auto-install fails."""
        with (
            patch("shutil.which", return_value=None),
            patch("subprocess.run") as mock_run,
            patch.object(
                GitSecretsInstaller,
                "install",
                side_effect=GitSecretsInstallError("install failed"),
            ),
        ):
            mock_run.return_value = MagicMock(returncode=1)
            scanner = GitSecretsScanner(auto_install=True)
            with pytest.raises(GitSecretsNotFoundError, match="auto-install failed"):
                scanner._find_binary()


# ---------------------------------------------------------------------------
# scan() body (lines 422-534)
# ---------------------------------------------------------------------------


class TestGitSecretsScan:
    """Tests for GitSecretsScanner.scan() covering previously uncovered branches."""

    def test_scan_skips_nonexistent_path(self, tmp_path: Path) -> None:
        """Test scan silently skips paths that do not exist on disk."""
        nonexistent = tmp_path / "does_not_exist.env"
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.scan([nonexistent])
        assert result.error is None
        assert len(result.findings) == 0

    def test_scan_file_with_findings_in_stdout(self, tmp_path: Path) -> None:
        """Test scan parses findings from stdout when returncode is non-zero."""
        (tmp_path / ".git").mkdir()
        secret_file = tmp_path / "secrets.env"
        secret_file.write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list
                MagicMock(returncode=0, stdout="", stderr=""),  # --register-aws
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                MagicMock(
                    returncode=1,
                    stdout="secrets.env:1:AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
                    stderr="",
                ),  # --scan
            ]
            scanner = GitSecretsScanner(auto_install=False, register_aws=True)
            result = scanner.scan([secret_file])
        assert len(result.findings) == 1
        assert result.findings[0].line_number == 1
        assert result.files_scanned == 1

    def test_scan_directory_path(self, tmp_path: Path) -> None:
        """Test scan accepts a directory as the scan target."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False, register_aws=False)
            result = scanner.scan([tmp_path])
        assert result.error is None
        assert result.files_scanned == 0  # directories are not individually counted

    def test_scan_include_git_history_calls_scan_history(self, tmp_path: Path) -> None:
        """Test scan uses --scan-history flag when include_git_history=True."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False, register_aws=False)
            scanner.scan([tmp_path], include_git_history=True)
        all_calls = [str(c) for c in mock_run.call_args_list]
        assert any("--scan-history" in c for c in all_calls)

    def test_scan_timeout_returns_error_result(self, tmp_path: Path) -> None:
        """Test scan returns ScanResult with error message when subprocess times out."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list
                MagicMock(returncode=0, stdout="", stderr=""),  # --register-aws
                subprocess.TimeoutExpired(cmd=["git-secrets"], timeout=300),  # --scan
            ]
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.scan([tmp_path])
        assert result.error is not None
        assert "timed out" in result.error.lower()

    def test_scan_exception_is_an_error_and_the_next_path_is_scanned(self, tmp_path: Path) -> None:
        """A path that could not be scanned fails the scan; the other paths are still scanned.

        The exception used to be logged at debug level only, so the scan passed as clean (#872).
        """
        (tmp_path / ".git").mkdir()
        path1 = tmp_path / "file1.env"
        path1.write_text("x=1")
        path2 = tmp_path / "file2.env"
        path2.write_text("y=2")
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list (path1)
                MagicMock(returncode=0, stdout="", stderr=""),  # --register-aws (path1)
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                RuntimeError("unexpected"),  # --scan (path1) — skipped
                MagicMock(returncode=0, stdout="", stderr=""),  # --list (path2)
                MagicMock(returncode=0, stdout="", stderr=""),  # --register-aws (path2)
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                MagicMock(returncode=0, stdout="", stderr=""),  # --scan (path2)
            ]
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.scan([path1, path2])
        assert result.error == f"git-secrets could not scan {path1}: unexpected"
        assert mock_run.call_count == 8  # confirms path2 was actually scanned
        assert result.files_scanned == 2  # both files counted; proves the loop continued past path1

    def test_scan_finds_parent_git_root(self, tmp_path: Path) -> None:
        """Test scan walks parent directories to locate the git root."""
        (tmp_path / ".git").mkdir()
        subdir = tmp_path / "subdir"
        subdir.mkdir()
        secret_file = subdir / "secrets.env"
        secret_file.write_text("token=abc123")
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False, register_aws=False)
            result = scanner.scan([secret_file])
        assert result.error is None
        # The scan command must include the subdir-relative path (e.g. "subdir/secrets.env")
        scan_cmd = mock_run.call_args_list[-1][0][0]
        assert any("subdir" in str(arg) for arg in scan_cmd)

    def test_scan_no_git_repo_still_scans(self, tmp_path: Path) -> None:
        """Test scan proceeds with --scan even when no .git directory is found.

        tmp_path lives under /private/var/... (pytest's temp root), which is
        outside the project tree, so the parent-walk never finds a .git.
        """
        secret_file = tmp_path / "secrets.env"
        secret_file.write_text("password=topsecret")
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(
                returncode=1,
                stdout="secrets.env:1:password=topsecret",
                stderr="",
            )
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.scan([secret_file])
        assert result.error is None
        assert len(result.findings) == 1

    def test_scan_aws_patterns_already_installed_skips_registration(self, tmp_path: Path) -> None:
        """Test scan does not call --register-aws when AWS patterns are already present."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(
                    returncode=0,
                    stdout="secrets.patterns=A3T[A-Z0-9]AKIA...",
                    stderr="",
                ),  # --list — AWS pattern already present
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                MagicMock(returncode=0, stdout="", stderr=""),  # --scan
            ]
            scanner = GitSecretsScanner(auto_install=False, register_aws=True)
            result = scanner.scan([tmp_path])
        assert result.error is None
        assert mock_run.call_count == 3  # --list + the patterns + --scan only

    def test_scan_register_aws_disabled_skips_registration(self, tmp_path: Path) -> None:
        """Test scan never calls --register-aws when register_aws=False."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                MagicMock(returncode=0, stdout="", stderr=""),  # --scan
            ]
            scanner = GitSecretsScanner(auto_install=False, register_aws=False)
            result = scanner.scan([tmp_path])
        assert result.error is None
        assert mock_run.call_count == 3  # --list + the patterns + --scan, no --register-aws

    def test_scan_stderr_findings_are_deduped(self, tmp_path: Path) -> None:
        """Test scan does not duplicate findings that appear in both stdout and stderr."""
        (tmp_path / ".git").mkdir()
        finding_line = "test.env:5:AWS_SECRET_ACCESS_KEY=abc123defghijklmnop"
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list
                MagicMock(returncode=0, stdout="", stderr=""),  # --register-aws
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                MagicMock(
                    returncode=1, stdout=finding_line, stderr=finding_line
                ),  # --scan (same finding in both streams)
            ]
            scanner = GitSecretsScanner(auto_install=False, register_aws=True)
            result = scanner.scan([tmp_path])
        assert len(result.findings) == 1


# ---------------------------------------------------------------------------
# _parse_output branch coverage (line 570, 631->635)
# ---------------------------------------------------------------------------


class TestGitSecretsParseOutputBranches:
    """Extra _parse_output branch tests."""

    def test_parse_output_skips_error_bracket_lines(self) -> None:
        """Test _parse_output skips lines starting with [ERROR]."""
        scanner = GitSecretsScanner(auto_install=False)
        output = "[ERROR] something went wrong\ntest.env:1:secret=value\n"
        findings = scanner._parse_output(output, Path("/repo"))
        assert len(findings) == 1  # only the valid line survives

    def test_parse_output_skips_error_colon_lines(self) -> None:
        """Test _parse_output skips lines starting with 'error:'."""
        scanner = GitSecretsScanner(auto_install=False)
        output = "error: fatal git problem\ntest.env:2:api_key=xyz\n"
        findings = scanner._parse_output(output, Path("/repo"))
        assert len(findings) == 1

    def test_parse_output_absolute_file_path_used_directly(self, tmp_path: Path) -> None:
        """Test _create_finding uses an absolute path as-is without prepending base_path.

        Regression for #445: the original fixture hardcoded '/absolute/path', which
        ``Path.is_absolute()`` rejects on Windows (no drive), so the path was resolved
        against ``base_path`` and the assertion failed there. ``tmp_path`` is natively
        absolute on every OS (drive-letter form on Windows), so this branch is now
        exercised by the whole cross-platform matrix instead of being skip-gated.
        """
        scanner = GitSecretsScanner(auto_install=False)
        abs_file = tmp_path / "secrets.env"
        output = f"{abs_file}:3:token=abcdef\n"
        findings = scanner._parse_output(output, tmp_path / "repo")
        assert len(findings) == 1
        assert findings[0].file_path == abs_file
        assert findings[0].line_number == 3

    def test_parse_output_windows_drive_path_does_not_split_on_drive_colon(self) -> None:
        """A Windows drive-letter path's ':' must not break field splitting (#445).

        The scan pattern's non-greedy file group splits on the earliest ``:<digits>:``
        boundary; ``C:\\`` is followed by a backslash, not digits, so the drive colon
        can never be mistaken for the separator. String-level parsing is OS-independent,
        so this guards the Windows format on every matrix leg.
        """
        scanner = GitSecretsScanner(auto_install=False)
        output = "C:\\repo\\secrets.env:3:token=abcdef\n"
        findings = scanner._parse_output(output, Path("base"))
        assert len(findings) == 1
        assert findings[0].line_number == 3
        # The path's semantics differ by platform: only Windows treats a
        # drive-letter path as absolute (used as-is); on POSIX it is a relative
        # single component (backslashes aren't separators) resolved against
        # base_path under the CWD. This test only guards field splitting; the
        # absolute-path branch itself is covered by
        # test_parse_output_absolute_file_path_used_directly above.
        if os.name == "nt":
            assert findings[0].file_path == Path("C:\\repo\\secrets.env")
        else:
            assert findings[0].file_path == (Path("base") / "C:\\repo\\secrets.env").resolve()

    def test_parse_output_history_line_with_windows_drive_path(self) -> None:
        """History format keeps commit/path/line fields with a drive-letter path (#445).

        The SHA group ``[a-f0-9]{7,40}`` stops at the first ``:`` (not a hex
        char), and cannot swallow the drive letter ``C`` beyond it (uppercase,
        also not in the class) — so ``abc1234`` is captured exactly and the
        drive colon is left for the non-greedy file group to handle.
        """
        scanner = GitSecretsScanner(auto_install=False)
        output = "abc1234:C:\\repo\\secrets.env:10:secret=value123\n"
        findings = scanner._parse_output(output, Path("base"))
        assert len(findings) == 1
        assert findings[0].commit_sha == "abc1234"
        assert findings[0].line_number == 10
        # Same platform split as the scan-format test above.
        if os.name == "nt":
            assert findings[0].file_path == Path("C:\\repo\\secrets.env")
        else:
            assert findings[0].file_path == (Path("base") / "C:\\repo\\secrets.env").resolve()

    @pytest.mark.skipif(
        sys.platform == "win32", reason="a symbolic link needs a privilege on Windows"
    )
    def test_parse_output_history_path_is_its_path_in_the_commit(self, tmp_path: Path) -> None:
        """A history finding keeps the path its commit held, though ``prod`` links to the root.

        Resolved through today's link, ``prod/app.env`` became the root's ``app.env``, and the
        engine judged the finding by that file of the commit (#1014).
        """
        (tmp_path / "prod").symlink_to(".", target_is_directory=True)
        scanner = GitSecretsScanner(auto_install=False)
        output = "abc1234:prod/app.env:2:AWS_KEY=" + "AKIA" + "Z9Q8W7E6R5T4Y3U2" + "\n"

        findings = scanner._parse_output(output, tmp_path)

        assert [f.file_path for f in findings] == [tmp_path / "prod" / "app.env"]

    def test_parse_output_unmatched_line_produces_no_finding(self) -> None:
        """Test _parse_output produces no finding for lines that match no pattern."""
        scanner = GitSecretsScanner(auto_install=False)
        output = "this is a plain log message with no colon-number pattern\n"
        findings = scanner._parse_output(output, Path("/repo"))
        assert len(findings) == 0


# ---------------------------------------------------------------------------
# _detect_rule_type aws-secret-key (line 702)
# ---------------------------------------------------------------------------


class TestDetectRuleTypeAWSSecretKey:
    """Tests for the aws-secret-key detection branch."""

    def test_detect_rule_type_aws_secret_content(self) -> None:
        """Test _detect_rule_type returns aws-secret-key for aws_secret content."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("aws_secret=XXXX") == "aws-secret-key"

    def test_detect_rule_type_secret_access_key_content(self) -> None:
        """Test _detect_rule_type returns aws-secret-key for secret_access_key content."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner._detect_rule_type("secret_access_key=abcdefgh") == "aws-secret-key"


# ---------------------------------------------------------------------------
# install_hooks (lines 747-755)
# ---------------------------------------------------------------------------


class TestInstallHooks:
    """Tests for GitSecretsScanner.install_hooks."""

    def test_install_hooks_no_git_dir_returns_false(self, tmp_path: Path) -> None:
        """Test install_hooks returns False when repo has no .git directory."""
        scanner = GitSecretsScanner(auto_install=False)
        assert scanner.install_hooks(tmp_path) is False

    def test_install_hooks_success_returns_true(self, tmp_path: Path) -> None:
        """Test install_hooks returns True when --install succeeds."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0)
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.install_hooks(tmp_path) is True

    def test_install_hooks_nonzero_returncode_returns_false(self, tmp_path: Path) -> None:
        """Test install_hooks returns False when --install command fails."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=1)
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.install_hooks(tmp_path) is False

    def test_install_hooks_exception_returns_false(self, tmp_path: Path) -> None:
        """Test install_hooks returns False when an exception is raised."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run", side_effect=RuntimeError("oops")),
        ):
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.install_hooks(tmp_path) is False


# ---------------------------------------------------------------------------
# add_pattern (lines 768-778)
# ---------------------------------------------------------------------------


class TestAddPattern:
    """Tests for GitSecretsScanner.add_pattern."""

    def test_add_prohibited_pattern_success(self, tmp_path: Path) -> None:
        """Test add_pattern adds a prohibited pattern without --allowed flag."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0)
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.add_pattern("my-secret-regex", tmp_path, allowed=False) is True
            call_args = mock_run.call_args[0][0]
            assert "--add" in call_args
            assert "my-secret-regex" in call_args
            assert "--allowed" not in call_args

    def test_add_allowed_pattern_includes_allowed_flag(self, tmp_path: Path) -> None:
        """Test add_pattern includes --allowed flag for false-positive patterns."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0)
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.add_pattern("safe-regex", tmp_path, allowed=True) is True
            call_args = mock_run.call_args[0][0]
            assert "--allowed" in call_args

    def test_add_pattern_nonzero_returncode_returns_false(self) -> None:
        """Test add_pattern returns False when the command exits non-zero."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=1)
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.add_pattern("pattern", Path()) is False

    def test_add_pattern_exception_returns_false(self) -> None:
        """Test add_pattern returns False when an exception is raised."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run", side_effect=RuntimeError("boom")),
        ):
            scanner = GitSecretsScanner(auto_install=False)
            assert scanner.add_pattern("pattern", Path()) is False


# ---------------------------------------------------------------------------
# list_patterns (lines 789-819)
# ---------------------------------------------------------------------------


class TestListPatterns:
    """Tests for GitSecretsScanner.list_patterns."""

    def test_list_patterns_returns_all_three_categories(self, tmp_path: Path) -> None:
        """Test list_patterns correctly parses patterns, allowed, and providers."""
        list_output = (
            "secrets.patterns=AKIA[0-9A-Z]{16}\n"
            "secrets.allowed=test_.*\n"
            "secrets.providers=git secrets --aws-provider\n"
        )
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout=list_output, stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.list_patterns(tmp_path)
        assert "AKIA[0-9A-Z]{16}" in result["patterns"]
        assert "test_.*" in result["allowed"]
        assert "git secrets --aws-provider" in result["providers"]

    def test_list_patterns_empty_output_returns_empty_lists(self) -> None:
        """Test list_patterns returns empty lists when command output is blank."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.list_patterns(Path())
        assert result == {"patterns": [], "allowed": [], "providers": []}

    def test_list_patterns_nonzero_returncode_returns_empty(self) -> None:
        """Test list_patterns returns empty lists when command exits non-zero."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="error")
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.list_patterns(Path())
        assert result == {"patterns": [], "allowed": [], "providers": []}

    def test_list_patterns_exception_returns_empty(self) -> None:
        """Test list_patterns returns empty lists when an exception is raised."""
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run", side_effect=RuntimeError("fail")),
        ):
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.list_patterns(Path())
        assert result == {"patterns": [], "allowed": [], "providers": []}

    def test_list_patterns_lines_without_value_are_skipped(self) -> None:
        """Test list_patterns skips lines that have no '=' (len(parts) <= 1)."""
        # Each git-config key with no value — split("=", 1) yields a single-element list
        list_output = "secrets.patterns\nsecrets.allowed\nsecrets.providers\n"
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout=list_output, stderr="")
            scanner = GitSecretsScanner(auto_install=False)
            result = scanner.list_patterns(Path())
        assert result == {"patterns": [], "allowed": [], "providers": []}


# ---------------------------------------------------------------------------
# Remaining scan() branches
# ---------------------------------------------------------------------------


class TestGitSecretsScanExtra:
    """Extra scan() branch tests for near-complete coverage."""

    def test_scan_directory_with_parent_git_root(self, tmp_path: Path) -> None:
        """Test scan handles a directory whose .git is in a parent directory."""
        (tmp_path / ".git").mkdir()
        subdir = tmp_path / "subdir"
        subdir.mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            scanner = GitSecretsScanner(auto_install=False, register_aws=False)
            # Scanning a sub-directory — not a file, so path.is_file() is False
            result = scanner.scan([subdir])
        assert result.error is None
        assert mock_run.call_count == 3  # --list + the patterns + --scan (git root in parent)

    def test_scan_unique_stderr_finding_is_appended(self, tmp_path: Path) -> None:
        """Test scan appends a stderr finding that is not already in all_findings."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list
                MagicMock(returncode=0, stdout="", stderr=""),  # --register-aws
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                # returncode=0 → stdout not parsed; stderr has a new finding
                MagicMock(
                    returncode=0,
                    stdout="",
                    stderr="test.env:7:password=topsecret",
                ),
            ]
            scanner = GitSecretsScanner(auto_install=False, register_aws=True)
            result = scanner.scan([tmp_path])
        assert len(result.findings) == 1

    def test_scan_register_aws_exception_is_silently_ignored(self, tmp_path: Path) -> None:
        """Test scan continues normally when --register-aws raises an exception."""
        (tmp_path / ".git").mkdir()
        with (
            patch("shutil.which", return_value="/usr/bin/git-secrets"),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout="", stderr=""),  # --list (no AWS)
                RuntimeError("register-aws exploded"),  # --register-aws fails
                MagicMock(returncode=1, stdout="", stderr=""),  # git config: the patterns
                MagicMock(returncode=0, stdout="", stderr=""),  # --scan proceeds
            ]
            scanner = GitSecretsScanner(auto_install=False, register_aws=True)
            result = scanner.scan([tmp_path])
        assert result.error is None


class TestPortablePatterns:
    """The POSIX spelling of GNU's class escapes, which macOS's ``git grep -E`` does not read (#1199)."""

    @pytest.mark.parametrize(
        ("pattern", "portable"),
        [
            (r"password\s*=\s*\S+", "password[[:space:]]*=[[:space:]]*[^[:space:]]+"),
            (r"\w+@\W", "[_[:alnum:]]+@[^_[:alnum:]]"),
            # A backslash in a bracket expression is a backslash, and starts no escape.
            (r"[\s,]x\s", r"[\s,]x[[:space:]]"),
            (r"[^]\s]\s", r"[^]\s][[:space:]]"),
            (r"[[:digit:]\s]\s", r"[[:digit:]\s][[:space:]]"),
            # An escaped backslash or bracket is not the start of an escape or an expression.
            (r"a\\s", r"a\\s"),
            (r"\[\s\]", r"\[[[:space:]]\]"),
            (r"[A-Z0-9]{16}\.\-", r"[A-Z0-9]{16}\.\-"),
        ],
    )
    def test_portable_pattern(self, pattern: str, portable: str) -> None:
        assert _portable_pattern(pattern) == portable

    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    def test_scan_environment_adds_the_stored_patterns_that_change(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Real git config: only a pattern with an escape is added, after the variables set."""
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
        for pattern in (r"password\s*=\s*\S+", "AKIA[A-Z0-9]{16}", r"token\s*=\s*\S+"):
            subprocess.run(
                ["git", "config", "--add", "secrets.patterns", pattern],
                cwd=tmp_path,
                check=True,
                capture_output=True,
            )
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)  # this machine's own patterns
        monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", "user.name")
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", "Test")
        scanner = GitSecretsScanner(auto_install=False)

        extra = scanner._portable_patterns_env(tmp_path, dict(os.environ))

        assert extra == {
            "GIT_CONFIG_COUNT": "3",
            "GIT_CONFIG_KEY_1": "secrets.patterns",
            "GIT_CONFIG_VALUE_1": "password[[:space:]]*=[[:space:]]*[^[:space:]]+",
            "GIT_CONFIG_KEY_2": "secrets.patterns",
            "GIT_CONFIG_VALUE_2": "token[[:space:]]*=[[:space:]]*[^[:space:]]+",
        }

    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    def test_scan_environment_adds_nothing_without_an_escape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "--add", "secrets.patterns", "AKIA[A-Z0-9]{16}"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
        scanner = GitSecretsScanner(auto_install=False)

        assert scanner._portable_patterns_env(tmp_path, dict(os.environ)) == {}

    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    def test_a_pattern_with_a_backreference_gets_no_second_copy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        r"""git-secrets joins its patterns with ``|``, and a ``\1`` in a second copy fails the grep.

        ``(token)\s*=\s*\1`` matched on its own. With its POSIX spelling added, git grep
        ended with "Invalid back reference" and the scan was an error, not a finding. Such a
        pattern stays as it is stored; the test runs the joined patterns through git grep.

        Whether the stored spelling matches is the platform's: macOS's git grep reads no
        ``\s``, so the line is asserted found only where GNU's regex library reads it.
        """
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
        stored = [r"(token)\s*=\s*\1", r"password\s*=\s*\S+"]
        for pattern in stored:
            subprocess.run(
                ["git", "config", "--add", "secrets.patterns", pattern],
                cwd=tmp_path,
                check=True,
                capture_output=True,
            )
        (tmp_path / "app.cfg").write_text("token = token\n")
        scanner = GitSecretsScanner(auto_install=False)

        extra = scanner._portable_patterns_env(tmp_path, dict(os.environ))

        added = [value for name, value in extra.items() if name.startswith("GIT_CONFIG_VALUE_")]
        assert added == ["password[[:space:]]*=[[:space:]]*[^[:space:]]+"]
        grep = subprocess.run(
            ["git", "grep", "--no-index", "-nwHEI", "-e", "|".join([*stored, *added]), "app.cfg"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )
        assert grep.returncode in (0, 1), grep.stderr
        assert grep.stderr == ""
        if sys.platform.startswith("linux"):
            assert grep.stdout.strip() == "app.cfg:1:token = token"

    # The secret access key pattern `git secrets --register-aws` stores.
    _AWS_SECRET_KEY = (
        r"""("|')?(AWS|aws|Aws)?_?(SECRET|secret|Secret)?_?(ACCESS|access|Access)?_?(KEY|key|Key)"""
        r"""("|')?\s*(:|=>|=)\s*("|')?[A-Za-z0-9/\+=]{40}("|')?"""
    )

    @pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
    @pytest.mark.parametrize(
        ("pattern", "line"),
        [
            (r"password\s*=\s*\S+", "password=region-name"),
            (_AWS_SECRET_KEY, "aws_secret_access_key = " + "0123456789" * 4),
            (_AWS_SECRET_KEY, "AWS_SECRET_ACCESS_KEY=>'" + "abcdEFGH+/" * 4 + "'"),
        ],
        ids=["the-issues-own", "aws-secret-key", "aws-hash-rocket"],
    )
    def test_this_platforms_git_grep_matches_the_posix_spelling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, line: str
    ) -> None:
        """The repro of #1199 with no git-secrets: its grep, on this platform's regex library.

        git-secrets scans with ``git grep -nwHEI``. macOS's read no ``\\s`` in the stored
        pattern and matched nothing; the spelling envdrift adds has to match wherever the
        tests run. The stored spelling is not asserted: whether it matches is the
        platform's.
        """
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
        (tmp_path / "sample.cfg").write_text(line + "\n", encoding="utf-8")

        result = subprocess.run(
            ["git", "grep", "--no-index", "-nwHEI", _portable_pattern(pattern), "--", "."],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == f"sample.cfg:1:{line}"

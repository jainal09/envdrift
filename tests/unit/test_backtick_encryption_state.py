"""Backtick-quoted dotenvx ciphertext counts as encrypted (#950).

dotenvx reads ``KEY=`value` `` as a quoted value and keeps the backticks around the
ciphertext it writes. These are the checks ``encrypt``, ``decrypt``, ``push`` and
``encrypt --check`` make, so each must see the ciphertext inside the backticks.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import typer

from envdrift.cli_commands.encryption import _encrypt_one_file
from envdrift.cli_commands.encryption_helpers import (
    is_encrypted_content,
    should_attempt_decryption,
)
from envdrift.core.encryption import EncryptionDetector
from envdrift.core.parser import EncryptionStatus, EnvParser, strip_backtick_quotes
from envdrift.core.partial_encryption import (
    _is_quote_wrapped,
    _unquote_value,
    has_plaintext_secret_value,
    is_file_encrypted,
    is_fully_encrypted,
)
from envdrift.encryption import EncryptionProvider
from envdrift.encryption.base import EncryptionResult
from envdrift.encryption.dotenvx import DotenvxEncryptionBackend

# Built by concatenation so push protection never sees a whole secret literal.
_SECRET = "sk_" + "test_" + "abc123"
_CIPHERTEXT = "encrypted:" + "BJcmM3MTYm+PjK7upMiPNCU1mwz76onUbudP="


class TestPartialEncryptionHelpers:
    """The raw-line checks behind encrypt's outcome check and decrypt's pre-check."""

    @pytest.mark.parametrize("quote", ['"', "'", "`"])
    def test_each_quote_style_wraps_a_value(self, quote: str) -> None:
        assert _is_quote_wrapped(f"{quote}x{quote}")

    @pytest.mark.parametrize("text", ["`x", "x`", "`", "`x'", "x"])
    def test_an_unbalanced_backtick_does_not_wrap(self, text: str) -> None:
        assert not _is_quote_wrapped(text)

    def test_unquote_strips_backticks_and_a_trailing_comment(self) -> None:
        assert _unquote_value(f" `{_CIPHERTEXT}` # note") == _CIPHERTEXT

    def test_backtick_ciphertext_is_encrypted_and_not_plaintext(self, tmp_path: Path) -> None:
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY=`{_CIPHERTEXT}`\n", encoding="utf-8")

        assert is_file_encrypted(env_file)
        assert not has_plaintext_secret_value(env_file)
        assert is_fully_encrypted(env_file)

    def test_backtick_plaintext_is_still_plaintext(self, tmp_path: Path) -> None:
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY=`{_SECRET}`\n", encoding="utf-8")

        assert not is_file_encrypted(env_file)
        assert has_plaintext_secret_value(env_file)


class TestParserReadsCiphertextInsideBackticks:
    """``EnvParser`` keeps python-dotenv's value but classifies the ciphertext inside."""

    def test_strip_backtick_quotes_removes_one_pair_only(self) -> None:
        assert strip_backtick_quotes("`a`") == "a"
        assert strip_backtick_quotes("``a``") == "`a`"
        assert strip_backtick_quotes("`a") == "`a"
        assert strip_backtick_quotes("`") == "`"
        assert strip_backtick_quotes('"a"') == '"a"'

    @pytest.mark.parametrize("comment", ["#note", " #note", "\t# note `x`"])
    def test_a_comment_after_the_closing_backtick_is_no_part_of_the_value(
        self, comment: str
    ) -> None:
        """dotenvx ends the value at its closing backtick; python-dotenv keeps a glued comment."""
        assert strip_backtick_quotes(f"`a`{comment}") == "a"

    def test_other_text_after_the_closing_backtick_leaves_the_value_unquoted(self) -> None:
        assert strip_backtick_quotes("`a`b") == "`a`b"
        assert strip_backtick_quotes("`a`b`") == "a`b"
        assert strip_backtick_quotes("a#note") == "a#note"

    def test_backtick_ciphertext_before_a_glued_comment_is_encrypted(self) -> None:
        env = EnvParser().parse_string(f"PORT=`{_CIPHERTEXT}`#note\n")
        var = env.variables["PORT"]

        assert var.value == f"`{_CIPHERTEXT}`#note"  # python-dotenv keeps the glued comment
        assert var.encryption_status == EncryptionStatus.ENCRYPTED
        assert var.encryption_backend == "dotenvx"

    def test_backtick_ciphertext_is_encrypted_dotenvx(self) -> None:
        env = EnvParser().parse_string(f"API_KEY=`{_CIPHERTEXT}`\n")
        var = env.variables["API_KEY"]

        assert var.value == f"`{_CIPHERTEXT}`"  # python-dotenv keeps the backticks
        assert var.encryption_status == EncryptionStatus.ENCRYPTED
        assert var.encryption_backend == "dotenvx"

    def test_backtick_plaintext_stays_plaintext(self) -> None:
        env = EnvParser().parse_string(f"API_KEY=`{_SECRET}`\n")

        assert env.variables["API_KEY"].encryption_status == EncryptionStatus.PLAINTEXT

    def test_check_report_counts_the_backtick_ciphertext_as_encrypted(self) -> None:
        env = EnvParser().parse_string(f"API_KEY=`{_CIPHERTEXT}`\n", lenient=True)
        report = EncryptionDetector().analyze(env)

        assert report.encrypted_vars == {"API_KEY"}
        assert report.plaintext_secrets == set()
        assert report.is_fully_encrypted


class TestPullAndLockSeeQuotedCiphertext:
    """``pull`` and ``lock`` see dotenvx ciphertext inside each quote style it keeps (#950)."""

    @pytest.mark.parametrize("quote", ["", '"', "'", "`"], ids=["bare", "double", "single", "tick"])
    def test_quoted_ciphertext_is_encrypted(self, quote: str) -> None:
        content = f'DOTENV_PUBLIC_KEY="02ab"\nAPI_KEY={quote}{_CIPHERTEXT}{quote}\n'
        backend = DotenvxEncryptionBackend()

        assert is_encrypted_content(EncryptionProvider.DOTENVX, backend, content)
        assert should_attempt_decryption(EncryptionProvider.DOTENVX, backend, content)

    @pytest.mark.parametrize(
        "content",
        [
            'DOTENV_PUBLIC_KEY="02ab"\nAPI_KEY=abc\n',
            'NOTE="the secret is stored encrypted: see docs"\n',
            "# encrypted: values go here\n",
            '# example: API_KEY="encrypted:..."\nAPI_KEY=abc\n',
            'CERT="line one\nAPI_KEY=encrypted:abc\nline three"\n',
        ],
        ids=[
            "plaintext",
            "a-mention-in-a-value",
            "a-comment",
            "a-quoted-example-in-a-comment",
            "a-line-inside-a-value",
        ],
    )
    def test_plaintext_is_not(self, content: str) -> None:
        backend = DotenvxEncryptionBackend()

        assert not is_encrypted_content(EncryptionProvider.DOTENVX, backend, content)
        assert not should_attempt_decryption(EncryptionProvider.DOTENVX, backend, content)


_requires_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


class _FailingBackend:
    """A backend whose encryption wrote a new key, then failed its outcome check."""

    name = "dotenvx"

    def encrypt(self, env_file: Path, **_kwargs: object) -> EncryptionResult:
        (env_file.parent / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n", encoding="utf-8")
        return EncryptionResult(success=False, message="did not take effect", file_path=env_file)


@_requires_git
def test_failed_encrypt_still_gitignores_the_key_it_wrote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=x\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as exc:
        _encrypt_one_file(env_file, _FailingBackend(), {}, smart_enabled=False)  # type: ignore[arg-type]

    assert exc.value.exit_code == 1
    assert ".env.keys" in (tmp_path / ".gitignore").read_text(encoding="utf-8")


@_requires_git
def test_a_gitignore_it_cannot_read_does_not_hide_the_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A .gitignore that cannot be read raised from the failure path, in place of its exit (#950).

    The failure is reported and exits 1 all the same, with a warning that the key file
    may be staged. (A .gitignore that is not UTF-8 raised this way too, until #1030: it
    is read as bytes now, and the key is gitignored.)
    """
    from envdrift.cli_commands import encryption

    printed: list[str] = []
    monkeypatch.setattr(encryption, "print_error", printed.append)
    monkeypatch.setattr(encryption, "print_warning", printed.append)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").mkdir()  # cannot be read as a file
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=x\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as exc:
        _encrypt_one_file(env_file, _FailingBackend(), {}, smart_enabled=False)  # type: ignore[arg-type]

    assert exc.value.exit_code == 1
    assert printed[0] == "did not take effect"
    assert printed[1].startswith("Could not add .env.keys to .gitignore")


@_requires_git
def test_a_failed_encrypt_gitignores_the_key_in_a_gitignore_that_is_not_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The failure path gitignores the key it wrote, a Latin-1 comment or not (#1030)."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").write_bytes(b"caf\xe9\n")  # Latin-1, not UTF-8
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=x\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as exc:
        _encrypt_one_file(env_file, _FailingBackend(), {}, smart_enabled=False)  # type: ignore[arg-type]

    assert exc.value.exit_code == 1
    assert (tmp_path / ".gitignore").read_bytes() == b"caf\xe9\n.env.keys\n"


class _EncryptingBackend:
    """A backend whose encryption succeeded and wrote a new key."""

    name = "dotenvx"

    def encrypt(self, env_file: Path, **_kwargs: object) -> EncryptionResult:
        (env_file.parent / ".env.keys").write_text("DOTENV_PRIVATE_KEY=abc\n", encoding="utf-8")
        return EncryptionResult(success=True, message="", file_path=env_file, changed=True)


@_requires_git
def test_a_gitignore_it_cannot_write_after_a_success_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key is on disk: the error names it instead of a traceback (#1030)."""
    from envdrift.cli_commands import encryption

    errors: list[str] = []
    monkeypatch.setattr(encryption, "print_error", errors.append)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".gitignore").mkdir()
    env_file = tmp_path / ".env"
    env_file.write_text("API_KEY=x\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as exc:
        _encrypt_one_file(env_file, _EncryptingBackend(), {}, smart_enabled=False)  # type: ignore[arg-type]

    assert exc.value.exit_code == 1
    assert len(errors) == 1
    assert errors[0].startswith(f"Could not add {tmp_path / '.env.keys'} to .gitignore (")
    assert errors[0].endswith(
        "so `git add .` would stage the private key it holds: add it to .gitignore "
        "yourself and never commit it."
    )

"""Values dotenvx's encrypt leaves plaintext are refused up front and named (#1050, #1051).

dotenvx 2.38.2 loads a ``KEY: value`` line but encrypts only ``KEY=value`` lines, and it
skips a line whose name it cannot read, such as ``CAFÉ=x`` or ``MY KEY=x``. envdrift found
such a value only after dotenvx ran, and blamed the key; ``encrypt --check`` did not see a
``KEY: value`` line at all. The real binary is exercised in
tests/integration/test_dotenvx_leaves_plaintext_e2e.py.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.encryption import EncryptionDetector, EncryptionReport
from envdrift.core.partial_encryption import (
    PartialEncryptionError,
    file_has_assignment,
    has_plaintext_secret_value,
    is_fully_encrypted,
    plaintext_secret_names,
    values_dotenvx_leaves_plaintext,
)
from envdrift.core.schema import FieldMetadata, SchemaMetadata
from envdrift.encryption.dotenvx import DotenvxEncryptionBackend
from envdrift.integrations.dotenvx import DotenvxValueError, DotenvxWrapper
from envdrift.integrations.dotenvx_keys import (
    WrittenAssignment,
    colon_assignments,
    dotenvx_reads_name,
    written_assignments,
)

# Built by concatenation so push protection never sees a whole secret literal.
_STRIPE_LIVE = "sk_" + "live_" + "0" * 24
_CIPHERTEXT = "encrypted:" + "BJcmM3MTYm+PjK7upMiPNCU1mwz76onUbudP="


class TestTheNamesDotenvxReads:
    @pytest.mark.parametrize(
        "name", ["API_KEY", "export API_KEY", "﻿API_KEY", "X-API-KEY", "app.port", "1PW"]
    )
    def test_readable(self, name: str) -> None:
        assert dotenvx_reads_name(name)

    @pytest.mark.parametrize("name", ["CAFÉ", "MY KEY", "$TOKEN", "KEY/2", ""])
    def test_unreadable(self, name: str) -> None:
        assert not dotenvx_reads_name(name)


class TestColonAssignments:
    def test_each_one_dotenvx_reads_with_its_value(self) -> None:
        text = (
            "API_KEY=abc\n"
            "DB_PASSWORD: hunter2\n"
            "export TOKEN: 'quoted value'\n"
            "NOTE: # only a comment\n"
            'CERT="line one\nINSIDE: the value\nend"\n'
            "TIGHT:no-space\n"
        )

        assert colon_assignments(text) == [
            ("DB_PASSWORD", "hunter2"),
            ("TOKEN", "quoted value"),
            ("NOTE", ""),
        ]


class TestWrittenAssignments:
    def test_each_value_as_written_with_its_form(self) -> None:
        """The value keeps its quotes and any ``#`` text, as a ``KEY=value`` line shows it."""
        text = (
            "A=1\n"
            'B: "x #y"\n'
            "C:\nencrypted:Z#t\n"
            "D\n=v # note\n"
            'E=\n"q"\n'
            "F: # only a comment\n"
            'G="line one\nline two"\n'
        )

        assert written_assignments(text) == [
            WrittenAssignment("A", "1", colon=False, split=False),
            WrittenAssignment("B", '"x #y"', colon=True, split=False),
            WrittenAssignment("C", "encrypted:Z#t", colon=True, split=True),
            WrittenAssignment("D", "v # note", colon=False, split=True),
            WrittenAssignment("E", '"q"', colon=False, split=True),
            WrittenAssignment("G", '"line one\nline two"', colon=False, split=False),
        ]

    def test_a_unicode_line_separator_ends_a_line_as_a_line_break_does(self) -> None:
        """dotenvx reads U+2028 and U+2029 as line ends, and as whitespace: so does this."""
        text = "KEY\u2028=v\nC: a#b\u2029D=x\n"

        assert written_assignments(text) == [
            WrittenAssignment("KEY", "v", colon=False, split=True),
            WrittenAssignment("C", "a#b", colon=True, split=False),
            WrittenAssignment("D", "x", colon=False, split=False),
        ]


class TestValuesDotenvxLeavesPlaintext:
    def test_names_each_kind(self) -> None:
        content = (
            "API_KEY=abc\n"
            "DB_PASSWORD: hunter2\n"
            "CAFÉ=secretvalue1\n"
            "MY KEY=secretvalue2\n"
            "export TOKEN: abc\n"
        )

        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == (
            ["DB_PASSWORD", "TOKEN"],
            ["CAFÉ", "MY KEY"],
        )

    def test_a_colon_line_after_a_byte_order_mark_is_named(self) -> None:
        """dotenvx reads past a UTF-8 BOM, so it loads this line and leaves it plaintext."""
        content = "\ufeffDB_PASSWORD: hunter2\nAPI_KEY=abc\n"

        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == (["DB_PASSWORD"], [])

    @pytest.mark.parametrize(
        "content",
        [
            "API_KEY=abc\nDB_PASSWORD:\nhunter2secret\n",
            "DB_PASSWORD:\n  hunter2secret\nAPI_KEY=abc\n",
        ],
        ids=["next-line", "next-line-indented"],
    )
    def test_a_colon_value_on_the_next_line_is_named(self, content: str) -> None:
        """dotenvx's colon takes a line break as its whitespace: it loads ``hunter2secret``."""
        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == (["DB_PASSWORD"], [])

    def test_a_colon_value_on_the_next_line_is_plaintext_after_encryption(
        self, tmp_path: Path
    ) -> None:
        """The check after an encryption counts it, and names it, as the refusal does."""
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_CIPHERTEXT}\nDB_PASSWORD:\nhunter2secret\n", "utf-8")

        assert has_plaintext_secret_value(env_file, plain_keys=True)
        assert plaintext_secret_names(env_file, plain_keys=True) == ["DB_PASSWORD"]

    @pytest.mark.parametrize(
        "content",
        [
            f"API_KEY={_CIPHERTEXT}\nDB_PASSWORD:\n{_CIPHERTEXT}#hunter2\n",
            f"API_KEY={_CIPHERTEXT}\nDB_PASSWORD:\n{_CIPHERTEXT.rstrip('=')}#hunter2\n",
            f"API_KEY={_CIPHERTEXT}\r\nDB_PASSWORD:\r\n{_CIPHERTEXT}#hunter2\r\n",
            f'API_KEY={_CIPHERTEXT}\nDB_PASSWORD:\n"{_CIPHERTEXT} #hunter2"\n',
        ],
        ids=["padded", "unpadded", "crlf", "quoted"],
    )
    def test_next_line_colon_ciphertext_with_a_hash_tail_is_plaintext(
        self, tmp_path: Path, content: str
    ) -> None:
        """``#hunter2`` stays plaintext: dotenvx cuts the next line's value at a touching ``#``,
        and in quotes a ``#`` is value text.

        The checks read the value's line as a line of its own: a padded ciphertext was a
        variable named after the text before its ``=``, and an unpadded one no variable, so
        a push called the file fully encrypted. A quoted value lost its quotes, so the text
        after `` #`` passed for a comment.
        """
        env_file = tmp_path / ".env"
        env_file.write_bytes(content.encode("utf-8"))

        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == (["DB_PASSWORD"], [])
        assert has_plaintext_secret_value(env_file, plain_keys=True)
        assert plaintext_secret_names(env_file, plain_keys=True) == ["DB_PASSWORD"]
        assert not is_fully_encrypted(env_file, plain_keys=True)

    def test_a_colon_value_on_the_next_line_is_no_assignment_of_its_own(
        self, tmp_path: Path
    ) -> None:
        """dotenvx loads ``pass=word`` as the value of DB_PASSWORD, and no variable ``pass``."""
        env_file = tmp_path / ".env"
        env_file.write_bytes(b"DB_PASSWORD:\npass=word\n")

        assert plaintext_secret_names(env_file, plain_keys=True) == ["DB_PASSWORD"]

    def test_next_line_colon_ciphertext_alone_in_quotes_is_encrypted(self, tmp_path: Path) -> None:
        """A quoted value that holds ciphertext alone is ciphertext, on the next line too."""
        content = f'API_KEY={_CIPHERTEXT}\nDB_PASSWORD:\n"{_CIPHERTEXT}"\n'
        env_file = tmp_path / ".env"
        env_file.write_bytes(content.encode("utf-8"))

        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == ([], [])
        assert not has_plaintext_secret_value(env_file, plain_keys=True)
        assert is_fully_encrypted(env_file, plain_keys=True)

    def test_a_colon_line_under_a_name_dotenvx_cannot_read_is_named(self) -> None:
        """dotenvx skips ``CAFÉ: x`` as it skips ``CAFÉ=x``: the value stays plaintext."""
        content = "CAFÉ: secretvalue1\nMY KEY: secretvalue2\nAPI_KEY=abc\n"

        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == (
            [],
            ["CAFÉ", "MY KEY"],
        )

    @pytest.mark.parametrize(
        "line",
        [
            "API_KEY=abc",
            "DB_PASSWORD: # set in production",
            'DB_PASSWORD: ""',
            "CAFÉ=",
            "CAFÉ: # a note",
            f"DB_PASSWORD: {_CIPHERTEXT}",
            "NOTE_PLAIN: hello",
            "CAFÉ_PLAIN=hello",
            "# DB_PASSWORD: hunter2",
            "NOTE : context: hello",
            "a:b: c",
        ],
        ids=[
            "encrypted-by-dotenvx",
            "colon-only-a-comment",
            "colon-empty",
            "unreadable-but-empty",
            "unreadable-colon-but-empty",
            "colon-ciphertext",
            "colon-plain-key",
            "unreadable-plain-key",
            "comment",
            "space-before-the-first-colon",
            "colon-inside-the-name",
        ],
    )
    def test_names_none_of_these(self, line: str) -> None:
        assert values_dotenvx_leaves_plaintext(f"{line}\n", plain_keys=True) == ([], [])

    def test_a_plain_key_counts_where_an_envfile_has_dotenvx_encrypt_it(self) -> None:
        content = "NOTE_PLAIN: hello\nCAFÉ_PLAIN=hello\n"

        assert values_dotenvx_leaves_plaintext(content, plain_keys=False) == (
            ["NOTE_PLAIN"],
            ["CAFÉ_PLAIN"],
        )

    def test_a_name_whose_equals_is_on_the_next_line_is_left_to_dotenvx(
        self, tmp_path: Path
    ) -> None:
        """dotenvx reads ``KEY``, then ``=value1``, as ``KEY=value1``, and encrypts it (#1104).

        The check read ``=value1`` as a line of its own, under a name ``''`` dotenvx cannot
        read, and refused the file. Until dotenvx runs, the value is plaintext all the same.
        """
        content = "API_KEY=abc\nKEY\n=value1\n"
        env_file = tmp_path / ".env"
        env_file.write_bytes(content.encode("utf-8"))

        assert values_dotenvx_leaves_plaintext(content, plain_keys=True) == ([], [])
        assert plaintext_secret_names(env_file, plain_keys=True) == ["API_KEY", "KEY"]

    @pytest.mark.parametrize(
        "content", ["KEY\n=value1\n", "KEY: value1\n"], ids=["equals-on-the-next-line", "colon"]
    )
    def test_a_file_of_an_assignment_only_dotenvx_reads_has_one(
        self, tmp_path: Path, content: str
    ) -> None:
        """encrypt refused these as "Nothing to encrypt", though dotenvx loads ``KEY=value1``."""
        env_file = tmp_path / ".env"
        env_file.write_bytes(content.encode("utf-8"))

        assert file_has_assignment(env_file)

    def test_a_name_whose_equals_follows_a_unicode_line_separator_is_plaintext(
        self, tmp_path: Path
    ) -> None:
        """dotenvx reads ``KEY``, U+2028, then ``=value1`` as ``KEY=value1``: it is plaintext."""
        env_file = tmp_path / ".env"
        env_file.write_bytes(f"API_KEY={_CIPHERTEXT}\nKEY\u2028=value1\n".encode())

        assert has_plaintext_secret_value(env_file, plain_keys=True)
        assert plaintext_secret_names(env_file, plain_keys=True) == ["KEY"]


def _no_dotenvx(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("dotenvx must not run")


class TestEncryptRefusesBeforeDotenvxRuns:
    @pytest.fixture(autouse=True)
    def _no_envfile(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)  # where dotenvx runs, and no Envfile there

    def _refusal(self, env_file: Path, content: str) -> str:
        env_file.write_text(content, encoding="utf-8")
        wrapper = DotenvxWrapper(auto_install=False)
        wrapper._run = _no_dotenvx  # type: ignore[method-assign]

        with pytest.raises(DotenvxValueError) as excinfo:
            wrapper.encrypt(env_file)

        assert env_file.read_text(encoding="utf-8") == content
        assert not (env_file.parent / ".env.keys").exists()
        return " ".join(str(excinfo.value).split())

    def test_a_colon_assignment(self, tmp_path: Path) -> None:
        message = self._refusal(tmp_path / ".env", "API_KEY=abc\nDB_PASSWORD: hunter2\n")

        assert message == (
            f"Refusing to encrypt {tmp_path / '.env'}: dotenvx loads DB_PASSWORD, written as "
            "`KEY: value`, but encrypts only a `KEY=value` line, so it would leave it in "
            "plaintext. Write it with `=` instead (for example DB_PASSWORD=value), then "
            "encrypt again. Nothing was changed."
        )

    def test_names_dotenvx_cannot_read(self, tmp_path: Path) -> None:
        message = self._refusal(
            tmp_path / ".env", "API_KEY=abc\nCAFÉ=secretvalue1\nMY KEY=secretvalue2\n"
        )

        assert "dotenvx cannot read the names 'CAFÉ', 'MY KEY', so it skips those lines" in message
        assert "Rename each with ASCII letters, digits and underscores" in message
        assert "encryption key" not in message

    def test_every_kind_in_one_refusal(self, tmp_path: Path) -> None:
        message = self._refusal(
            tmp_path / ".env",
            "DB_PASSWORD=hunter2#Spring\nTOKEN: abc\nCAFÉ=secretvalue1\nOTHER: def\n",
        )

        assert (
            "leave part of DB_PASSWORD unencrypted. Put each of those values in quotes" in message
        )
        assert "dotenvx loads TOKEN, OTHER, written as `KEY: value`" in message
        assert "leave them in plaintext. Write them with `=` instead" in message
        assert "dotenvx cannot read the name 'CAFÉ', so it skips that line" in message
        assert message.endswith(", then encrypt again. Nothing was changed.")

    def test_a_colon_line_after_a_byte_order_mark(self, tmp_path: Path) -> None:
        message = self._refusal(tmp_path / ".env", "\ufeffDB_PASSWORD: hunter2\nAPI_KEY=abc\n")

        assert "dotenvx loads DB_PASSWORD, written as `KEY: value`" in message

    def test_a_colon_line_under_a_name_dotenvx_cannot_read(self, tmp_path: Path) -> None:
        message = self._refusal(tmp_path / ".env", "API_KEY=abc\nCAFÉ: secretvalue1\n")

        assert "dotenvx cannot read the name 'CAFÉ', so it skips that line" in message

    def test_a_line_with_no_name_before_its_equals(self, tmp_path: Path) -> None:
        """dotenvx skips ``=value1`` with no name before it; the refusal says so, not ``''``."""
        message = self._refusal(tmp_path / ".env", "API_KEY=abc\n=value1\nCAFÉ=x\n")

        assert "dotenvx cannot read the name 'CAFÉ', so it skips that line" in message
        assert "underscores. dotenvx skips a line with no name before its `=`" in message
        assert "''" not in message

    def test_a_plain_key_is_refused_where_an_envfile_has_dotenvx_encrypt_it(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Envfile").write_text("", encoding="utf-8")

        message = self._refusal(tmp_path / ".env", "NOTE_PLAIN: hello\n")

        assert "dotenvx loads NOTE_PLAIN, written as `KEY: value`" in message


class TestAnEncryptionThatLeftPlaintextNamesIt:
    """dotenvx can exit 0 without encrypting (#443): the message names what is left (#1051)."""

    def test_the_backend_names_the_values(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=abc\nDB_PASSWORD=hunter2\nNOTE_PLAIN=hi\n", encoding="utf-8")
        backend = DotenvxEncryptionBackend()
        monkeypatch.setattr(backend, "is_installed", lambda: True)
        wrapper = DotenvxWrapper(auto_install=False)
        wrapper.encrypt = lambda *_args, **_kwargs: None  # type: ignore[method-assign]
        backend._wrapper = wrapper

        result = backend.encrypt(env_file)

        assert not result.success
        assert result.message == (
            f"Encryption did not take effect: {env_file} still contains plaintext values "
            "(API_KEY, DB_PASSWORD). This usually means the encryption key was missing or "
            "invalid."
        )

    def test_push_names_the_values(self, tmp_path: Path) -> None:
        secret = tmp_path / ".env.production.secret"
        secret.write_text(
            f"export API_KEY=abc\nTOKEN={_CIPHERTEXT}\nAPI_KEY=def\n", encoding="utf-8"
        )

        error = PartialEncryptionError.encryption_did_not_take_effect(
            secret, plaintext_secret_names(secret, plain_keys=True)
        )

        assert f"{secret} still contains plaintext values (API_KEY)." in str(error)

    @pytest.mark.parametrize(
        ("content", "name"),
        [
            (f"\ufeffDB_PASSWORD: hunter2\nTOKEN={_CIPHERTEXT}\n", "DB_PASSWORD"),
            (f"CAFÉ: secretvalue1\nTOKEN={_CIPHERTEXT}\n", "CAFÉ"),
        ],
        ids=["byte-order-mark", "unreadable-colon"],
    )
    def test_the_check_after_dotenvx_counts_what_it_left(
        self, tmp_path: Path, content: str, name: str
    ) -> None:
        secret = tmp_path / ".env.production.secret"
        secret.write_text(content, encoding="utf-8")

        assert has_plaintext_secret_value(secret, plain_keys=True)
        assert plaintext_secret_names(secret, plain_keys=True) == [name]

    def test_a_file_that_cannot_be_read_has_no_names(self, tmp_path: Path) -> None:
        assert plaintext_secret_names(tmp_path / "missing") == []
        assert "plaintext values. This" in str(
            PartialEncryptionError.encryption_did_not_take_effect(tmp_path / "missing", [])
        )


class TestEncryptCheckSeesAColonAssignment:
    """python-dotenv drops ``KEY: value``, so ``encrypt --check`` called the file encrypted."""

    def test_the_report_counts_it(self) -> None:
        report = EncryptionReport(path=Path(".env"), is_fully_encrypted=True)
        report.encrypted_vars.add("API_KEY")
        text = (
            f"API_KEY={_CIPHERTEXT}\nSTRIPE_KEY: {_STRIPE_LIVE}\nREGION: eu\nNOTE: # a note\n"
            f"OLD: {_CIPHERTEXT}\n"
        )

        EncryptionDetector().add_colon_assignments(report, text)

        assert not report.is_fully_encrypted
        assert report.plaintext_vars == {"STRIPE_KEY", "REGION"}
        assert report.plaintext_secrets == {"STRIPE_KEY"}
        assert report.empty_vars == {"NOTE"}
        assert report.encrypted_vars == {"API_KEY", "OLD"}
        assert (
            "'STRIPE_KEY' is written as `STRIPE_KEY: value`, which dotenvx loads but never "
            "encrypts: write it as STRIPE_KEY=value"
        ) in report.warnings

    def test_colon_form_ciphertext_alone_is_fully_encrypted(self) -> None:
        """dotenvx decrypts ``TOKEN: encrypted:...``, so nothing in this file is plaintext."""
        report = EncryptionReport(path=Path(".env"))

        EncryptionDetector().add_colon_assignments(report, f"TOKEN: {_CIPHERTEXT}\n")

        assert report.encrypted_vars == {"TOKEN"}
        assert report.is_fully_encrypted

    def test_colon_form_ciphertext_with_a_hash_tail_is_plaintext(self) -> None:
        """dotenvx cuts ``KEY: encrypted:...#tail`` at the ``#`` and leaves the tail plaintext.

        As for a ``KEY=value`` line (#947): ciphertext never holds a ``#``.
        """
        report = EncryptionReport(path=Path(".env"))

        EncryptionDetector().add_colon_assignments(report, f"DB_PASSWORD: {_CIPHERTEXT}#hunter2\n")

        assert report.encrypted_vars == set()
        assert report.plaintext_vars == {"DB_PASSWORD"}
        assert report.plaintext_secrets == {"DB_PASSWORD"}
        assert not report.is_fully_encrypted
        assert report.warnings == [
            "'DB_PASSWORD' is written as `DB_PASSWORD: value`, which dotenvx loads but never "
            "encrypts: write it as DB_PASSWORD=value, in quotes: dotenvx ends an unquoted value "
            "at a `#` that touches it and keeps the rest of the line as a plaintext comment"
        ]

    def test_the_public_key_and_sops_metadata_are_no_variables(self) -> None:
        """The artifacts ``analyze`` skips are skipped in colon form too."""
        report = EncryptionReport(path=Path(".env"), is_fully_encrypted=True)
        text = (
            "DOTENV_PUBLIC_KEY_PRODUCTION: 02a3f53b749aecd26bba2f2986a54e822a9dade9b0\n"
            "sops_version: 3.9.0\n"
        )

        EncryptionDetector().add_colon_assignments(report, text)

        assert report.is_fully_encrypted
        assert not (report.plaintext_vars or report.plaintext_secrets or report.empty_vars)

    def test_a_schema_sensitive_name_is_a_secret(self) -> None:
        region = FieldMetadata(
            name="REGION",
            required=True,
            sensitive=True,
            default=None,
            description=None,
            field_type=str,
            annotation="str",
        )
        report = EncryptionReport(path=Path(".env"))
        schema = SchemaMetadata(class_name="Settings", module_path="m", fields={"REGION": region})

        EncryptionDetector().add_colon_assignments(report, "REGION: eu\n", schema)

        assert report.plaintext_secrets == {"REGION"}

    def test_the_cli_fails_the_check(self, tmp_path: Path) -> None:
        env_file = tmp_path / ".env"
        env_file.write_text(
            'DOTENV_PUBLIC_KEY="02a3f53b749aecd26bba2f2986a54e822a9dade9b09890167b"\n'
            f"API_KEY={_CIPHERTEXT}\nSTRIPE_KEY: {_STRIPE_LIVE}\n",
            encoding="utf-8",
        )

        result = CliRunner().invoke(app, ["encrypt", "--check", str(env_file)])

        output = " ".join(result.output.split())
        assert result.exit_code == 1, output
        assert "PLAINTEXT SECRETS DETECTED" in output
        assert "'STRIPE_KEY' is written as `STRIPE_KEY: value`" in output
        assert "Encryption ratio: 50%" in output

    def test_a_value_on_the_line_after_its_colon_is_no_variable_of_its_own(
        self, tmp_path: Path
    ) -> None:
        """#1104: dotenvx loads API_KEY and DB_PASSWORD; the check must not count a third."""
        env_file = tmp_path / ".env"
        env_file.write_text(f"API_KEY={_CIPHERTEXT}\nDB_PASSWORD:\n{_CIPHERTEXT}#x\n", "utf-8")

        result = CliRunner().invoke(app, ["encrypt", "--check", str(env_file)])

        output = " ".join(result.output.split())
        assert result.exit_code == 1, output
        assert "Encrypted: 1 Plaintext: 1" in output

    def test_a_continuation_line_does_not_override_an_earlier_variable(
        self, tmp_path: Path
    ) -> None:
        """#1104: a KEY=encrypted:... line inside a colon value must not hide an earlier KEY."""
        env_file = tmp_path / ".env"
        env_file.write_text(
            f"API_KEY=plain_secret\nREGION: {_CIPHERTEXT}\nNOTE:\nAPI_KEY={_CIPHERTEXT}\n",
            "utf-8",
        )

        result = CliRunner().invoke(app, ["encrypt", "--check", str(env_file)])

        output = " ".join(result.output.split())
        assert result.exit_code == 1, output
        assert "Encrypted: 1 Plaintext: 2" in output
        assert "'API_KEY' has a name suggesting sensitive data" in output


@pytest.mark.parametrize(
    "content",
    ["OTHER=x\nKEY=encrypted:\n", "OTHER=x\nKEY: encrypted:\n", 'OTHER=x\nKEY=\n"encrypted:"\n'],
    ids=["assignment", "colon", "value-on-next-line"],
)
def test_bare_encrypted_prefix_is_classified_alike_in_every_layout(content: str) -> None:
    """A bare ``encrypted:`` counts the same however its line is laid out (#1129 review).

    The value dotenvx rebuilds from a value on the next line was special-cased as
    plaintext, while ``KEY=encrypted:`` and ``KEY: encrypted:`` counted as encrypted.
    """
    from envdrift.core.encryption import without_continuation_lines
    from envdrift.core.parser import EnvParser

    env = without_continuation_lines(EnvParser().parse_string(content, lenient=True), content)
    detector = EncryptionDetector()
    report = detector.analyze(env)
    detector.add_colon_assignments(report, content)

    assert "KEY" in report.encrypted_vars
    assert "KEY" not in report.plaintext_vars

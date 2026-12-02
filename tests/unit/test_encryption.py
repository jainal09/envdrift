"""Tests for EncryptionDetector."""

import pytest
from typer.testing import CliRunner

from envdrift.cli import app
from envdrift.core.encryption import EncryptionDetector, without_continuation_lines
from envdrift.core.parser import EncryptionStatus, EnvParser


def _sops_value(data: str) -> str:
    """Build a SOPS ENC[...] value of the canonical shape (no real secret)."""
    return "ENC[AES256_GCM,data:" + data + ",iv:" + "ab" * 16 + ",tag:" + "cd" * 8 + ",type:str]"


class TestEncryptionDetector:
    """Test cases for EncryptionDetector."""

    def test_analyze_fully_encrypted(self, tmp_encrypted_env_file):
        """Analyze fully encrypted file."""
        parser = EnvParser()
        env = parser.parse(tmp_encrypted_env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        # Most vars should be encrypted (HOST, PORT, DEBUG, NEW_FEATURE_FLAG are plaintext)
        assert len(report.encrypted_vars) >= 4
        assert len(report.plaintext_vars) >= 3

    def test_analyze_partial_encrypted(self, tmp_path, partial_encrypted_content):
        """Analyze partially encrypted file."""
        env_file = tmp_path / ".env"
        env_file.write_text(partial_encrypted_content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert report.is_fully_encrypted is False
        assert len(report.encrypted_vars) > 0
        assert len(report.plaintext_vars) > 0

    def test_detect_plaintext_secrets(self, tmp_path, env_with_secrets):
        """Detect plaintext secrets."""
        env_file = tmp_path / ".env"
        env_file.write_text(env_with_secrets)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        # Should detect suspicious plaintext values
        assert len(report.plaintext_secrets) > 0
        assert "API_KEY" in report.plaintext_secrets or any(
            "API" in s for s in report.plaintext_secrets
        )

    def test_should_block_commit(self, tmp_path, env_with_secrets):
        """Block commit when plaintext secrets detected."""
        env_file = tmp_path / ".env"
        env_file.write_text(env_with_secrets)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert detector.should_block_commit(report) is True

    def test_should_not_block_encrypted(self, tmp_path):
        """Don't block commit when all secrets encrypted."""
        content = """
API_KEY="encrypted:BDQE123..."
JWT_SECRET="encrypted:BDQE456..."
DEBUG=true
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert detector.should_block_commit(report) is False

    def test_public_key_artifact_not_treated_as_plaintext_secret(self, tmp_path):
        """A fully-encrypted .secret file must not be blocked by its public key.

        dotenvx names the public key of `.env.production.secret` as
        `DOTENV_PUBLIC_KEY_PRODUCTION_SECRET`, which matches the `*_SECRET`
        sensitive-name heuristic. It is a public key (plaintext-safe), so it must
        not count as a plaintext secret nor keep the file from reporting as fully
        encrypted — otherwise the pre-commit hook blocks a correctly-encrypted
        `.secret`.
        """
        content = (
            "#/---[DOTENV_PUBLIC_KEY]---/\n"
            'DOTENV_PUBLIC_KEY_PRODUCTION_SECRET="034c65f520ec607225d1344fdb'
            'ace9c31b06c1c8095f413c9cc50abb105f7124e3"\n'
            'API_KEY="encrypted:BDQE123..."\n'
            'DB_PASSWORD="encrypted:BDQE456..."\n'
        )
        env_file = tmp_path / ".env.production.secret"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert "DOTENV_PUBLIC_KEY_PRODUCTION_SECRET" not in report.plaintext_secrets
        assert "DOTENV_PUBLIC_KEY_PRODUCTION_SECRET" not in report.plaintext_vars
        assert detector.should_block_commit(report) is False
        assert report.is_fully_encrypted is True

    def test_sops_metadata_trailer_not_counted_in_tallies(self, tmp_path):
        """A fully SOPS-encrypted file reports as fully encrypted (#441).

        `sops --encrypt --input-type dotenv --output-type dotenv` appends a flat
        metadata trailer: sops_version= / sops_lastmodified= /
        sops_unencrypted_suffix= / the recipient public key are PLAINTEXT lines
        and sops_mac= is ciphertext (the fixture mirrors byte-for-byte what the
        real sops binary writes — see tests/unit/test_partial_encryption_sops.py).
        Pre-fix, analyze() counted the trailer in the tallies, so `encrypt
        --check` reported a genuine fully-SOPS-encrypted file as "partially
        encrypted" (Encrypted: 3, Plaintext: 4, ratio 43%). The trailer is SOPS
        bookkeeping, not user data — it must not sway the tallies.
        """
        content = (
            "DB_PASSWORD=" + _sops_value("U5dotp3cMQ==") + "\n"
            "API_KEY=" + _sops_value("oNgtRJRCHtOh669puic=") + "\n"
            "sops_age__list_0__map_recipient="
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n"
            "sops_lastmodified=2026-06-08T14:15:34Z\n"
            "sops_mac=" + _sops_value("iBjKMupTM") + "\n"
            "sops_unencrypted_suffix=_unencrypted\n"
            "sops_version=3.13.1\n"
        )
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert report.encrypted_vars == {"DB_PASSWORD", "API_KEY"}
        assert report.plaintext_vars == set()
        assert report.is_fully_encrypted is True
        assert detector.should_block_commit(report) is False

    def test_sops_key_group_metadata_not_counted_in_tallies(self, tmp_path):
        """A file SOPS encrypted for Shamir key groups reports as fully encrypted.

        With ``key_groups`` in ``.sops.yaml``, sops 3.13.3 records each group's
        recipient one level deeper (the fixture is what it writes for two age groups).
        Those four lines were counted as plaintext variables, so `encrypt --check`
        reported the file as "partially encrypted" (Plaintext: 4).
        """
        armor = "-----BEGIN AGE ENCRYPTED FILE-----\\nYWdl\\n-----END AGE ENCRYPTED FILE-----\\n"
        content = (
            "DB_PASSWORD=" + _sops_value("U5dotp3cMQ==") + "\n"
            "API_KEY=" + _sops_value("oNgtRJRCHtOh669puic=") + "\n"
            f"sops_key_groups__list_0__map_age__list_0__map_enc={armor}\n"
            "sops_key_groups__list_0__map_age__list_0__map_recipient="
            "age1c89jtrvyl72y0muvdp5lm3jpemvc2gr303up4g37tuq4uftcku3q4svqau\n"
            f"sops_key_groups__list_1__map_age__list_0__map_enc={armor}\n"
            "sops_key_groups__list_1__map_age__list_0__map_recipient="
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n"
            "sops_lastmodified=2026-11-29T22:16:30Z\n"
            "sops_mac=" + _sops_value("iBjKMupTM") + "\n"
            "sops_shamir_threshold=2\n"
            "sops_unencrypted_suffix=_unencrypted\n"
            "sops_version=3.13.3\n"
        )
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        report = EncryptionDetector().analyze(EnvParser().parse(env_file))

        assert report.encrypted_vars == {"DB_PASSWORD", "API_KEY"}
        assert report.plaintext_vars == set()
        assert report.is_fully_encrypted is True

    def test_sops_prefixed_user_var_still_counted_as_plaintext(self, tmp_path):
        """A user var merely named ``sops_<x>`` stays in the plaintext scan (#441).

        The SOPS-metadata skip matches the EXACT metadata key family shared with
        partial_encryption (#416), not a bare ``sops_`` prefix — a real user
        secret such as ``sops_token=…`` must still count as a plaintext secret.
        """
        content = "API_KEY=" + _sops_value("oNgtRJRCHtOh669puic=") + "\nsops_token=plain-cred\n"
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert "sops_token" in report.plaintext_vars
        assert "sops_token" in report.plaintext_secrets
        assert report.is_fully_encrypted is False
        assert detector.should_block_commit(report) is True

    def test_bare_sops_provider_named_user_var_counted_as_plaintext(self, tmp_path):
        """A user var literally named ``sops_age`` stays in the plaintext scan.

        Real sops (verified against the pinned 3.13.2 binary) never emits a
        bare ``sops_<provider>`` key nor a single-underscore
        ``sops_<provider>_<field>`` one — key groups only appear
        double-underscore flattened (``sops_age__list_0__map_enc``). Pre-fix,
        the group matcher's ``$``/single-``_`` alternatives skipped such user
        vars, so ``encrypt --check`` reported the file fully encrypted and
        ``should_block_commit`` failed open on a plaintext credential.
        """
        # Secret-looking value built by concatenation (push-protection).
        content = (
            "API_KEY=" + _sops_value("oNgtRJRCHtOh669puic=") + "\nsops_age=sk-" + "plain-cred\n"
        )
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert "sops_age" in report.plaintext_vars
        assert "sops_age" in report.plaintext_secrets
        assert report.is_fully_encrypted is False
        assert detector.should_block_commit(report) is True

    def test_has_encrypted_header(self):
        """Check for dotenvx encryption header."""
        detector = EncryptionDetector()

        encrypted_content = """#/---BEGIN DOTENV ENCRYPTED---/
DOTENV_PUBLIC_KEY_PRODUCTION="03abc123..."
FOO="encrypted:xyz"
"""
        assert detector.has_encrypted_header(encrypted_content) is True

        plaintext_content = """
FOO=bar
BAZ=qux
"""
        assert detector.has_encrypted_header(plaintext_content) is False

    def test_is_file_encrypted(self, tmp_path):
        """Quick check if file is encrypted."""
        detector = EncryptionDetector()

        encrypted_file = tmp_path / ".env.encrypted"
        encrypted_file.write_text("#/---BEGIN DOTENV ENCRYPTED---/\nFOO=bar")
        assert detector.is_file_encrypted(encrypted_file) is True

        plain_file = tmp_path / ".env.plain"
        plain_file.write_text("FOO=bar")
        assert detector.is_file_encrypted(plain_file) is False

        nonexistent = tmp_path / ".env.nonexistent"
        assert detector.is_file_encrypted(nonexistent) is False

    def test_detection_on_non_utf8_and_directory_does_not_crash(self, tmp_path):
        """#13: a binary/non-UTF-8 file or a directory has no encryption markers.

        ``detect_backend_for_file`` used to read the file as UTF-8 with no guard,
        so decrypt's auto-detect crashed with an uncaught UnicodeDecodeError on a
        binary blob. It (and ``is_file_encrypted``) must return None/False
        gracefully instead.
        """
        detector = EncryptionDetector()

        blob = tmp_path / "blob.env"
        blob.write_bytes(b"\x00\x01\x02\xff\xfe\xfd\x80\x81\x82\xc0\xc1")
        assert detector.detect_backend_for_file(blob) is None
        assert detector.is_file_encrypted(blob) is False

        a_dir = tmp_path / "adir"
        a_dir.mkdir()
        assert detector.detect_backend_for_file(a_dir) is None
        assert detector.is_file_encrypted(a_dir) is False

    def test_encryption_ratio(self, tmp_path):
        """Test encryption ratio calculation."""
        # 2 encrypted, 2 plaintext = 50%
        content = """
ENC1="encrypted:abc"
ENC2="encrypted:def"
PLAIN1=value1
PLAIN2=value2
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert report.encryption_ratio == 0.5

    def test_get_recommendations(self, tmp_path):
        """Test recommendation generation."""
        content = """
API_KEY=sk-plaintext
DATABASE_URL=postgres://user:pass@host/db
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)
        recommendations = detector.get_recommendations(report)

        assert len(recommendations) > 0
        assert any("encrypt" in r.lower() for r in recommendations)

    def test_analyze_with_schema(self, tmp_path, test_settings_class):
        """Analyze with schema for sensitive field detection."""
        from envdrift.core.schema import SchemaLoader

        content = """
DATABASE_URL=postgres://localhost/db
REDIS_URL=redis://localhost:6379
API_KEY=plaintext-key
JWT_SECRET=plaintext-secret
HOST=0.0.0.0
PORT=8000
DEBUG=true
NEW_FEATURE_FLAG=enabled
"""
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        loader = SchemaLoader()
        schema = loader.extract_metadata(test_settings_class)

        detector = EncryptionDetector()
        report = detector.analyze(env, schema)

        # Should detect schema-defined sensitive fields as plaintext secrets
        assert "DATABASE_URL" in report.plaintext_secrets
        assert "API_KEY" in report.plaintext_secrets
        assert "JWT_SECRET" in report.plaintext_secrets
        assert len(report.warnings) > 0

    def test_empty_file(self, tmp_path):
        """Handle empty env file."""
        env_file = tmp_path / ".env"
        env_file.write_text("")

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)

        assert report.total_vars == 0
        assert report.encryption_ratio == 0.0
        assert report.is_fully_encrypted is False

    def test_detect_sops_backend(self, tmp_path):
        """Detect SOPS markers in content and files."""
        detector = EncryptionDetector()
        content = 'KEY="ENC[AES256_GCM,data:abc,iv:xyz,tag:123,type:str]"'

        assert detector.has_sops_header(content) is True
        assert detector.detect_backend(content) == "sops"

        env_file = tmp_path / ".env"
        env_file.write_text(content)
        assert detector.detect_backend_for_file(env_file) == "sops"

    def test_plaintext_sops_substring_not_detected_as_sops(self, tmp_path):
        """#413 — a bare ``sops:`` substring in plaintext is NOT SOPS-encrypted.

        ``has_sops_header`` / ``detect_backend`` / ``detect_backend_for_file`` /
        ``is_file_encrypted`` used unanchored ``"sops:" in content`` substring
        checks, so a plaintext value like ``VAULT_ADDR=https://sops:8200`` was
        misclassified as SOPS-encrypted — causing ``decrypt`` with no ``--backend``
        to auto-select sops and attempt a SOPS decrypt of a plaintext file. The
        checks are now line-anchored.
        """
        detector = EncryptionDetector()
        content = "VAULT_ADDR=https://sops:8200\nAPI_KEY=plain"

        assert detector.has_sops_header(content) is False
        assert detector.detect_backend(content) is None

        env_file = tmp_path / ".env"
        env_file.write_text(content)
        assert detector.detect_backend_for_file(env_file) is None
        assert detector.is_file_encrypted(env_file) is False

    def test_genuine_sops_metadata_block_still_detected(self, tmp_path):
        """A real line-anchored SOPS metadata block is still detected (no regression)."""
        detector = EncryptionDetector()
        for content in (
            "key: value\nsops:\n  version: 3.8.1\n",  # YAML
            "API_KEY=plain\nsops_version=3.13.1\n",  # dotenv metadata trailer
            "API_KEY=plain\nsops_mac=abc123\n",
        ):
            assert detector.has_sops_header(content) is True, content
            assert detector.detect_backend(content) == "sops", content

    def test_detect_dotenvx_backend(self, tmp_path):
        """Detect dotenvx headers and markers."""
        detector = EncryptionDetector()
        content = "#/---BEGIN DOTENV ENCRYPTED---/\nDOTENV_PUBLIC_KEY=abc\nKEY=encrypted:xyz"

        assert detector.has_dotenvx_header(content) is True
        assert detector.detect_backend(content) == "dotenvx"

        env_file = tmp_path / ".env"
        env_file.write_text(content)
        assert detector.detect_backend_for_file(env_file) == "dotenvx"

    def test_detect_value_backend(self):
        """Detect backend type for encrypted values."""
        detector = EncryptionDetector()

        assert detector.detect_value_backend("encrypted:abc") == "dotenvx"
        assert detector.detect_value_backend("ENC[AES256_GCM,data:abc]") == "sops"
        assert detector.detect_value_backend("plain") is None

    def test_get_recommendations_for_sops(self, tmp_path):
        """Recommendation should use --backend sops when detected."""
        content = "API_KEY=sk-plaintext"
        env_file = tmp_path / ".env"
        env_file.write_text(content)

        parser = EnvParser()
        env = parser.parse(env_file)

        detector = EncryptionDetector()
        report = detector.analyze(env)
        report.detected_backend = "sops"

        recommendations = detector.get_recommendations(report)

        assert any("--backend sops" in r for r in recommendations)

    def test_is_value_encrypted_sops(self):
        """Treat SOPS values as encrypted."""
        detector = EncryptionDetector()

        assert detector.is_value_encrypted("ENC[AES256_GCM,data:abc]") is True
        assert detector.is_value_encrypted("plaintext") is False


class TestSplitAndContinuationAssignments:
    """Regression tests for dotenvx split/multiline assignments and SOPS continuation gating."""

    @pytest.mark.parametrize(
        ("content", "expected_name", "expected_value"),
        [
            (
                "DB_PASSWORD=\n`start\nAPI_KEY=plain_secret\nend`\n",
                "DB_PASSWORD",
                "start\nAPI_KEY=plain_secret\nend",
            ),
            (
                'DB_PASSWORD=\n"start\nAPI_KEY=plain_secret\nend"\n',
                "DB_PASSWORD",
                "start\nAPI_KEY=plain_secret\nend",
            ),
            (
                "DB_PASSWORD=\n'start\nAPI_KEY=plain_secret\nend'\n",
                "DB_PASSWORD",
                "start\nAPI_KEY=plain_secret\nend",
            ),
            (
                "DB_PASSWORD\n=plain_secret\n",
                "DB_PASSWORD",
                "plain_secret",
            ),
            (
                "CONFIG=`" + "sk-" + "live-123456\nend`\n",
                "CONFIG",
                "sk-" + "live-123456\nend",
            ),
        ],
    )
    def test_without_continuation_lines_reconstructs_split_plaintext_secrets(
        self, content: str, expected_name: str, expected_value: str
    ):
        """Split non-colon assignments keep their full dotenvx value and block commits."""
        parser = EnvParser()
        raw_env = parser.parse_string(content, lenient=True)
        filtered = without_continuation_lines(raw_env, content)

        assert "API_KEY" not in filtered.variables
        var = filtered.variables[expected_name]
        assert var.value == expected_value
        assert var.encryption_status == EncryptionStatus.PLAINTEXT

        detector = EncryptionDetector()
        report = detector.analyze(filtered, include_overridden_assignments=True)
        assert expected_name in report.plaintext_secrets
        assert detector.should_block_commit(report) is True

    def test_without_continuation_lines_handles_split_ciphertext_and_unquoted_next_line(self):
        """Quoted/split-= ciphertexts classify as encrypted; unquoted next-line stays empty."""
        parser = EnvParser()
        detector = EncryptionDetector()
        cipher = "encrypted:BD" + "1" * 32

        for encrypted_content in (
            f'DB_PASSWORD=\n"{cipher}"\n',
            f"DB_PASSWORD=\n`{cipher}`\n",
            f"DB_PASSWORD\n={cipher}\n",
        ):
            filtered = without_continuation_lines(
                parser.parse_string(encrypted_content, lenient=True),
                encrypted_content,
            )
            var = filtered.variables["DB_PASSWORD"]
            assert var.value == cipher
            assert var.encryption_status == EncryptionStatus.ENCRYPTED
            assert var.encryption_backend == "dotenvx"
            report = detector.analyze(filtered, include_overridden_assignments=True)
            assert report.is_fully_encrypted is True
            assert detector.should_block_commit(report) is False

        cut_content = f"DB_PASSWORD\n={cipher}#plaintext_tail\n"
        cut_filtered = without_continuation_lines(
            parser.parse_string(cut_content, lenient=True),
            cut_content,
        )
        assert cut_filtered.variables["DB_PASSWORD"].encryption_status == EncryptionStatus.PLAINTEXT

        # Real dotenvx reads ``DB_PASSWORD=`` followed by an unquoted next line as ``""``.
        for unquoted_next in ("DB_PASSWORD=\nplain_secret\n", f"DB_PASSWORD=\n{cipher}\n"):
            filtered = without_continuation_lines(
                parser.parse_string(unquoted_next, lenient=True),
                unquoted_next,
            )
            var = filtered.variables["DB_PASSWORD"]
            assert var.value == ""
            assert var.encryption_status == EncryptionStatus.EMPTY
            report = detector.analyze(filtered, include_overridden_assignments=True)
            assert report.encrypted_vars == set()
            assert report.empty_vars == {"DB_PASSWORD"}

    def test_without_continuation_lines_reclassifies_shadowed_duplicates(self):
        """Shadowed split assignments are reclassified in ``assignments`` when overridden."""
        parser = EnvParser()
        detector = EncryptionDetector()
        cipher = "encrypted:BD" + "1" * 32

        shadowed_plain = f'DB_PASSWORD=\n`plain_secret`\nDB_PASSWORD="{cipher}"\n'
        filtered = without_continuation_lines(
            parser.parse_string(shadowed_plain, lenient=True),
            shadowed_plain,
        )
        assert filtered.variables["DB_PASSWORD"].encryption_status == EncryptionStatus.ENCRYPTED
        assert filtered.assignments[0].value == "plain_secret"
        assert filtered.assignments[0].encryption_status == EncryptionStatus.PLAINTEXT
        report = detector.analyze(filtered, include_overridden_assignments=True)
        assert "DB_PASSWORD" in report.plaintext_secrets
        assert detector.should_block_commit(report) is True

        shadowing_enc = f'DB_PASSWORD="plain_secret"\nDB_PASSWORD=\n"{cipher}"\n'
        filtered_rev = without_continuation_lines(
            parser.parse_string(shadowing_enc, lenient=True),
            shadowing_enc,
        )
        assert filtered_rev.variables["DB_PASSWORD"].encryption_status == EncryptionStatus.ENCRYPTED
        assert filtered_rev.assignments[0].encryption_status == EncryptionStatus.PLAINTEXT
        assert detector.should_block_commit(
            detector.analyze(filtered_rev, include_overridden_assignments=True)
        )
        assert not detector.should_block_commit(
            detector.analyze(filtered_rev, include_overridden_assignments=False)
        )

    @pytest.mark.parametrize(
        "content",
        [
            "DB_PASSWORD=\n`start\nAPI_KEY=plain_secret\nend`\n",
            'DB_PASSWORD=\n"start\nAPI_KEY=plain_secret\nend"\n',
            "DB_PASSWORD\n=plain_secret\n",
        ],
    )
    def test_cli_encrypt_check_blocks_split_plaintext_secret(
        self, tmp_path, monkeypatch, content: str
    ):
        """CLI ``encrypt --check`` exits 1 on split non-colon plaintext secrets."""
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text(content, encoding="utf-8")

        result = CliRunner().invoke(app, ["encrypt", "--check", str(env_file)])
        normalized = " ".join(result.output.split())

        assert result.exit_code == 1
        assert "DB_PASSWORD" in normalized

    def test_cli_encrypt_check_accepts_split_ciphertext_and_handles_unquoted_line(
        self, tmp_path, monkeypatch
    ):
        """CLI ``encrypt --check`` accepts quoted/split-= ciphertext on the next line."""
        monkeypatch.chdir(tmp_path)
        cipher = "encrypted:BD" + "1" * 32
        runner = CliRunner()

        for content in (f'DB_PASSWORD=\n"{cipher}"\n', f"DB_PASSWORD\n={cipher}\n"):
            env_file = tmp_path / ".env"
            env_file.write_text(content, encoding="utf-8")
            result = runner.invoke(app, ["encrypt", "--check", str(env_file)])
            assert result.exit_code == 0, " ".join(result.output.split())

        # Unquoted next-line values are read as empty by dotenvx, not as ciphertext.
        for content in ("DB_PASSWORD=\nplain_secret\n", f"DB_PASSWORD=\n{cipher}\n"):
            env_file = tmp_path / ".env"
            env_file.write_text(content, encoding="utf-8")
            filtered = without_continuation_lines(
                EnvParser().parse_string(content, lenient=True), content
            )
            report = EncryptionDetector().analyze(filtered)
            assert report.encrypted_vars == set()
            assert report.empty_vars == {"DB_PASSWORD"}
            result = runner.invoke(app, ["encrypt", "--check", str(env_file)])
            assert result.exit_code == 0, " ".join(result.output.split())

    def test_cli_encrypt_check_blocks_multiline_value_starting_with_ciphertext(
        self, tmp_path, monkeypatch
    ):
        """A multiline value that merely starts with ``encrypted:`` is plaintext, not ciphertext."""
        monkeypatch.chdir(tmp_path)
        cipher = "encrypted:BD" + "1" * 40
        runner = CliRunner()

        for content in (
            f"API_TOKEN=`{cipher}\nDB_PASSWORD=hunter2`\n",
            f"API_TOKEN=`{cipher}\nplain_tail`\n",
            f'API_TOKEN="{cipher}\nplain_tail"\n',
        ):
            env_file = tmp_path / ".env"
            env_file.write_text(content, encoding="utf-8")
            filtered = without_continuation_lines(
                EnvParser().parse_string(content, lenient=True), content
            )
            report = EncryptionDetector().analyze(filtered)
            assert report.encrypted_vars == set()
            assert "API_TOKEN" in report.plaintext_vars
            result = runner.invoke(app, ["encrypt", "--check", str(env_file)])
            assert result.exit_code == 1, " ".join(result.output.split())

    @pytest.mark.parametrize(
        "prefix",
        ["NOTE:", "DB_PASSWORD:"],
    )
    def test_cli_encrypt_check_sops_does_not_apply_dotenvx_colon_continuations(
        self, tmp_path, monkeypatch, prefix: str
    ):
        """``encrypt --check --backend sops`` flags both ``KEY=value`` after ``KEY:`` and ``KEY: value``."""
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text(f"{prefix}\nAPI_KEY=plain_secret\n", encoding="utf-8")

        result = CliRunner().invoke(app, ["encrypt", "--check", "--backend", "sops", str(env_file)])
        normalized = " ".join(result.output.split())

        assert result.exit_code == 1
        assert "API_KEY" in normalized

    def test_cli_encrypt_check_sops_blocks_colon_secrets(self, tmp_path, monkeypatch):
        """``encrypt --check --backend sops`` still flags ``KEY: value`` plaintext secrets."""
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        secret_key = "sk_live_" + "abcdef123456"
        env_file.write_text(
            f"OTHER=1\nAPI_KEY: {secret_key}\nDB_PASSWORD: hunter2\n",
            encoding="utf-8",
        )

        result = CliRunner().invoke(app, ["encrypt", "--check", "--backend", "sops", str(env_file)])
        normalized = " ".join(result.output.split())

        assert result.exit_code == 1
        assert "API_KEY" in normalized
        assert "DB_PASSWORD" in normalized

    def test_cli_encrypt_check_sops_colon_warning_names_sops(self, tmp_path, monkeypatch):
        """The ``KEY: value`` warning says what sops does with the line, not dotenvx."""
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("OTHER=1\nDB_PASSWORD: hunter2#note\n", encoding="utf-8")

        result = CliRunner().invoke(app, ["encrypt", "--check", "--backend", "sops", str(env_file)])
        normalized = " ".join(result.output.split())

        assert result.exit_code == 1
        # sops refuses the whole file ("invalid dotenv input line") and keeps a `#` in a
        # value, so neither dotenvx's behaviour nor its `#` advice applies.
        assert "sops rejects" in normalized
        assert "dotenvx" not in normalized
        assert "in quotes" not in normalized

    @pytest.mark.parametrize(
        ("content", "owner_name", "secret_name"),
        [
            ("DATABASE:\nDB_PASSWORD=hunter2\n", "DATABASE", "DB_PASSWORD"),
            ("NOTE=\n`start\nAPI_KEY=plain_secret\nend`\n", "NOTE", "API_KEY"),
        ],
        ids=["colon-continuation-secret", "multiline-backtick-continuation-secret"],
    )
    def test_dropped_continuation_binding_keeps_counts_clean_but_blocks_plaintext_secret(
        self, tmp_path, monkeypatch, content: str, owner_name: str, secret_name: str
    ):
        """Dropped continuation bindings stay out of counts while blocking ``encrypt --check``."""
        monkeypatch.chdir(tmp_path)
        parser = EnvParser()
        detector = EncryptionDetector()

        filtered = without_continuation_lines(parser.parse_string(content, lenient=True), content)
        report = detector.analyze(filtered)
        detector.add_colon_assignments(report, content)

        assert report.total_vars == 1
        assert report.plaintext_vars == {owner_name}
        assert secret_name in report.plaintext_secrets
        assert detector.should_block_commit(report) is True

        env_file = tmp_path / ".env"
        env_file.write_text(content, encoding="utf-8")
        cli_res = CliRunner().invoke(app, ["encrypt", "--check", str(env_file)])
        normalized = " ".join(cli_res.output.split())
        assert cli_res.exit_code == 1
        assert secret_name in normalized

    def test_continuation_secret_respects_include_overridden_assignments(self):
        """Overridden continuation secret is skipped unless ``include_overridden_assignments=True``."""
        cipher = "encrypted:BD" + "1" * 34
        content = f"NOTE:\nAPI_KEY=plain_secret\nAPI_KEY={cipher}\n"
        filtered = without_continuation_lines(
            EnvParser().parse_string(content, lenient=True), content
        )
        detector = EncryptionDetector()

        default_report = detector.analyze(filtered, include_overridden_assignments=False)
        assert "API_KEY" not in default_report.plaintext_secrets

        all_report = detector.analyze(filtered, include_overridden_assignments=True)
        assert "API_KEY" in all_report.plaintext_secrets

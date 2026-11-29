"""Regression tests for #945: a boolean setting accepts only a TOML boolean.

Every boolean in ``envdrift.toml`` was read with a bare ``.get()``, so a quoted
``"false"`` loaded as the string ``'false'``. A non-empty string is truthy, so the
option the user turned off was on: ``ephemeral_keys = "false"`` made ``sync`` store no
key and still say "All services synced successfully".

Sections validated at load time now refuse such a value with a clean config error.
``[partial_encryption]`` and ``[guardian]`` defer their validation so a mistake in them
never fails a command that does not use them (#413), so their booleans are refused where
a command reads them. These tests load real files from ``tmp_path`` and drive the real
CLI with ``CliRunner``.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from textwrap import dedent

import pytest
from typer.testing import CliRunner

import envdrift.agent.registry as registry_module
from envdrift.cli import app
from envdrift.config import (
    ConfigLoadError,
    ConfigValidationError,
    GuardianWatchConfig,
    load_config,
    validate_partial_encryption_environments,
)
from envdrift.scanner.base import EXIT_OPERATIONAL_ERROR
from envdrift.sync.config import SyncConfig, SyncConfigError

runner = CliRunner()


def _flat(output: str) -> str:
    """Normalize Rich output for substring asserts (CI wraps narrow COLUMNS)."""
    return " ".join(output.split())


def _write(path: Path, text: str) -> Path:
    path.write_text(dedent(text), encoding="utf-8")
    return path


# Every boolean setting of a section that is validated when the config loads.
LOAD_TIME_BOOLEANS = [
    ("validation", "check_encryption"),
    ("validation", "strict_extra"),
    ("vault.sync", "ephemeral_keys"),
    ("encryption", "smart_encryption"),
    ("encryption.dotenvx", "auto_install"),
    ("encryption.sops", "auto_install"),
    ("guard", "auto_install"),
    ("guard", "include_history"),
    ("guard", "skip_clear_files"),
    ("guard", "skip_encrypted_files"),
    ("guard", "skip_duplicate"),
    ("guard", "skip_gitignored"),
    ("guard", "verify_secrets"),
]


class TestLoadTimeBooleans:
    @pytest.mark.parametrize(("section", "key"), LOAD_TIME_BOOLEANS)
    def test_quoted_false_is_refused(self, tmp_path: Path, section: str, key: str) -> None:
        """``key = "false"`` used to load as a truthy string, turning the option on."""
        config = _write(tmp_path / "envdrift.toml", f'[{section}]\n{key} = "false"\n')

        with pytest.raises(ConfigLoadError) as excinfo:
            load_config(config)

        message = str(excinfo.value)
        assert f"[{section}] {key} must be a boolean (true or false), got 'false'" in message

    @pytest.mark.parametrize("value", ["1", "0", '"yes"', '"true"', "[]"])
    def test_any_non_boolean_is_refused(self, tmp_path: Path, value: str) -> None:
        config = _write(tmp_path / "envdrift.toml", f"[vault.sync]\nephemeral_keys = {value}\n")

        with pytest.raises(ConfigLoadError, match=r"\[vault\.sync\] ephemeral_keys must be"):
            load_config(config)

    def test_booleans_still_load(self, tmp_path: Path) -> None:
        """A TOML ``true``/``false`` loads as that boolean, each one flipped from its default."""
        config = _write(
            tmp_path / "envdrift.toml",
            """\
            [validation]
            check_encryption = false
            strict_extra = false

            [vault.sync]
            ephemeral_keys = true

            [encryption]
            smart_encryption = true

            [encryption.dotenvx]
            auto_install = true

            [encryption.sops]
            auto_install = true

            [guard]
            auto_install = false
            include_history = true
            skip_clear_files = true
            skip_encrypted_files = false
            skip_duplicate = true
            skip_gitignored = true
            verify_secrets = true
            """,
        )

        loaded = load_config(config)

        assert loaded.validation.check_encryption is False
        assert loaded.validation.strict_extra is False
        assert loaded.vault.sync.ephemeral_keys is True
        assert loaded.encryption.smart_encryption is True
        assert loaded.encryption.dotenvx_auto_install is True
        assert loaded.encryption.sops_auto_install is True
        guard = loaded.guard
        assert guard.auto_install is False
        assert guard.include_history is True
        assert guard.skip_clear_files is True
        assert guard.skip_encrypted_files is False
        assert guard.skip_duplicate is True
        assert guard.skip_gitignored is True
        assert guard.verify_secrets is True

    def test_pyproject_quoted_boolean_is_refused(self, tmp_path: Path) -> None:
        config = _write(
            tmp_path / "pyproject.toml",
            '[tool.envdrift.vault.sync]\nephemeral_keys = "false"\n',
        )

        with pytest.raises(ConfigLoadError, match=r"ephemeral_keys must be a boolean"):
            load_config(config)

    def test_sync_config_from_toml_refuses_quoted_ephemeral_keys(self) -> None:
        """The explicit ``--config`` loader refuses it too, as it does in a mapping."""
        with pytest.raises(SyncConfigError) as excinfo:
            SyncConfig.from_toml({"ephemeral_keys": "false", "mappings": []})

        assert "'ephemeral_keys' must be a boolean in [vault.sync], got str: 'false'" in str(
            excinfo.value
        )

    def test_sync_config_from_toml_keeps_a_real_boolean(self) -> None:
        assert SyncConfig.from_toml({"ephemeral_keys": True}).ephemeral_keys is True
        assert SyncConfig.from_toml({}).ephemeral_keys is False

    def test_sync_lists_the_quoted_setting_and_stores_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``sync`` stops on the config error before it reaches the vault."""
        _write(
            tmp_path / "envdrift.toml",
            """\
            [vault]
            provider = "aws"

            [vault.sync]
            ephemeral_keys = "false"

            [[vault.sync.mappings]]
            secret_name = "svc-key"
            folder_path = "."
            """,
        )
        monkeypatch.chdir(tmp_path)

        result = runner.invoke(app, ["sync", "--force"])

        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, SystemExit), repr(result.exception)
        out = _flat(result.output)
        assert "[vault.sync] ephemeral_keys must be a boolean (true or false)" in out
        assert "All services synced successfully" not in out


class TestDeferredBooleans:
    """``[partial_encryption]`` and ``[guardian]`` are refused where they are read."""

    def test_load_config_still_defers_both_sections(self, tmp_path: Path) -> None:
        """A command that does not use them still loads the config (#413)."""
        from envdrift.config import partial_encryption_enabled

        config = _write(
            tmp_path / "envdrift.toml",
            """\
            [partial_encryption]
            enabled = "false"

            [[partial_encryption.environments]]
            name = "production"
            secrets_only = "false"

            [guardian]
            enabled = "false"
            notify = "no"
            """,
        )

        loaded = load_config(config)

        with pytest.raises(
            ConfigValidationError,
            match=r"\[partial_encryption\] enabled must be a boolean \(true or false\), "
            r"got 'false'",
        ):
            partial_encryption_enabled(loaded.partial_encryption)
        with pytest.raises(ConfigValidationError, match=r"\[guardian\] enabled must be a boolean"):
            loaded.guardian.is_enabled()

    def test_secrets_only_is_refused_before_any_environment_is_used(self, tmp_path: Path) -> None:
        from envdrift.config import checked_partial_environments, partial_encryption_enabled

        config = _write(
            tmp_path / "envdrift.toml",
            """\
            [partial_encryption]
            enabled = true

            [[partial_encryption.environments]]
            name = "production"
            secrets_only = "false"
            clear_file = ".env.production.clear"
            secret_file = ".env.production.secret"
            combined_file = ".env.production"
            """,
        )
        partial = load_config(config).partial_encryption

        assert partial_encryption_enabled(partial) is True
        expected = (
            r"partial_encryption environment 'production': secrets_only must be a boolean "
            r"\(true or false\), got 'false'"
        )
        with pytest.raises(ConfigValidationError, match=expected):
            checked_partial_environments(partial)
        # It used to select secrets-only mode and ask for a secrets_dir instead.
        with pytest.raises(ConfigValidationError, match=expected):
            validate_partial_encryption_environments(partial.environments)

    def test_real_booleans_pass_the_deferred_checks(self, tmp_path: Path) -> None:
        from envdrift.config import checked_partial_environments, partial_encryption_enabled

        config = _write(
            tmp_path / "envdrift.toml",
            """\
            [partial_encryption]
            enabled = true

            [[partial_encryption.environments]]
            name = "api"
            secrets_only = true
            secrets_dir = "secrets"

            [guardian]
            enabled = true
            notify = false
            """,
        )
        loaded = load_config(config)

        assert partial_encryption_enabled(loaded.partial_encryption) is True
        assert checked_partial_environments(loaded.partial_encryption) == (
            loaded.partial_encryption.environments
        )
        assert loaded.guardian.is_enabled() is True
        assert loaded.guardian.validate() == "5m"

    def test_guardian_validate_refuses_a_quoted_notify(self) -> None:
        with pytest.raises(ConfigValidationError, match=r"\[guardian\] notify must be a boolean"):
            GuardianWatchConfig(enabled=True, notify="no").validate()  # type: ignore[arg-type]


class TestDeferredBooleanCommands:
    """Each command that reads a deferred boolean refuses a quoted one cleanly."""

    @pytest.fixture
    def quoted_partial(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        _write(
            tmp_path / "envdrift.toml",
            """\
            [vault]
            provider = "aws"

            [[vault.sync.mappings]]
            secret_name = "svc-key"
            folder_path = "svc"
            environment = "production"

            [partial_encryption]
            enabled = "false"
            """,
        )
        (tmp_path / "svc").mkdir()
        (tmp_path / "svc" / ".env.production").write_text("API_TOKEN=plain\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        return tmp_path

    @pytest.mark.parametrize("command", ["push", "pull-partial"])
    def test_partial_commands_refuse_a_quoted_enabled(
        self, quoted_partial: Path, command: str
    ) -> None:
        result = runner.invoke(app, [command])

        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, SystemExit), repr(result.exception)
        out = _flat(result.output)
        assert "[partial_encryption] enabled must be a boolean (true or false), got 'false'" in out

    def test_lock_and_pull_partial_paths_refuse_a_quoted_enabled(
        self, quoted_partial: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The paths lock and pull skip: a quoted enabled used to turn the section on."""
        import typer

        from envdrift.cli_commands.sync import _load_partial_encryption_paths

        with pytest.raises(typer.Exit) as excinfo:
            _load_partial_encryption_paths(quoted_partial / "envdrift.toml")

        assert excinfo.value.exit_code == 1
        captured = capsys.readouterr()
        out = _flat(captured.out + captured.err)
        assert "[partial_encryption] enabled must be a boolean (true or false)" in out

    @pytest.mark.skipif(shutil.which("dotenvx") is None, reason="dotenvx binary not installed")
    def test_lock_refuses_a_quoted_enabled(self, quoted_partial: Path) -> None:
        before = (quoted_partial / "svc" / ".env.production").read_bytes()

        result = runner.invoke(app, ["lock", "--force"])

        assert result.exit_code == 1, result.output
        assert isinstance(result.exception, SystemExit), repr(result.exception)
        out = _flat(result.output)
        assert "[partial_encryption] enabled must be a boolean (true or false)" in out
        assert "Lock complete" not in out
        assert (quoted_partial / "svc" / ".env.production").read_bytes() == before

    def test_guard_json_reports_a_quoted_enabled_as_a_config_error(
        self, quoted_partial: Path
    ) -> None:
        result = runner.invoke(app, ["guard", "svc", "--native-only", "--json"])

        assert result.exit_code == EXIT_OPERATIONAL_ERROR, result.output
        payload = json.loads(result.stdout)
        assert "[partial_encryption] enabled must be a boolean" in payload["error"]

    def test_agent_register_reports_a_quoted_guardian_enabled(self, tmp_path: Path) -> None:
        registry_module._registry = registry_module.ProjectRegistry(
            tmp_path / ".envdrift" / "projects.json"
        )
        try:
            project = tmp_path / "project"
            project.mkdir()
            _write(project / "envdrift.toml", '[guardian]\nenabled = "false"\n')

            result = runner.invoke(app, ["agent", "register", str(project)])
        finally:
            registry_module._registry = None

        out = _flat(result.stdout)
        assert "Invalid [guardian] config: [guardian] enabled must be a boolean" in out
        assert "Guardian is not enabled" not in out


class TestPartialStepsRefuseQuotedSecretsOnly:
    """The partial steps of pull and ``lock --all`` check ``secrets_only`` themselves.

    Both commands meet the setting first in the path loader every run calls, which
    refuses it; each step still checks it before it processes an environment.
    """

    @pytest.fixture
    def quoted_secrets_only(self, tmp_path: Path) -> Path:
        return _write(
            tmp_path / "envdrift.toml",
            """\
            [partial_encryption]
            enabled = true

            [[partial_encryption.environments]]
            name = "production"
            secrets_only = "false"
            secrets_dir = "secrets"
            """,
        )

    def test_pull_partial_step(
        self, quoted_secrets_only: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import typer

        from envdrift.cli_commands import sync as sync_cmd
        from envdrift.cli_commands.sync_helpers import (
            PullRequest,
            PullRuntime,
            _process_pull_partial_encryption,
        )

        runtime = PullRuntime(
            load_sync=sync_cmd.load_sync_config_and_client,
            run_tasks=sync_cmd._run_tasks,
            normalize_metadata=sync_cmd._normalize_mapped_dotenvx_metadata,
            load_partial_paths=sync_cmd._load_partial_encryption_paths,
            maybe_activate_profile=sync_cmd._maybe_activate_profile,
            find_config_path=sync_cmd._find_config_path,
            write_merged_file=sync_cmd._write_merged_combined_file,
        )
        request = PullRequest(
            config_file=quoted_secrets_only,
            provider=None,
            vault_url=None,
            region=None,
            project_id=None,
            force=True,
            profile=None,
            skip_sync=True,
            merge=False,
        )

        with pytest.raises(typer.Exit) as excinfo:
            _process_pull_partial_encryption(request, runtime)

        assert excinfo.value.exit_code == 1
        captured = capsys.readouterr()
        out = _flat(captured.out + captured.err)
        assert "secrets_only must be a boolean (true or false), got 'false'" in out
        # Refused before the step starts: it used to pull a secrets-only environment.
        assert "Processing partial encryption files" not in out

    def test_lock_all_partial_step(self, quoted_secrets_only: Path) -> None:
        from threading import Lock

        from envdrift.cli_commands import sync as sync_cmd
        from envdrift.cli_commands.sync_lock_helpers import LockRequest, LockRuntime, _LockState
        from envdrift.cli_commands.sync_lock_partial import (
            _LockPartialState,
            _process_lock_partial_encryption,
        )
        from envdrift.cli_commands.sync_lock_relabel import relabel_dotenvx_key

        runtime = LockRuntime(
            load_sync=sync_cmd.load_sync_config_and_client,
            run_tasks=sync_cmd._run_tasks,
            normalize_metadata=sync_cmd._normalize_mapped_dotenvx_metadata,
            load_partial_paths=sync_cmd._load_partial_encryption_paths,
            find_config_path=sync_cmd._find_config_path,
            relabel_key=relabel_dotenvx_key,
            verify_summary=sync_cmd._verify_issue_summary,
            sops_missing_recipients=sync_cmd._sops_missing_recipients,
            lock_factory=Lock,
        )
        request = LockRequest(
            config_file=quoted_secrets_only,
            provider=None,
            vault_url=None,
            region=None,
            project_id=None,
            force=True,
            profile=None,
            verify_vault=False,
            sync_keys=False,
            check_only=False,
            all_files=True,
        )
        state = _LockState()
        partial = _LockPartialState()

        _process_lock_partial_encryption(request, state, partial, runtime)

        assert state.error_count == 1
        assert "secrets_only must be a boolean (true or false), got 'false'" in state.errors[0]
        assert partial.secrets_only_skipped == 0

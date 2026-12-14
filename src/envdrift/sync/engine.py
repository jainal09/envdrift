"""Core sync orchestration engine."""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from envdrift.env_files import detect_env_file, resolve_mapping_env_file
from envdrift.integrations.dotenvx_keys import (
    ciphertext_values,
    distinct_keys,
    private_key_candidates,
    private_key_scalar,
)
from envdrift.sync.config import ServiceMapping, SyncConfig
from envdrift.sync.operations import EnvKeysFile, atomic_write, ensure_directory, redact_value
from envdrift.sync.result import (
    DecryptionTestResult,
    ServiceSyncResult,
    SyncAction,
    SyncResult,
)
from envdrift.vault.base import SecretNotFoundError, VaultError

# Re-exported: the canonical vault key-material parser lives in
# envdrift.vault.keymaterial (#480) but historical importers (tests, sync CLI)
# reach it through this module.
from envdrift.vault.keymaterial import (
    extract_key_material,
)
from envdrift.vault.keymaterial import (
    normalize_vault_key_value as normalize_vault_key_value,
)

if TYPE_CHECKING:
    from envdrift.env_files import EnvFileDetection
    from envdrift.integrations.dotenvx import DotenvxWrapper
    from envdrift.vault import VaultClient

logger = logging.getLogger(__name__)


def _one_key(value: str | None, source: object, key_name: str) -> tuple[bool, str | None]:
    """Whether ``value`` holds at most one key, and that key as dotenvx reads it.

    dotenvx splits a value on "," into a key ring and decrypts with any of its
    keys, so a value of two different keys is no one key to test: ``(False,
    None)``. The key comes back as the 64 hex digits dotenvx reads from it, or
    None when ``value`` holds no key dotenvx could use. ``source`` names where
    the value came from, in the warning.
    """
    keys = [] if value is None else distinct_keys(private_key_candidates([value]))
    if len(keys) > 1:
        logger.warning(
            "Decryption check failed: the %s value of %s holds %d keys, "
            "and dotenvx decrypts with any of them",
            key_name,
            source,
            len(keys),
        )
        return False, None
    scalar = private_key_scalar(keys[0]) if keys else None
    return True, None if scalar is None else f"{scalar:064x}"


def _stage_first_key(env_keys_path: Path, key_name: str, temp_dir: Path) -> bool:
    """Stage the one key of the first ``key_name`` value in ``temp_dir/.env.keys``.

    A first value of two different keys is no one key to test (``_one_key``):
    that returns False. The key is staged as the 64 hex digits dotenvx reads
    from it: staged as written, a quoted value's next line became a key of its
    own. Nothing is staged when the keys file holds no such value, or none
    dotenvx could use.
    """
    value = EnvKeysFile(env_keys_path).read_key(key_name)
    single, key = _one_key(value, env_keys_path, key_name)
    if key is not None:
        atomic_write(temp_dir / ".env.keys", f"{key_name}={key}\n")
    return single


# The shortest leading part of a key taken out of dotenvx's error: dotenvx 1.x quotes seven.
_KEY_PART = 6


def _without_key(cause: str, key: str | None) -> str:
    """``cause`` with every leading part of the private key under test taken out.

    The cause is dotenvx's own error, and dotenvx before 2.x quotes the first characters of
    a private key it could not use. Shown on the row, they reached the terminal and the CI
    log.
    """
    for length in range(len(key or ""), _KEY_PART - 1, -1):
        cause = cause.replace((key or "")[:length], "[key withheld]")
    return cause


def _dotenvx_failure(
    row: ServiceSyncResult | None, exc: Exception, files: tuple[Path, Path], key: str | None
) -> DecryptionTestResult:
    """Put on ``row`` why dotenvx did not decrypt the copy of the file: the check failed.

    The row said only "Decryption: FAILED", for a path dotenvx cannot open as for a key
    that does not decrypt the file, and the cause went to the debug log alone (#1192).
    ``files`` are the check's own copy and the user's file, which the cause names instead.
    ``key`` is the private key that was tried: no part of it is shown (``_without_key``).
    """
    temp_copy, target_file = files
    cause = _without_key(str(exc), key).replace(str(temp_copy), str(target_file))
    return _failed(row, cause if str(target_file) in cause else f"{target_file}: {cause}")


_NO_DOTENVX = "dotenvx cannot be found, so no key was tried"


def _failed(row: ServiceSyncResult | None, reason: str) -> DecryptionTestResult:
    """Put ``reason`` on ``row``, why its check failed, and give the failed result (#1192).

    A check that ends before dotenvx tries the key words its reason itself, from nothing
    the file or an error's text holds: no key and no value can be in it.
    """
    if row is not None:
        row.decryption_error = reason
    return DecryptionTestResult.FAILED


def _unreadable(target_file: Path, exc: OSError | UnicodeDecodeError) -> str:
    """Why the check could not read ``target_file``, with nothing of what the file holds."""
    if isinstance(exc, UnicodeDecodeError):
        return f"{target_file} is not UTF-8 text, so no key was tried"
    return (
        f"{target_file} cannot be read ({exc.strerror or type(exc).__name__}), so no key was tried"
    )


def _write_after_backup(
    env_keys_file: EnvKeysFile, ctx: _ServiceSyncContext, held: list[str], backup: Path
) -> None:
    """Write the vault key; a refused write names the backup it leaves in place."""
    try:
        env_keys_file.write_key(
            ctx.effective_key_name, ctx.vault_value, ctx.effective_environment, expected=held
        )
    except ValueError as e:
        raise ValueError(f"{e} The backup {backup} was kept.") from None


@dataclass
class SyncMode:
    """Sync operation mode."""

    verify_only: bool = False
    force_update: bool = False
    check_decryption: bool = False
    validate_schema: bool = False
    schema_path: str | None = None
    service_dir: Path | None = None
    # Sync-capable workflows can promise verification without becoming read-only.
    verify_skipped_secrets: bool = False
    # ``[validation].strict_extra``: False skips the check for undeclared variables, as in validate.
    # Last, so a positional SyncMode(...) call keeps its meaning.
    check_extra: bool = True
    # False when nothing can answer the update prompt (``sync --ci``): a mismatch
    # it would ask about stays unsynced, so it is an error, never a skip (#944).
    interactive: bool = True


class _ServiceSyncContext(NamedTuple):
    """Per-service fetch-resolved values shared by the ``_sync_service`` phase helpers."""

    mapping: ServiceMapping
    effective_key_name: str
    effective_environment: str
    vault_value: str
    vault_preview: str | None


@dataclass
class SyncEngine:
    """Orchestrates vault-to-local key synchronization."""

    config: SyncConfig
    vault_client: VaultClient
    mode: SyncMode = field(default_factory=SyncMode)
    prompt_callback: Callable[[str], bool] | None = None
    progress_callback: Callable[[str], None] | None = None

    def __post_init__(self) -> None:
        """Set default callbacks if not provided."""
        if self.prompt_callback is None:
            self.prompt_callback = self._default_prompt
        if self.progress_callback is None:
            self.progress_callback = lambda _: None

    def sync_all(self) -> SyncResult:
        """Sync all services defined in config."""
        result = SyncResult()

        self.vault_client.ensure_authenticated()

        for mapping in self.config.mappings:
            # Name the mapping, not just the folder: two mappings can share a
            # folder_path (per-environment secrets for one service), and bare
            # "Processing: <folder>" lines are indistinguishable (#441).
            self._progress(
                f"Processing: {mapping.folder_path} "
                f"({mapping.secret_name}, env: {mapping.effective_environment})"
            )
            service_result = self._sync_service(mapping)
            result.services.append(service_result)

            # Decryption test if enabled and sync succeeded. An ephemeral mapping
            # stores no key, so it is tested with the key fetched from the vault:
            # skipping it let a file no vault key decrypts pass --ci (#968).
            if self.mode.check_decryption and service_result.action != SyncAction.ERROR:
                self._progress(f"Testing decryption: {mapping.folder_path}")
                service_result.decryption_result = self._test_decryption(
                    mapping, service_result.vault_key_value, service_result
                )

            # Schema validation if enabled
            if self.mode.validate_schema and service_result.action != SyncAction.ERROR:
                self._progress(f"Validating schema: {mapping.folder_path}")
                self._record_schema_check(mapping, service_result)

        return result

    def _record_schema_check(
        self, mapping: ServiceMapping, service_result: ServiceSyncResult
    ) -> None:
        """Validate the mapping's env file; a file that was not validated says why.

        A check that validated nothing used to count as valid, so sync printed
        "Schema: valid" with no schema given, or with no env file to read (#958).
        """
        service_result.schema_valid = self._validate_schema(mapping)
        if service_result.schema_valid is not None:
            return
        if not self.mode.schema_path:
            service_result.schema_skip_reason = "no schema given"
        elif resolve_mapping_env_file(mapping).status == "multiple_found":
            service_result.schema_skip_reason = "several env files found"
        else:
            service_result.schema_skip_reason = "no env file found"

    def _sync_service(self, mapping: ServiceMapping) -> ServiceSyncResult:
        """Sync a single service."""
        try:
            resolved = self._resolve_sync_env_file(mapping)
            if isinstance(resolved, ServiceSyncResult):
                return resolved
            effective_environment = resolved

            # Use effective environment for key name
            effective_key_name = f"DOTENV_PRIVATE_KEY_{effective_environment.upper()}"

            # Fetch secret from vault
            vault_value = self._fetch_vault_secret(mapping, effective_environment)
            vault_preview = redact_value(vault_value)
            ctx = _ServiceSyncContext(
                mapping=mapping,
                effective_key_name=effective_key_name,
                effective_environment=effective_environment,
                vault_value=vault_value,
                vault_preview=vault_preview,
            )

            # Check for ephemeral mode - skip local file operations
            is_ephemeral = self.config.get_effective_ephemeral(mapping)
            if is_ephemeral:
                return self._ephemeral_result(ctx)

            # Ensure folder exists
            folder_error = self._ensure_service_folder(mapping)
            if folder_error is not None:
                return folder_error

            return self._sync_local_key(ctx)

        except SecretNotFoundError as e:
            return ServiceSyncResult(
                secret_name=mapping.secret_name,
                folder_path=mapping.folder_path,
                environment=mapping.effective_environment,
                action=SyncAction.ERROR,
                message="Secret not found in vault",
                error=str(e),
            )
        except VaultError as e:
            return ServiceSyncResult(
                secret_name=mapping.secret_name,
                folder_path=mapping.folder_path,
                environment=mapping.effective_environment,
                action=SyncAction.ERROR,
                message="Vault error",
                error=str(e),
            )
        except Exception as e:
            return ServiceSyncResult(
                secret_name=mapping.secret_name,
                folder_path=mapping.folder_path,
                environment=mapping.effective_environment,
                action=SyncAction.ERROR,
                message="Unexpected error",
                error=str(e),
            )

    def _resolve_sync_env_file(self, mapping: ServiceMapping) -> ServiceSyncResult | str:
        """Resolve the mapping's env file to the effective environment name.

        Returns the detected environment on success, or a terminal
        ``ServiceSyncResult`` (broken-config ERROR / benign skip) when the
        mapping has no usable env file.
        """
        detection = resolve_mapping_env_file(mapping)
        if detection.status == "folder_not_found":
            # A mapping whose folder does not exist is a broken config (a
            # typo'd folder_path), not a benign "env file not created yet"
            # skip. Reporting it as SKIPPED let `sync --ci` / `pull` exit 0
            # ("All services synced successfully") while doing nothing (#488).
            return ServiceSyncResult(
                secret_name=mapping.secret_name,
                folder_path=mapping.folder_path,
                environment=mapping.effective_environment,
                action=SyncAction.ERROR,
                message="Mapping folder does not exist or is not a directory",
                error=(
                    f"Mapping folder does not exist or is not a directory: "
                    f"{mapping.folder_path} (check folder_path in your sync config)"
                ),
            )
        if detection.status != "found" or detection.path is None or detection.environment is None:
            return self._env_file_not_found_result(mapping, detection)
        return detection.environment

    def _env_file_not_found_result(
        self, mapping: ServiceMapping, detection: EnvFileDetection
    ) -> ServiceSyncResult:
        """Build the skip result for a mapping whose env file was not resolved.

        Verify-labeled modes probe the vault secret first; the probe raises
        (``SecretNotFoundError``/``VaultError``) for a missing or unusable
        secret, which ``_sync_service`` turns into an ERROR row.
        """
        # ``lock --sync-keys`` still creates/updates local keys, but its
        # verification-labeled phase must validate mappings it skips.
        if self.mode.verify_only or self.mode.verify_skipped_secrets:
            self._verify_secret_usable(mapping)
        if detection.status == "multiple_found":
            # Distinct, truthful skip reason: the folder has several
            # candidate env files and the mapping is ambiguous (#488).
            return ServiceSyncResult(
                secret_name=mapping.secret_name,
                folder_path=mapping.folder_path,
                environment=mapping.effective_environment,
                action=SyncAction.SKIPPED,
                message=(
                    "Multiple env files found - skipping "
                    "(set environment or env_file in the mapping)"
                ),
            )
        if detection.path is not None:
            expected = detection.path
        elif mapping.env_file is not None:
            expected = mapping.folder_path / mapping.env_file
        else:
            expected = mapping.folder_path / f".env.{mapping.effective_environment}"
        return ServiceSyncResult(
            secret_name=mapping.secret_name,
            folder_path=mapping.folder_path,
            environment=mapping.effective_environment,
            action=SyncAction.SKIPPED,
            message=f"No {expected.name} file found - skipping",
        )

    def _ephemeral_result(self, ctx: _ServiceSyncContext) -> ServiceSyncResult:
        """Build the ephemeral-mode result carrying the fetched key."""
        # In ephemeral mode, we don't store keys locally
        # Just return the key for downstream use
        return ServiceSyncResult(
            secret_name=ctx.mapping.secret_name,
            folder_path=ctx.mapping.folder_path,
            environment=ctx.mapping.effective_environment,
            action=SyncAction.EPHEMERAL,
            message="Ephemeral mode: key fetched from vault (not stored locally)",
            vault_value_preview=ctx.vault_preview,
            vault_key_value=ctx.vault_value,  # Pass actual key for downstream use
        )

    def _ensure_service_folder(self, mapping: ServiceMapping) -> ServiceSyncResult | None:
        """Ensure the mapping folder exists, creating it outside verify mode.

        Returns an ERROR result in verify mode (which must not create
        anything); ``None`` once the folder exists.
        """
        if not mapping.folder_path.exists():
            if self.mode.verify_only:
                return ServiceSyncResult(
                    secret_name=mapping.secret_name,
                    folder_path=mapping.folder_path,
                    environment=mapping.effective_environment,
                    action=SyncAction.ERROR,
                    message="Folder does not exist",
                    error=f"Folder does not exist: {mapping.folder_path}",
                )
            ensure_directory(mapping.folder_path)
        return None

    def _sync_local_key(self, ctx: _ServiceSyncContext) -> ServiceSyncResult:
        """Compare the local key against the vault value and apply the outcome.

        Every value the keys file holds under the key name is compared, as
        dotenvx loads them all: a second line holding another key is a
        mismatch even when the first line matches the vault (#938).
        """
        # Read local file
        env_keys_path = ctx.mapping.folder_path / self.config.env_keys_filename
        env_keys_file = EnvKeysFile(env_keys_path)
        local_values = env_keys_file.read_values(ctx.effective_key_name)
        differing = [value for value in local_values if value != ctx.vault_value]
        local_value = differing[0] if differing else (local_values[0] if local_values else None)
        local_preview = redact_value(local_value) if local_value is not None else None

        # Compare values
        if local_value is None:
            # Key doesn't exist - create
            return self._create_missing_key(ctx, env_keys_file, env_keys_path)
        elif not differing:
            # Values match - skip
            return ServiceSyncResult(
                secret_name=ctx.mapping.secret_name,
                folder_path=ctx.mapping.folder_path,
                environment=ctx.mapping.effective_environment,
                action=SyncAction.SKIPPED,
                message="Values match - no update needed",
                vault_value_preview=ctx.vault_preview,
                local_value_preview=local_preview,
            )
        else:
            # Mismatch - update
            return self._update_mismatched_key(ctx, env_keys_file, local_preview, local_values)

    def _create_missing_key(
        self, ctx: _ServiceSyncContext, env_keys_file: EnvKeysFile, env_keys_path: Path
    ) -> ServiceSyncResult:
        """Write the missing local key, or report why verify-only cannot."""
        if self.mode.verify_only:
            # Populate ``error`` with a diagnosable reason (#487): the
            # renderer prints ``error``, and a file that exists but
            # lacks the key is a different problem than a missing file.
            if env_keys_file.exists():
                reason = f"{ctx.effective_key_name} missing from {env_keys_path}"
            else:
                reason = f"Key file does not exist: {env_keys_path}"
            return ServiceSyncResult(
                secret_name=ctx.mapping.secret_name,
                folder_path=ctx.mapping.folder_path,
                environment=ctx.mapping.effective_environment,
                action=SyncAction.ERROR,
                message=reason,
                vault_value_preview=ctx.vault_preview,
                error=reason,
            )

        env_keys_file.write_key(
            ctx.effective_key_name, ctx.vault_value, ctx.effective_environment, expected=[]
        )
        return ServiceSyncResult(
            secret_name=ctx.mapping.secret_name,
            folder_path=ctx.mapping.folder_path,
            environment=ctx.mapping.effective_environment,
            action=SyncAction.CREATED,
            message="Created new .env.keys file",
            vault_value_preview=ctx.vault_preview,
        )

    def _update_mismatched_key(
        self,
        ctx: _ServiceSyncContext,
        env_keys_file: EnvKeysFile,
        local_preview: str | None,
        held: list[str],
    ) -> ServiceSyncResult:
        """Update a mismatched local key (verify errors; prompt unless forced).

        ``held`` is every local value compared with the vault: the write is
        refused if the keys file holds anything else by then. A run that cannot
        prompt and is not forced leaves the mismatch in place, which is an error.
        """
        if self.mode.verify_only:
            return self._mismatch_error(ctx, env_keys_file, local_preview, held, "")

        # Check if we should update
        should_update = self.mode.force_update
        if not should_update and not self.mode.interactive:
            # Declining the update here used to read as "Update skipped by user"
            # and let ``sync --ci`` pass with the stale key in place (#944).
            return self._mismatch_error(
                ctx,
                env_keys_file,
                local_preview,
                held,
                " and was not updated: this run cannot prompt to confirm the update "
                "(use --force to install the vault key)",
            )
        if not should_update and self.prompt_callback:
            prompt_msg = (
                f"Value mismatch for {ctx.mapping.secret_name}:\n"
                f"  Local:  {local_preview}\n"
                f"  Vault:  {ctx.vault_preview}\n"
                "Update local file with vault value?"
            )
            should_update = self.prompt_callback(prompt_msg)

        if should_update:
            # A vault key that cannot be written needs no backup: check it first.
            env_keys_file.require_readable_value(ctx.effective_key_name, ctx.vault_value)
            backup_path = env_keys_file.create_backup()
            _write_after_backup(env_keys_file, ctx, held, backup_path)
            return ServiceSyncResult(
                secret_name=ctx.mapping.secret_name,
                folder_path=ctx.mapping.folder_path,
                environment=ctx.mapping.effective_environment,
                action=SyncAction.UPDATED,
                message="Updated with vault value",
                vault_value_preview=ctx.vault_preview,
                local_value_preview=local_preview,
                backup_path=backup_path,
            )
        else:
            return ServiceSyncResult(
                secret_name=ctx.mapping.secret_name,
                folder_path=ctx.mapping.folder_path,
                environment=ctx.mapping.effective_environment,
                action=SyncAction.SKIPPED,
                message="Update skipped by user",
                vault_value_preview=ctx.vault_preview,
                local_value_preview=local_preview,
                update_declined=True,
            )

    @staticmethod
    def _mismatch_error(
        ctx: _ServiceSyncContext,
        env_keys_file: EnvKeysFile,
        local_preview: str | None,
        held: list[str],
        outcome: str,
    ) -> ServiceSyncResult:
        """The ERROR row for a local key left differing from the vault; ``outcome`` says why."""
        error = "Local value differs from vault"
        if len(held) > 1:
            error += (
                f" ({env_keys_file.path.name} holds {len(held)} values for "
                f"{ctx.effective_key_name})"
            )
        return ServiceSyncResult(
            secret_name=ctx.mapping.secret_name,
            folder_path=ctx.mapping.folder_path,
            environment=ctx.mapping.effective_environment,
            action=SyncAction.ERROR,
            message="Value mismatch detected",
            vault_value_preview=ctx.vault_preview,
            local_value_preview=local_preview,
            error=error + outcome,
        )

    def _verify_secret_usable(self, mapping: ServiceMapping) -> None:
        """Verify the configured secret exists in the vault and is usable.

        Called on the verify-mode skip paths (no env file yet / ambiguous
        mapping), where the value-consuming fetch is never reached: a deleted
        vault secret used to pass ``sync --verify`` (and ``--verify --ci``)
        as "skipped" with "All services synced successfully" (#441). Applies
        the same normalization/shape validation as the consuming path (see
        ``_fetch_vault_secret``), so a secret that exists but could never
        sync — unusable key material, an env label that mismatches the
        mapping — fails verify exactly like it would fail a real sync (#661
        review). A missing or unusable secret raises
        ``SecretNotFoundError``/``VaultError``, which ``_sync_service`` turns
        into an ERROR row; when the secret is usable the mapping stays a
        benign skip ("env file not created yet").
        """
        self._fetch_vault_secret(mapping, mapping.effective_environment)

    def _fetch_vault_secret(self, mapping: ServiceMapping, effective_environment: str) -> str:
        """Fetch secret from vault.

        ``effective_environment`` is the environment the value will be installed
        as (derived from the detected ``.env.<env>`` file). When the vault value
        is a full ``DOTENV_PRIVATE_KEY_<SUFFIX>=...`` line we strip the prefix so
        it converges with the locally-stored value (#356) — but only after
        confirming ``<SUFFIX>`` matches the target environment. A mismatch means
        a key labeled for one environment would be silently relabeled and
        installed as another (e.g. staging key written as production), so we
        raise instead of stripping (#348). Binary payloads, JSON documents
        without a usable key field, and multi-line blobs without a key line
        raise ``KeyMaterialError`` (a ``VaultError``) instead of being installed
        verbatim under a success action (#480).
        """
        secret = self.vault_client.get_secret(mapping.secret_name)

        # Normalize + shape-validate the same way read_key() (operations.py) and
        # vault-pull do, so a vault value and the local file value converge
        # instead of mismatching forever (#356, #480).
        value, suffix = extract_key_material(secret, effective_environment)
        if suffix is not None and suffix.upper() != effective_environment.upper():
            # A prefix labeled for a different env would silently relabel and
            # install a key as the wrong environment, so raise instead (#348).
            raise VaultError(
                f"vault key labeled for environment {suffix.upper()} cannot be "
                f"installed as environment {effective_environment.upper()} "
                f"(secret {mapping.secret_name!r})"
            )

        return value

    def _detect_env_file(self, folder_path: Path) -> tuple[Path, str] | None:
        """
        Auto-detect .env file in a folder.

        Checks for:
        1. Plain .env file (returns default environment)
        2. Single .env.* file (returns environment from suffix)

        Returns (env_file_path, environment_name) or None.
        """
        detection = detect_env_file(folder_path)
        if (
            detection.status == "found"
            and detection.path is not None
            and detection.environment is not None
        ):
            return (detection.path, detection.environment)

        return None

    def _test_decryption(
        self,
        mapping: ServiceMapping,
        vault_key: str | None = None,
        row: ServiceSyncResult | None = None,
    ) -> DecryptionTestResult:
        """
        Verify that the synchronized key can decrypt the service's env file.

        ``vault_key`` is the key of an ephemeral mapping, fetched from the vault
        and never stored: it is the key tested then, not one from the keys file.
        ``row`` is the mapping's result row: it gets why dotenvx did not decrypt
        the copy (``_dotenvx_failure``).

        Locates the mapping's environment file, checks that it holds a value
        dotenvx decrypts, and has dotenvx decrypt the ciphertexts of a copy in an
        isolated temporary directory (together with a copy of the local keys file).
        The live working-tree file is NEVER decrypted, rewritten, or touched
        in any way — a check must not modify files (#473). The previous
        implementation decrypted and re-encrypted the live file in place,
        which churned the ciphertext on every PASSING run (dotenvx ECIES is
        non-deterministic) and left the file plaintext if interrupted.

        Returns:
            DecryptionTestResult.PASSED if every ciphertext of the copy decrypts.
            DecryptionTestResult.FAILED if decryption fails, the file cannot be
            read, ``dotenvx`` cannot be run, or an unexpected error occurs.
            DecryptionTestResult.SKIPPED if no suitable env file exists, or the
            file holds no encrypted value.
        """
        from envdrift.integrations.dotenvx import DotenvxWrapper

        detection = resolve_mapping_env_file(mapping)
        if detection.status != "found" or detection.path is None:
            return DecryptionTestResult.SKIPPED
        target_file = detection.path

        # Reading the env file can raise for a non-UTF-8 file
        # (UnicodeDecodeError) or an unreadable one (OSError). Neither must escape
        # as a traceback: a file we cannot even decode/open is not a key we can
        # verify, so treat it as a FAILED decryption test rather than crashing the
        # whole sync run (see #413).
        try:
            content = target_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return _failed(row, _unreadable(target_file, exc))

        # Only a value dotenvx decrypts counts, found by dotenvx's own scanner. The
        # whole-file substring test took a comment such as "# not encrypted: dev
        # only" for ciphertext; dotenvx then had nothing to decrypt, exited 0, and
        # the key that was never used read as PASSED (#1024).
        if not ciphertext_values(content.replace("\r\n", "\n").replace("\r", "\n")):
            return DecryptionTestResult.SKIPPED

        # sync refuses to start without dotenvx (#473). One that is gone by now (the
        # binary was removed) tests no key, which is a failed check, never a skip that
        # let --ci pass a file whose key was never tried (#1089).
        dotenvx = DotenvxWrapper()
        if not dotenvx.is_installed():
            logger.warning("Decryption check for %s failed: dotenvx cannot be found", target_file)
            return _failed(row, _NO_DOTENVX)

        environment = detection.environment or mapping.effective_environment
        return self._verify_decryption_on_copy(
            dotenvx, target_file, mapping, environment, vault_key, row
        )

    def _verify_decryption_on_copy(
        self,
        dotenvx: DotenvxWrapper,
        target_file: Path,
        mapping: ServiceMapping,
        environment: str,
        vault_key: str | None = None,
        row: ServiceSyncResult | None = None,
    ) -> DecryptionTestResult:
        """
        Have dotenvx decrypt the ciphertexts of a temp-dir copy of ``target_file``.

        The env file is copied into an isolated ``TemporaryDirectory`` next to
        a ``.env.keys`` that holds only the first ``DOTENV_PRIVATE_KEY_<ENV>``
        value of the mapping's keys file (always named ``.env.keys`` so dotenvx
        finds it regardless of a custom ``env_keys_filename``): one key, not
        every key the file happens to hold (#938). An ephemeral mapping's
        ``vault_key`` goes into dotenvx's environment instead, so it is never
        written to disk (#968). dotenvx runs with ``cwd`` set
        to that directory, so a relative ``folder_path`` resolves as it should:
        the old in-place roundtrip ran ``dotenvx decrypt -f <folder>/<file>``
        with ``cwd=<folder>``, a doubled relative path (#473).

        dotenvx never decrypts the copy itself: ``dotenvx decrypt`` of a file
        runs each value the way ``dotenvx run`` loads it, so the check ran any
        ``$(command)`` an encrypted value held (#1054).
        :meth:`DotenvxWrapper.check_decryption` hands it the ciphertexts alone,
        as ``decrypt`` does, and writes no plaintext anywhere.

        Stray ``DOTENV_PRIVATE_KEY*`` / ``DOTENV_KEY`` variables are scrubbed
        from the child environment so the verdict reflects the key under test,
        not whatever key happens to be exported in the parent shell.

        The temp directory is always discarded; the live file is never written to.
        """
        from envdrift.integrations.dotenvx import DotenvxError, DotenvxNotFoundError

        child_env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_PRIVATE_KEY")}
        child_env.pop("DOTENV_KEY", None)
        key_name = f"DOTENV_PRIVATE_KEY_{environment.upper()}"

        try:
            # dotenvx 2.x decrypts with ANY key in the keys file, whatever its
            # name, so copying the whole file let a second, locally minted key
            # pass a check meant for the vault key (#938). The check tests the
            # first value of the mapping's key name only; sync itself compares
            # every value under that name with the vault.
            with tempfile.TemporaryDirectory(prefix=".envdrift-check-decryption-") as temp_dir:
                temp_dir_path = Path(temp_dir)
                # Preserve the file name: dotenvx derives the expected
                # DOTENV_PRIVATE_KEY_<ENV> name from it.
                temp_copy = temp_dir_path / target_file.name
                shutil.copy2(target_file, temp_copy)
                if not self._provide_key(mapping, vault_key, key_name, temp_dir_path, child_env):
                    return _failed(
                        row, f"{key_name} holds more than one key, so there is no one key to try"
                    )

                try:
                    decrypted = dotenvx.check_decryption(
                        temp_copy,
                        env_keys_file=temp_dir_path / ".env.keys",
                        env=child_env,
                        cwd=temp_dir_path,
                    )
                except DotenvxNotFoundError as exc:
                    # dotenvx vanished since it was found. Nothing was verified, so
                    # the check failed (#1089); nothing in the working tree was touched.
                    logger.warning("Decryption check for %s failed: %s", target_file, exc)
                    return _failed(row, _NO_DOTENVX)
                except DotenvxError as exc:
                    logger.debug("Decryption test failed for %s: %s", target_file, exc)
                    tried = child_env.get(key_name) or EnvKeysFile(
                        temp_dir_path / ".env.keys"
                    ).read_key(key_name)
                    return _dotenvx_failure(row, exc, (temp_copy, target_file), tried)
                # A copy with no ciphertext tested no key (#1024).
                return DecryptionTestResult.PASSED if decrypted else DecryptionTestResult.SKIPPED
        except Exception as exc:
            # Timeout, copy failure, vanished temp dir, … — the check could not
            # prove the key works, so it is a failed test; the live file was
            # never modified, so there is nothing to restore. Log the cause so
            # an infrastructure failure is distinguishable from a wrong key.
            logger.warning(
                "Decryption check for %s failed unexpectedly", target_file, exc_info=True
            )
            kind = type(exc).__name__
            return _failed(
                row, f"{target_file}: the check could not run ({kind}), so no key was tried"
            )

    def _provide_key(
        self,
        mapping: ServiceMapping,
        vault_key: str | None,
        key_name: str,
        temp_dir: Path,
        child_env: dict[str, str],
    ) -> bool:
        """Give dotenvx the one key to test; False when there is no one key to test.

        A synced mapping's key is staged from its keys file. An ephemeral
        mapping's key, fetched from the vault, goes into dotenvx's environment
        (``child_env``): dotenvx reads a ``DOTENV_PRIVATE_KEY*`` variable as it
        reads the keys file, and the key is never written to disk (#968).
        """
        if vault_key is None:
            env_keys_path = mapping.folder_path / (self.config.env_keys_filename or ".env.keys")
            return _stage_first_key(env_keys_path, key_name, temp_dir)
        # Named by its folder: the warning must carry nothing read from the secret.
        single, key = _one_key(vault_key, f"the vault for {mapping.folder_path}", key_name)
        if key is not None:
            child_env[key_name] = key
        return single

    def _validate_schema(self, mapping: ServiceMapping) -> bool | None:
        """Run schema validation for the service.

        Returns None when nothing was validated: no schema was given, or the
        mapping has no env file to read. Neither is a pass (#958).
        """
        if not self.mode.schema_path:
            return None

        try:
            from envdrift.core.parser import EnvParser
            from envdrift.core.schema import SchemaLoader
            from envdrift.core.validator import Validator

            detection = resolve_mapping_env_file(mapping)
            if detection.status != "found" or detection.path is None:
                return None  # No file to validate
            env_file_path = detection.path

            # Load schema
            service_dir = self.mode.service_dir or mapping.folder_path
            loader = SchemaLoader()
            settings_cls = loader.load(self.mode.schema_path, service_dir=service_dir)
            schema = loader.extract_metadata(settings_cls)

            # Parse env file and validate
            parser = EnvParser()
            env_file = parser.parse(env_file_path, lenient=True)
            validator = Validator()
            result = validator.validate(env_file, schema, check_extra=self.mode.check_extra)

            return result.valid

        except Exception:
            return False

    def _progress(self, message: str) -> None:
        """Report progress."""
        if self.progress_callback:
            self.progress_callback(message)

    @staticmethod
    def _default_prompt(message: str) -> bool:
        """Default interactive prompt."""
        response = input(f"{message} (y/N): ").strip().lower()
        return response in ("y", "yes")

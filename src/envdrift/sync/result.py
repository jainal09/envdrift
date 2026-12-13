"""Sync result models."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class SyncAction(Enum):
    """Action taken during sync."""

    CREATED = "created"
    UPDATED = "updated"
    SKIPPED = "skipped"
    EPHEMERAL = "ephemeral"  # Key fetched from vault, not stored locally
    ERROR = "error"


class DecryptionTestResult(Enum):
    """Result of decryption test."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class ServiceSyncResult:
    """Result of syncing a single service."""

    secret_name: str
    folder_path: Path
    action: SyncAction
    message: str
    # Effective environment of the mapping (environment > profile > default).
    # Rendered on the per-service row so two mappings sharing a folder_path
    # (e.g. per-environment secrets for one service) stay distinguishable (#441).
    environment: str | None = None
    vault_value_preview: str | None = None
    local_value_preview: str | None = None
    backup_path: Path | None = None
    decryption_result: DecryptionTestResult | None = None
    schema_valid: bool | None = None
    error: str | None = None
    vault_key_value: str | None = None  # For ephemeral mode: actual key value
    # Why --validate-schema validated nothing here (``schema_valid`` is None then), so
    # the row says "not validated" instead of reporting the check as passed (#958).
    schema_skip_reason: str | None = None
    # The local key differs from the vault's and replacing it was declined at the
    # prompt: the row is SKIPPED, but the local key is not the vault key (#959).
    update_declined: bool = False
    # Why dotenvx did not decrypt the file in a failed ``--check-decryption``: a path it
    # cannot open is not a key that does not decrypt the file (#1192).
    decryption_error: str | None = None


@dataclass
class SyncResult:
    """Aggregate sync results."""

    services: list[ServiceSyncResult] = field(default_factory=list)

    @property
    def total_processed(self) -> int:
        """Total number of services processed."""
        return len(self.services)

    @property
    def created_count(self) -> int:
        """Number of keys created."""
        return sum(1 for s in self.services if s.action == SyncAction.CREATED)

    @property
    def updated_count(self) -> int:
        """Number of keys updated."""
        return sum(1 for s in self.services if s.action == SyncAction.UPDATED)

    @property
    def skipped_count(self) -> int:
        """Number of keys skipped (no change needed)."""
        return sum(1 for s in self.services if s.action == SyncAction.SKIPPED)

    @property
    def error_count(self) -> int:
        """Number of services that failed."""
        return sum(1 for s in self.services if s.action == SyncAction.ERROR)

    @property
    def ephemeral_count(self) -> int:
        """Number of services with ephemeral keys (fetched, not stored)."""
        return sum(1 for s in self.services if s.action == SyncAction.EPHEMERAL)

    @property
    def declined_count(self) -> int:
        """Number of services whose differing local key was kept at the prompt (#959)."""
        return sum(1 for s in self.services if s.update_declined)

    @property
    def decryption_tested(self) -> int:
        """Number of services where decryption was tested."""
        return sum(1 for s in self.services if s.decryption_result is not None)

    @property
    def decryption_passed(self) -> int:
        """Number of services where decryption passed."""
        return sum(1 for s in self.services if s.decryption_result == DecryptionTestResult.PASSED)

    @property
    def decryption_failed(self) -> int:
        """Number of services where decryption failed."""
        return sum(1 for s in self.services if s.decryption_result == DecryptionTestResult.FAILED)

    @property
    def schema_validated(self) -> int:
        """Number of services whose env file was validated against the schema."""
        return sum(1 for s in self.services if s.schema_valid is not None)

    @property
    def schema_passed(self) -> int:
        """Number of services whose env file passed schema validation."""
        return sum(1 for s in self.services if s.schema_valid is True)

    @property
    def schema_failed(self) -> int:
        """Number of services whose env file failed schema validation."""
        return sum(1 for s in self.services if s.schema_valid is False)

    @property
    def schema_skipped(self) -> int:
        """Number of services --validate-schema validated nothing for, for any reason.

        No schema given, no env file found, or several found: ``schema_skip_reason`` says.
        """
        return sum(1 for s in self.services if s.schema_skip_reason)

    @property
    def has_errors(self) -> bool:
        """Check if any errors occurred.

        A failed schema validation is one: ignoring it let ``sync --ci
        --validate-schema`` pass an invalid file (#944).
        """
        return self.error_count > 0 or self.decryption_failed > 0 or self.schema_failed > 0

    @property
    def exit_code(self) -> int:
        """Return appropriate CI exit code."""
        return 1 if self.has_errors else 0

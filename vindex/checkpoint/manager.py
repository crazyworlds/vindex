"""Checkpoint manager: save/resume logic for scans."""

from __future__ import annotations

import uuid
from typing import Any

from vindex.checkpoint.store import CheckpointStore
from vindex.exceptions import CheckpointError


class CheckpointManager:
    """Coordinates checkpoint save/resume across tables."""

    def __init__(self, store: CheckpointStore | None = None, scan_id: str | None = None) -> None:
        self.store = store or CheckpointStore()
        self.scan_id = scan_id or str(uuid.uuid4())

    def get(
        self, table_name: str, schema_name: str | None = None
    ) -> dict[str, Any] | None:
        """Return the checkpoint for a table, or None if not found."""

        try:
            return self.store.load(self.scan_id, table_name, schema_name)
        except Exception as exc:
            raise CheckpointError(f"Failed to load checkpoint: {exc}") from exc

    def save(
        self,
        table_name: str,
        schema_name: str | None,
        last_pk: Any,
        last_offset: int,
        rows_processed: int,
    ) -> None:
        """Persist the checkpoint for a table."""

        try:
            self.store.save(
                self.scan_id, table_name, schema_name, last_pk, last_offset, rows_processed
            )
        except Exception as exc:
            raise CheckpointError(f"Failed to save checkpoint: {exc}") from exc

    def list_scans(self) -> list[dict[str, Any]]:
        """List all available checkpoint scans."""

        try:
            return self.store.list_scans()
        except Exception as exc:
            raise CheckpointError(f"Failed to list checkpoints: {exc}") from exc

    def clear(self, scan_id: str | None = None) -> int:
        """Clear checkpoints for a scan (default: current scan)."""

        target = scan_id or self.scan_id
        try:
            return self.store.delete(target)
        except Exception as exc:
            raise CheckpointError(f"Failed to clear checkpoints: {exc}") from exc

    def clear_all(self) -> int:
        """Clear every checkpoint row. Returns number of deleted rows."""

        try:
            return self.store.delete_all()
        except Exception as exc:
            raise CheckpointError(f"Failed to clear all checkpoints: {exc}") from exc

"""SQLite-based checkpoint store.

Stores per-table scan progress so a scan can be resumed after interruption.
Database file: ``~/.cache/vindex/checkpoints.db``
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class CheckpointStore:
    """Persistent checkpoint store backed by SQLite."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS checkpoints (
        scan_id TEXT NOT NULL,
        table_name TEXT NOT NULL,
        schema_name TEXT NOT NULL DEFAULT '',
        last_pk TEXT,
        last_offset INTEGER DEFAULT 0,
        rows_processed INTEGER DEFAULT 0,
        updated_at TIMESTAMP NOT NULL,
        PRIMARY KEY (scan_id, table_name, schema_name)
    );
    """

    def __init__(self, db_path: str = "~/.cache/vindex/checkpoints.db") -> None:
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.OperationalError:
                pass
            self._conn = conn
        return self._conn

    def close(self) -> None:
        """Close the underlying SQLite connection, if open."""

        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _init_db(self) -> None:
        conn = self._connect()
        conn.executescript(self.SCHEMA)
        conn.commit()

    def save(
        self,
        scan_id: str,
        table_name: str,
        schema_name: str | None,
        last_pk: Any,
        last_offset: int,
        rows_processed: int,
    ) -> None:
        """Upsert a checkpoint row."""

        last_pk_json = (
            json.dumps(last_pk, default=str, sort_keys=True) if last_pk is not None else None
        )
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO checkpoints
                    (scan_id, table_name, schema_name, last_pk, last_offset,
                     rows_processed, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, table_name, schema_name) DO UPDATE SET
                    last_pk = excluded.last_pk,
                    last_offset = excluded.last_offset,
                    rows_processed = excluded.rows_processed,
                    updated_at = excluded.updated_at
                """,
                (
                    scan_id,
                    table_name,
                    schema_name or "",  # NULL never compares equal in SQL; normalize
                    last_pk_json,
                    last_offset,
                    rows_processed,
                    now,
                ),
            )
            conn.commit()

    def load(
        self, scan_id: str, table_name: str, schema_name: str | None
    ) -> dict[str, Any] | None:
        """Load the checkpoint for a given scan/table/schema."""

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT last_pk, last_offset, rows_processed, updated_at
                FROM checkpoints
                WHERE scan_id = ? AND table_name = ? AND schema_name = ?
                """,
                (scan_id, table_name, schema_name or ""),
            ).fetchone()

        if row is None:
            return None
        return {
            "last_pk": json.loads(row["last_pk"]) if row["last_pk"] else None,
            "last_offset": row["last_offset"],
            "rows_processed": row["rows_processed"],
            "updated_at": row["updated_at"],
        }

    def list_scans(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """List all checkpoints, optionally filtered by scan_id."""

        with self._connect() as conn:
            if scan_id:
                rows = conn.execute(
                    """
                    SELECT scan_id, table_name, schema_name, last_offset, rows_processed, updated_at
                    FROM checkpoints
                    WHERE scan_id = ?
                    ORDER BY updated_at DESC
                    """,
                    (scan_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT scan_id, table_name, schema_name, last_offset, rows_processed, updated_at
                    FROM checkpoints
                    ORDER BY updated_at DESC
                    """
                ).fetchall()
        return [dict(r) for r in rows]

    def delete(self, scan_id: str) -> int:
        """Delete all checkpoint rows for a scan. Returns number of deleted rows."""

        with self._connect() as conn:
            cur = conn.execute("DELETE FROM checkpoints WHERE scan_id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount

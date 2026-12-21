"""Unified SQLite output database for Vindex scan results.

A single SQLite file (``vindex_output.sqlite``) is the canonical store for every
scan. All data tables are logically partitioned by a ``scan_id`` column, so a
single file can hold many independent scans. The schema is versioned with
``PRAGMA user_version`` and every applied version is recorded in the
``schema_migrations`` admin table (version, description, app version, applied
at), so future migrations always know where they start.

The connection runs in WAL mode with a busy timeout so the single DFIR writer
never blocks for long. Foreign keys are declared with ``ON DELETE CASCADE`` and
``delete_scan`` also performs explicit cascade deletes so removal works even if
foreign keys are not enforced on a particular connection.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.branding import __version__ as APP_VERSION

USER_VERSION = 4

# Ordered migration history. Each entry is inserted into schema_migrations when
# the database reaches that version; existing old databases get historical rows
# without inventing an app version for migrations applied before tracking.
_SCHEMA_MIGRATIONS: tuple[tuple[int, str], ...] = (
    (1, "initial unified output schema"),
    (2, "scan version metadata and file scan cache"),
    (3, "multi-module file scan payload and pseudo mappings"),
    (4, "schema migration tracking and scan app version"),
)

_FILE_SCANS_TABLE = """
CREATE TABLE IF NOT EXISTS file_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    module TEXT NOT NULL DEFAULT 'files',
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    reused_from_scan TEXT,
    findings_count INTEGER DEFAULT 0,
    rows_scanned INTEGER DEFAULT 0,
    matches_blob BLOB,
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(scan_id, module, path)
);
"""

_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    target TEXT NOT NULL,
    target_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    rule_pack TEXT,
    config_hash TEXT,
    engine_version TEXT,
    rules_version TEXT,
    app_version TEXT,
    total_files INTEGER DEFAULT 0,
    total_matches INTEGER DEFAULT 0,
    error_message TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    description TEXT NOT NULL,
    app_version TEXT,
    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    tags TEXT,
    meta TEXT,
    matched_data TEXT,
    row_pk TEXT,
    table_name TEXT,
    origin TEXT,
    timestamp TEXT,
    source_file TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT,
    tags TEXT,
    severity TEXT,
    meta TEXT,
    UNIQUE(scan_id, ioc_type, value)
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    datetime TEXT NOT NULL,
    timestamp_us TEXT,
    message TEXT,
    timestamp_desc TEXT,
    host TEXT,
    channel TEXT,
    event_id TEXT,
    provider TEXT,
    record_id TEXT,
    user TEXT,
    origin TEXT,
    source_file TEXT,
    sigma TEXT,
    ioc TEXT,
    yara TEXT,
    summary TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS checkpoints (
    scan_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    schema_name TEXT NOT NULL DEFAULT '',
    last_pk TEXT,
    last_offset INTEGER DEFAULT 0,
    rows_processed INTEGER DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, table_name, schema_name),
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    format TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS file_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    module TEXT NOT NULL DEFAULT 'files',
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    reused_from_scan TEXT,
    findings_count INTEGER DEFAULT 0,
    rows_scanned INTEGER DEFAULT 0,
    matches_blob BLOB,
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(scan_id, module, path)
);

CREATE TABLE IF NOT EXISTS pseudo_mappings (
    scan_id TEXT NOT NULL,
    category TEXT NOT NULL,
    original TEXT NOT NULL,
    pseudo TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (scan_id, category, original)
);

CREATE INDEX IF NOT EXISTS idx_file_scans_lookup
    ON file_scans(module, path, sha256, engine_version, rules_version);
CREATE INDEX IF NOT EXISTS idx_file_scans_scan ON file_scans(scan_id);
CREATE INDEX IF NOT EXISTS idx_file_scans_sha ON file_scans(sha256);
CREATE INDEX IF NOT EXISTS idx_pseudo_lookup ON pseudo_mappings(scan_id, pseudo);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_iocs_scan ON iocs(scan_id);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
CREATE INDEX IF NOT EXISTS idx_timeline_scan_datetime ON timeline_events(scan_id, datetime);
CREATE INDEX IF NOT EXISTS idx_checkpoints_scan ON checkpoints(scan_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_scan ON scan_artifacts(scan_id);
"""


class SQLiteOutputDB:
    """Handle to the unified output SQLite database."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    def _init_schema(self) -> None:
        previous = self._current_user_version()
        self._migrate_existing()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        if previous < USER_VERSION:
            self._conn.execute(f"PRAGMA user_version = {USER_VERSION}")
        self._record_schema_migrations(previous)
        self._conn.commit()

    def _current_user_version(self) -> int:
        try:
            return int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.DatabaseError:
            return 0

    def _record_schema_migrations(self, previous_version: int) -> None:
        """Ensure the admin table lists every schema version up to USER_VERSION."""

        existing = {
            int(row[0])
            for row in self._conn.execute("SELECT version FROM schema_migrations")
        }
        for version, description in _SCHEMA_MIGRATIONS:
            if version > USER_VERSION or version in existing:
                continue
            # Versions already present before tracking are historical: their
            # original app version is unknown, so leave it NULL. Versions
            # applied now record the running application version.
            app_version = APP_VERSION if version > previous_version else None
            self._conn.execute(
                """
                INSERT OR IGNORE INTO schema_migrations
                    (version, description, app_version)
                VALUES (?, ?, ?)
                """,
                (version, description, app_version),
            )

    def _table_columns(self, table: str) -> set[str]:
        try:
            rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        except sqlite3.DatabaseError:
            return set()
        return {row[1] for row in rows}

    def _migrate_existing(self) -> None:
        """Bring tables created by older schema versions up to date."""
        scan_columns = self._table_columns("scans")
        if scan_columns:
            added = False
            for name in ("engine_version", "rules_version", "app_version"):
                if name not in scan_columns:
                    self._conn.execute(f"ALTER TABLE scans ADD COLUMN {name} TEXT")
                    added = True
            if added:
                self._conn.commit()

        file_columns = self._table_columns("file_scans")
        if file_columns and "module" not in file_columns:
            self._conn.execute("DROP TABLE IF EXISTS file_scans_new")
            new_table = _FILE_SCANS_TABLE.replace(
                "IF NOT EXISTS file_scans (", "IF NOT EXISTS file_scans_new ("
            )
            self._conn.execute(new_table)
            self._conn.execute(
                """
                INSERT INTO file_scans_new
                    (id, scan_id, module, path, sha256, engine_version,
                     rules_version, reused_from_scan, findings_count,
                     rows_scanned, matches_blob, created_at)
                SELECT id, scan_id, 'files', path, sha256, engine_version,
                       rules_version, reused_from_scan, findings_count,
                       0, NULL, created_at
                FROM file_scans
                """
            )
            self._conn.execute("DROP TABLE file_scans")
            self._conn.execute("ALTER TABLE file_scans_new RENAME TO file_scans")
            self._conn.commit()

    @property
    def user_version(self) -> int:
        return self._conn.execute("PRAGMA user_version").fetchone()[0]  # type: ignore[index]

    @property
    def schema_version(self) -> int:
        """Current schema version (alias of ``PRAGMA user_version``)."""

        return self.user_version

    def list_schema_migrations(self) -> list[dict[str, Any]]:
        """Return the recorded schema migration history, oldest first."""

        rows = self._conn.execute(
            """
            SELECT version, description, app_version, applied_at
            FROM schema_migrations
            ORDER BY version
            """
        ).fetchall()
        return [dict(row) for row in rows]

    # -- scans -----------------------------------------------------------

    def create_scan(
        self,
        scan_id: str,
        target: str,
        target_type: str,
        rule_pack: str | None = None,
        config_hash: str | None = None,
        *,
        engine_version: str | None = None,
        rules_version: str | None = None,
        app_version: str | None = None,
    ) -> None:
        """Insert a new scan row in ``running`` state."""
        now = datetime.now(UTC).isoformat()
        self._conn.execute(
            """
            INSERT INTO scans
                (id, started_at, target, target_type, status, rule_pack,
                 config_hash, engine_version, rules_version, app_version)
            VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                started_at = excluded.started_at,
                finished_at = NULL,
                target = excluded.target,
                target_type = excluded.target_type,
                status = 'running',
                rule_pack = excluded.rule_pack,
                config_hash = excluded.config_hash,
                engine_version = COALESCE(excluded.engine_version, scans.engine_version),
                rules_version = COALESCE(excluded.rules_version, scans.rules_version),
                app_version = COALESCE(excluded.app_version, scans.app_version),
                total_files = 0,
                total_matches = 0,
                error_message = NULL
            """,
            (
                scan_id,
                now,
                target,
                target_type,
                rule_pack,
                config_hash,
                engine_version,
                rules_version,
                app_version,
            ),
        )
        self._conn.commit()

    def finalize_scan(
        self,
        scan_id: str,
        status: str = "completed",
        total_files: int = 0,
        total_matches: int = 0,
        error_message: str | None = None,
    ) -> None:
        """Mark a scan as finished and store aggregate counters."""
        now = datetime.now(UTC).isoformat()
        self._conn.execute(
            """
            UPDATE scans
            SET finished_at = ?, status = ?, total_files = ?, total_matches = ?,
                error_message = ?
            WHERE id = ?
            """,
            (now, status, total_files, total_matches, error_message, scan_id),
        )
        self._conn.commit()

    def list_scans(self) -> list[dict[str, Any]]:
        """Return all scans ordered by started_at descending."""
        rows = self._conn.execute(
            """
            SELECT id, started_at, finished_at, target, target_type, status,
                   rule_pack, config_hash, engine_version, rules_version,
                   app_version, total_files, total_matches, error_message,
                   created_at
            FROM scans
            ORDER BY started_at DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        """Return the scan row for ``scan_id`` or None when absent."""
        row = self._conn.execute(
            """
            SELECT id, started_at, finished_at, target, target_type, status,
                   rule_pack, config_hash, engine_version, rules_version,
                   app_version, total_files, total_matches, error_message,
                   created_at
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def delete_scan(self, scan_id: str) -> int:
        """Delete a scan and every dependent row (cascade).

        Returns the number of scan rows removed (0 or 1). Dependent rows in
        findings, iocs, timeline_events, checkpoints and scan_artifacts are
        deleted explicitly so the cascade works regardless of foreign-key
        enforcement.
        """
        cur = self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        removed = cur.rowcount
        if removed:
            self._conn.execute(
                "DELETE FROM findings WHERE scan_id = ?", (scan_id,)
            )
            self._conn.execute("DELETE FROM iocs WHERE scan_id = ?", (scan_id,))
            self._conn.execute(
                "DELETE FROM timeline_events WHERE scan_id = ?", (scan_id,)
            )
            self._conn.execute(
                "DELETE FROM checkpoints WHERE scan_id = ?", (scan_id,)
            )
            self._conn.execute(
                "DELETE FROM scan_artifacts WHERE scan_id = ?", (scan_id,)
            )
            self._conn.execute(
                "DELETE FROM file_scans WHERE scan_id = ?", (scan_id,)
            )
            self._conn.execute(
                "DELETE FROM pseudo_mappings WHERE scan_id = ?", (scan_id,)
            )
            self._conn.commit()
        return removed

    # -- findings ---------------------------------------------------------

    def insert_findings(self, scan_id: str, findings: list[dict[str, Any]]) -> int:
        """Batch-insert findings for a scan. Returns the number inserted."""
        if not findings:
            return 0
        rows = [
            (
                scan_id,
                f.get("rule_id", ""),
                f.get("rule_type", ""),
                f.get("rule_name", ""),
                f.get("severity", "INFO"),
                json.dumps(f.get("tags") or [], default=str),
                json.dumps(f.get("meta") or {}, default=str),
                json.dumps(f.get("matched_data") or {}, default=str),
                str(f.get("row_pk")) if f.get("row_pk") is not None else None,
                f.get("table_name") or f.get("table") or "",
                f.get("origin", ""),
                f.get("timestamp"),
                f.get("source_file", ""),
            )
            for f in findings
        ]
        self._conn.executemany(
            """
            INSERT INTO findings
                (scan_id, rule_id, rule_type, rule_name, severity, tags, meta,
                 matched_data, row_pk, table_name, origin, timestamp, source_file)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self._conn.commit()
        return len(rows)

    def get_findings_by_scan(
        self,
        scan_id: str,
        severity: str | None = None,
        rule_id: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return findings for a scan, optionally filtered by severity/rule_id."""
        query = """
            SELECT id, scan_id, rule_id, rule_type, rule_name, severity, tags,
                   meta, matched_data, row_pk, table_name, origin, timestamp,
                   source_file, created_at
            FROM findings
            WHERE scan_id = ?
        """
        params: list[Any] = [scan_id]
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if rule_id:
            query += " AND rule_id = ?"
            params.append(rule_id)
        query += " ORDER BY id"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_scan_stats(self, scan_id: str) -> dict[str, Any]:
        """Return finding counts grouped by severity and rule_type for a scan."""
        severity_rows = self._conn.execute(
            """
            SELECT severity, COUNT(*) AS cnt
            FROM findings
            WHERE scan_id = ?
            GROUP BY severity
            """,
            (scan_id,),
        ).fetchall()
        rule_rows = self._conn.execute(
            """
            SELECT rule_type, rule_id, COUNT(*) AS cnt
            FROM findings
            WHERE scan_id = ?
            GROUP BY rule_type, rule_id
            ORDER BY cnt DESC
            """,
            (scan_id,),
        ).fetchall()
        total = self._conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]
        return {
            "total": total,
            "by_severity": {r["severity"]: r["cnt"] for r in severity_rows},
            "by_rule": [
                {"rule_type": r["rule_type"], "rule_id": r["rule_id"], "cnt": r["cnt"]}
                for r in rule_rows
            ],
        }

    # -- file scan cache --------------------------------------------------

    def record_file_scan(
        self,
        scan_id: str,
        path: str,
        sha256: str,
        engine_version: str,
        rules_version: str,
        *,
        module: str = "files",
        reused_from_scan: str | None = None,
        findings_count: int = 0,
        rows_scanned: int = 0,
        matches_blob: bytes | None = None,
    ) -> None:
        """Record the per-file scan result for a scan (or a cache reuse)."""
        self._conn.execute(
            """
            INSERT INTO file_scans
                (scan_id, module, path, sha256, engine_version, rules_version,
                 reused_from_scan, findings_count, rows_scanned, matches_blob)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, module, path) DO UPDATE SET
                sha256 = excluded.sha256,
                engine_version = excluded.engine_version,
                rules_version = excluded.rules_version,
                reused_from_scan = excluded.reused_from_scan,
                findings_count = excluded.findings_count,
                rows_scanned = excluded.rows_scanned,
                matches_blob = excluded.matches_blob
            """,
            (
                scan_id,
                module,
                path,
                sha256,
                engine_version,
                rules_version,
                reused_from_scan,
                findings_count,
                rows_scanned,
                matches_blob,
            ),
        )
        self._conn.commit()

    def lookup_file_scan(
        self,
        path: str,
        sha256: str,
        engine_version: str,
        rules_version: str,
        *,
        module: str = "files",
    ) -> dict[str, Any] | None:
        """Find a previous per-file scan with the same content and versions.

        Prefers a row from a scan that actually scanned the file
        (``reused_from_scan IS NULL``) over a row that itself reused it.
        """
        row = self._conn.execute(
            """
            SELECT fs.id, fs.scan_id, fs.module, fs.path, fs.sha256,
                   fs.engine_version, fs.rules_version, fs.reused_from_scan,
                   fs.findings_count, fs.rows_scanned, fs.created_at
            FROM file_scans AS fs
            JOIN scans AS s ON s.id = fs.scan_id
            WHERE fs.module = ? AND fs.path = ? AND fs.sha256 = ?
              AND fs.engine_version = ? AND fs.rules_version = ?
              AND s.status = 'completed'
            ORDER BY (fs.reused_from_scan IS NOT NULL), fs.id ASC
            LIMIT 1
            """,
            (module, path, sha256, engine_version, rules_version),
        ).fetchone()
        return dict(row) if row is not None else None

    def get_file_scan(
        self, scan_id: str, module: str, path: str
    ) -> dict[str, Any] | None:
        """Return one per-file cache row for a scan/ module/ path."""
        row = self._conn.execute(
            """
            SELECT id, scan_id, module, path, sha256, engine_version,
                   rules_version, reused_from_scan, findings_count,
                   rows_scanned, created_at
            FROM file_scans
            WHERE scan_id = ? AND module = ? AND path = ?
            """,
            (scan_id, module, path),
        ).fetchone()
        return dict(row) if row is not None else None

    def get_file_scan_matches(
        self, scan_id: str, module: str, path: str
    ) -> bytes | None:
        """Return the compressed raw-match payload cached for one file."""
        row = self._conn.execute(
            """
            SELECT matches_blob FROM file_scans
            WHERE scan_id = ? AND module = ? AND path = ?
            """,
            (scan_id, module, path),
        ).fetchone()
        if row is None or row["matches_blob"] is None:
            return None
        value = row["matches_blob"]
        return bytes(value) if not isinstance(value, bytes) else value

    def get_file_findings(
        self, scan_id: str, path: str, *, module: str = "files"
    ) -> list[dict[str, Any]]:
        """Return the file-origin findings for ``path`` recorded in ``scan_id``."""
        rows = self._conn.execute(
            """
            SELECT id, scan_id, rule_id, rule_type, rule_name, severity, tags,
                   meta, matched_data, row_pk, table_name, origin, timestamp,
                   source_file, created_at
            FROM findings
            WHERE scan_id = ? AND table_name = ? AND origin = ?
            ORDER BY id
            """,
            (scan_id, path, module),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_file_scans_by_scan(
        self, scan_id: str, *, module: str | None = None
    ) -> list[dict[str, Any]]:
        """Return all per-file scan cache rows for a scan."""
        query = """
            SELECT id, scan_id, module, path, sha256, engine_version,
                   rules_version, reused_from_scan, findings_count,
                   rows_scanned, created_at
            FROM file_scans
            WHERE scan_id = ?
        """
        params: list[Any] = [scan_id]
        if module is not None:
            query += " AND module = ?"
            params.append(module)
        query += " ORDER BY module, path"
        rows = self._conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    # -- iocs -------------------------------------------------------------

    def insert_iocs(self, scan_id: str, iocs: list[dict[str, Any]]) -> int:
        """Insert/ignore IOCs for a scan (dedup on scan_id, ioc_type, lower(value))."""
        if not iocs:
            return 0
        rows = [
            (
                scan_id,
                i.get("ioc_type", ""),
                i.get("value", ""),
                i.get("source"),
                json.dumps(i.get("tags") or [], default=str),
                i.get("severity"),
                json.dumps(i.get("meta") or {}, default=str),
            )
            for i in iocs
        ]
        self._conn.executemany(
            """
            INSERT OR IGNORE INTO iocs
                (scan_id, ioc_type, value, source, tags, severity, meta)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self._conn.commit()
        return self._conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]

    def get_iocs_by_scan(self, scan_id: str) -> list[dict[str, Any]]:
        """Return all IOCs for a scan."""
        rows = self._conn.execute(
            """
            SELECT id, scan_id, ioc_type, value, source, tags, severity, meta
            FROM iocs
            WHERE scan_id = ?
            ORDER BY ioc_type, value
            """,
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # -- timeline ---------------------------------------------------------

    def insert_timeline_events(self, scan_id: str, events: list[dict[str, Any]]) -> int:
        """Insert timeline events for a scan."""
        if not events:
            return 0
        rows = [
            (
                scan_id,
                e.get("datetime", ""),
                e.get("timestamp_us"),
                e.get("message"),
                e.get("timestamp_desc"),
                e.get("host"),
                e.get("channel"),
                e.get("event_id"),
                e.get("provider"),
                e.get("record_id"),
                e.get("user"),
                e.get("origin"),
                e.get("source_file"),
                e.get("sigma"),
                e.get("ioc"),
                e.get("yara"),
                e.get("summary"),
            )
            for e in events
        ]
        self._conn.executemany(
            """
            INSERT INTO timeline_events
                (scan_id, datetime, timestamp_us, message, timestamp_desc,
                 host, channel, event_id, provider, record_id, user, origin,
                 source_file, sigma, ioc, yara, summary)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self._conn.commit()
        return len(rows)

    def get_timeline_by_scan(self, scan_id: str) -> list[dict[str, Any]]:
        """Return timeline events for a scan ordered by datetime."""
        rows = self._conn.execute(
            """
            SELECT id, scan_id, datetime, timestamp_us, message, timestamp_desc,
                   host, channel, event_id, provider, record_id, user, origin,
                   source_file, sigma, ioc, yara, summary, created_at
            FROM timeline_events
            WHERE scan_id = ?
            ORDER BY datetime
            """,
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # -- artifacts --------------------------------------------------------

    def insert_artifact(
        self, scan_id: str, kind: str, path: str, format: str
    ) -> int:
        """Record a generated export artifact for a scan."""
        cur = self._conn.execute(
            """
            INSERT INTO scan_artifacts (scan_id, kind, path, format)
            VALUES (?, ?, ?, ?)
            """,
            (scan_id, kind, path, format),
        )
        self._conn.commit()
        return cur.lastrowid  # type: ignore[no-any-return]

    def get_artifacts_by_scan(self, scan_id: str) -> list[dict[str, Any]]:
        """Return artifacts recorded for a scan."""
        rows = self._conn.execute(
            """
            SELECT id, scan_id, kind, path, format, created_at
            FROM scan_artifacts
            WHERE scan_id = ?
            ORDER BY created_at
            """,
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # -- checkpoints ------------------------------------------------------

    def save_checkpoint(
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
        self._conn.execute(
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
            (scan_id, table_name, schema_name or "", last_pk_json, last_offset,
             rows_processed, now),
        )
        self._conn.commit()

    def load_checkpoint(
        self, scan_id: str, table_name: str, schema_name: str | None
    ) -> dict[str, Any] | None:
        """Load the checkpoint for a given scan/table/schema."""
        row = self._conn.execute(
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

    def list_checkpoints(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """List all checkpoints, optionally filtered by scan_id."""
        if scan_id:
            rows = self._conn.execute(
                """
                SELECT scan_id, table_name, schema_name, last_offset,
                       rows_processed, updated_at
                FROM checkpoints
                WHERE scan_id = ?
                ORDER BY updated_at DESC
                """,
                (scan_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT scan_id, table_name, schema_name, last_offset,
                       rows_processed, updated_at
                FROM checkpoints
                ORDER BY updated_at DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_checkpoints(self, scan_id: str) -> int:
        """Delete all checkpoint rows for a scan. Returns number deleted."""
        cur = self._conn.execute("DELETE FROM checkpoints WHERE scan_id = ?", (scan_id,))
        self._conn.commit()
        return cur.rowcount

    def delete_all_checkpoints(self) -> int:
        """Delete every checkpoint row. Returns number deleted."""
        cur = self._conn.execute("DELETE FROM checkpoints")
        self._conn.commit()
        return cur.rowcount

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None

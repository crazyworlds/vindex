"""Eradication and recovery: quarantine, delete, and restore matched items."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.config import CleanConfig, VindexSettings
from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.db.factory import create_database
from vindex.exceptions import VindexError
from vindex.models import RuleMatch, ScanResult


@dataclass
class CleanAction:
    """A single cleanup action to perform or record."""

    action: str  # quarantine | delete | restore | backup | ignore
    target_type: str  # file | db_row | process | registry
    target_id: str  # path, table:pk, pid, etc.
    description: str
    match: RuleMatch | None = None
    backup_path: str | None = None
    status: str = "pending"  # pending | done | failed | skipped
    error: str | None = None


@dataclass
class CleanPlan:
    """A plan of cleanup actions with metadata."""

    scan_id: str
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    actions: list[CleanAction] = field(default_factory=list)
    dry_run: bool = False

    def add(self, action: CleanAction) -> None:
        self.actions.append(action)

    def pending(self) -> list[CleanAction]:
        return [a for a in self.actions if a.status == "pending"]

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for a in self.actions:
            counts[a.action] = counts.get(a.action, 0) + 1
        return counts


class Cleaner:
    """Executes eradication and recovery actions based on scan matches."""

    def __init__(self, settings: VindexSettings | None = None) -> None:
        self.settings = settings or VindexSettings()
        self.clean_cfg: CleanConfig = self.settings.clean
        self.database: AbstractDatabase | None = None
        self.connection: AbstractConnection | None = None
        self._quarantine_db: Path | None = None
        self._plan: CleanPlan | None = None

    # -- lifecycle -----------------------------------------------------------

    def _ensure_quarantine_dir(self) -> Path:
        qdir = Path(self.clean_cfg.quarantine_dir).expanduser()
        qdir.mkdir(parents=True, exist_ok=True)
        return qdir

    def _ensure_backup_dir(self) -> Path:
        bdir = Path(self.clean_cfg.backup_dir).expanduser()
        bdir.mkdir(parents=True, exist_ok=True)
        return bdir

    def _init_quarantine_db(self) -> Path:
        """Initialize SQLite database to track quarantined items."""
        qdir = self._ensure_quarantine_dir()
        db_path = qdir / "quarantine.db"
        if self._quarantine_db is None:
            self._quarantine_db = db_path
        if not db_path.exists():
            with sqlite3.connect(db_path) as conn:
                conn.execute(
                    """
                    CREATE TABLE quarantine (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        original_path TEXT NOT NULL,
                        quarantine_path TEXT NOT NULL,
                        sha256 TEXT,
                        size INTEGER,
                        match_rule_id TEXT,
                        match_rule_type TEXT,
                        match_severity TEXT,
                        match_tags TEXT,
                        match_meta TEXT,
                        quarantined_at TEXT NOT NULL,
                        scan_id TEXT,
                        restored_at TEXT,
                        restore_path TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX idx_quarantine_original ON quarantine(original_path)"
                )
                conn.execute(
                    "CREATE INDEX idx_quarantine_scan ON quarantine(scan_id)"
                )
        return db_path

    async def connect_db(self) -> None:
        """Connect to the target database for row-level operations."""
        db_config = self.settings.database
        if not db_config.uri and not db_config.type:
            raise VindexError("No database.uri or database.type configured for DB cleaning")
        self.database = create_database(db_config.uri, db_config)
        self.connection = await self.database.connect(db_config.uri, db_config)

    async def close_db(self) -> None:
        if self.connection:
            await self.connection.close()
            self.connection = None

    # -- planning ------------------------------------------------------------

    def create_plan(self, results: list[ScanResult], scan_id: str | None = None) -> CleanPlan:
        """Build a cleanup plan from scan results."""
        self._plan = CleanPlan(
            scan_id=scan_id or f"clean_{int(time.time())}",
            dry_run=self.clean_cfg.dry_run,
        )

        for result in results:
            for match in result.matches:
                self._plan_action_for_match(match, result)

        return self._plan

    def _plan_action_for_match(self, match: RuleMatch, result: ScanResult) -> None:
        """Determine the appropriate action for a match and add to plan."""
        module = match.meta.get("module", "unknown")
        action = self.clean_cfg.default_action

        # Allow per-match override via match meta
        if "clean_action" in match.meta:
            action = match.meta["clean_action"]

        if module == "files" or match.table.startswith("/") or os.path.isabs(match.table):
            self._plan_file_action(match, action)
        elif module in ("sql", "logs") or result.schema is not None:
            self._plan_db_action(match, result, action)
        else:
            # Unknown target type, default to ignore with warning
            self._plan.add(
                CleanAction(
                    action="ignore",
                    target_type="unknown",
                    target_id=str(match.row_pk or match.table),
                    description=f"Unknown target type for match {match.rule_id}",
                    match=match,
                )
            )

    def _plan_file_action(self, match: RuleMatch, action: str) -> None:
        file_path = match.meta.get("file") or match.table
        if not file_path:
            self._plan.add(
                CleanAction(
                    action="ignore",
                    target_type="file",
                    target_id="unknown",
                    description="File path not specified in match",
                    match=match,
                )
            )
            return

        # For restore, the file should be in quarantine, not at original location
        if action == "restore":
            desc = f"Restore file from quarantine: {file_path}"
        else:
            # For quarantine/delete, file must exist at original location
            if not os.path.exists(file_path):
                self._plan.add(
                    CleanAction(
                        action="ignore",
                        target_type="file",
                        target_id=file_path,
                        description=f"File not found: {file_path}",
                        match=match,
                    )
                )
                return

            # Size check for quarantine
            if action == "quarantine":
                try:
                    size = os.path.getsize(file_path)
                    max_size = self.clean_cfg.max_quarantine_size
                    if max_size and size > max_size:
                        action = "ignore"
                        desc = f"File too large for quarantine ({size} bytes): {file_path}"
                    else:
                        desc = f"Quarantine file: {file_path}"
                except OSError:
                    desc = f"Cannot stat file for quarantine: {file_path}"
                    action = "ignore"
            elif action == "delete":
                desc = f"Delete file: {file_path}"
            else:
                desc = f"Ignore file: {file_path}"

        self._plan.add(
            CleanAction(
                action=action,
                target_type="file",
                target_id=file_path,
                description=desc,
                match=match,
            )
        )

    def _plan_db_action(self, match: RuleMatch, result: ScanResult, action: str) -> None:
        schema = result.schema or match.meta.get("schema")
        table = result.table
        pk_columns = match.meta.get("pk_columns", [])
        pk_value = match.row_pk

        if not pk_columns or pk_value is None:
            self._plan.add(
                CleanAction(
                    action="ignore",
                    target_type="db_row",
                    target_id=f"{schema}.{table}" if schema else table,
                    description=f"Cannot identify primary key for row in {table}",
                    match=match,
                )
            )
            return

        target_id = f"{schema}.{table}:{pk_value}" if schema else f"{table}:{pk_value}"

        if action == "quarantine":
            # For DB, quarantine means backing up the row and optionally deleting
            desc = f"Quarantine DB row (backup + delete): {target_id}"
        elif action == "delete":
            desc = f"Delete DB row: {target_id}"
        elif action == "restore":
            desc = f"Restore DB row from backup: {target_id}"
        else:
            desc = f"Ignore DB row: {target_id}"

        self._plan.add(
            CleanAction(
                action=action,
                target_type="db_row",
                target_id=target_id,
                description=desc,
                match=match,
            )
        )

    # -- execution -----------------------------------------------------------

    async def execute_plan(
        self, plan: CleanPlan, confirm: bool = True, auto_confirm: bool = False
    ) -> CleanPlan:
        """Execute the cleanup plan with optional confirmation."""
        if not plan.actions:
            return plan

        if self.clean_cfg.dry_run or plan.dry_run:
            print("[DRY-RUN] Would execute the following actions:")
            for action in plan.actions:
                print(f"  {action.action.upper()}: {action.description}")
            return plan

        # Confirmation
        if confirm and self.clean_cfg.require_confirmation and not auto_confirm:
            if not self._confirm_plan(plan):
                for action in plan.actions:
                    action.status = "skipped"
                    action.error = "User cancelled"
                return plan

        # Execute actions
        for action in plan.pending():
            try:
                if action.target_type == "file":
                    self._execute_file_action(action)
                elif action.target_type == "db_row":
                    await self._execute_db_action(action)
                else:
                    action.status = "skipped"
                    action.error = f"Unsupported target type: {action.target_type}"
            except Exception as exc:  # pragma: no cover - runtime errors
                action.status = "failed"
                action.error = f"{type(exc).__name__}: {exc}"

        return plan

    def _confirm_plan(self, plan: CleanPlan) -> bool:
        """Ask user to confirm the plan."""
        summary = plan.summary()
        print("\n=== Cleanup Plan ===")
        print(f"Scan ID: {plan.scan_id}")
        print(f"Total actions: {len(plan.actions)}")
        for action_type, count in sorted(summary.items()):
            print(f"  {action_type}: {count}")
        print("\nActions:")
        for i, action in enumerate(plan.actions, 1):
            print(f"  {i}. [{action.action.upper()}] {action.description}")

        # Require explicit typed confirmation
        try:
            response = input("\nType 'YES' to proceed, anything else to cancel: ").strip()
            return response == "YES"
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            return False

    # -- file operations -----------------------------------------------------

    def _execute_file_action(self, action: CleanAction) -> None:
        path = Path(action.target_id)
        qdb = self._init_quarantine_db()

        if action.action == "quarantine":
            self._quarantine_file(path, action, qdb)
        elif action.action == "delete":
            self._delete_file(path, action)
        elif action.action == "restore":
            self._restore_file(path, action, qdb)
        elif action.action == "backup":
            self._backup_file(path, action)
        else:
            action.status = "skipped"
            action.error = f"Unknown file action: {action.action}"

    def _quarantine_file(self, path: Path, action: CleanAction, qdb: Path) -> None:
        """Copy file to quarantine with metadata (original file is preserved)."""
        qdir = self._ensure_quarantine_dir()
        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        safe_name = f"{timestamp}_{path.name}"
        quarantine_path = qdir / safe_name

        # Handle name collisions
        counter = 1
        while quarantine_path.exists():
            quarantine_path = qdir / f"{timestamp}_{counter}_{path.name}"
            counter += 1

        # Compute hash
        sha256 = self._compute_sha256(path)
        size = path.stat().st_size

        # Copy to quarantine (preserve original)
        shutil.copy2(str(path), str(quarantine_path))

        # Record in quarantine DB
        match = action.match
        with sqlite3.connect(qdb) as conn:
            conn.execute(
                """
                INSERT INTO quarantine (
                    original_path, quarantine_path, sha256, size,
                    match_rule_id, match_rule_type, match_severity, match_tags,
                    match_meta, quarantined_at, scan_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(path),
                    str(quarantine_path),
                    sha256,
                    size,
                    match.rule_id if match else None,
                    match.rule_type if match else None,
                    match.severity if match else None,
                    json.dumps(match.tags) if match else None,
                    json.dumps(match.meta) if match else None,
                    datetime.now(UTC).isoformat(),
                    self._plan.scan_id if self._plan else None,
                ),
            )

        action.status = "done"
        action.backup_path = str(quarantine_path)

    def _delete_file(self, path: Path, action: CleanAction) -> None:
        """Permanently delete a file (with DFIR backup unless skipped)."""
        if not self.clean_cfg.skip_backup:
            self._backup_file(path, action)

        path.unlink()
        action.status = "done"

    def _restore_file(self, path: Path, action: CleanAction, qdb: Path) -> None:
        """Remove quarantine copy for a file (original was preserved during quarantine)."""
        with sqlite3.connect(qdb) as conn:
            cursor = conn.execute(
                "SELECT quarantine_path FROM quarantine "
                "WHERE original_path = ? AND restored_at IS NULL "
                "ORDER BY quarantined_at DESC LIMIT 1",
                (str(path),),
            )
            row = cursor.fetchone()

        if not row:
            action.status = "failed"
            action.error = f"No quarantine record found for {path}"
            return

        quarantine_path = Path(row[0])
        if not quarantine_path.exists():
            action.status = "failed"
            action.error = f"Quarantine file missing: {quarantine_path}"
            return

        # Remove quarantine copy (original file was preserved)
        quarantine_path.unlink()

        # Update quarantine DB
        with sqlite3.connect(qdb) as conn:
            conn.execute(
                "UPDATE quarantine SET restored_at = ?, restore_path = ? "
                "WHERE original_path = ? AND quarantine_path = ?",
                (datetime.now(UTC).isoformat(), str(path), str(path), str(quarantine_path)),
            )

        action.status = "done"

    def _backup_file(self, path: Path, action: CleanAction) -> str:
        """Create a DFIR-compliant backup copy with SHA256 hash."""
        bdir = self._ensure_backup_dir()
        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        backup_name = f"{timestamp}_{path.name}"
        backup_path = bdir / backup_name

        counter = 1
        while backup_path.exists():
            backup_path = bdir / f"{timestamp}_{counter}_{path.name}"
            counter += 1

        # Compute hash for DFIR compliance
        sha256 = self._compute_sha256(path)
        size = path.stat().st_size

        # Copy file
        shutil.copy2(path, backup_path)

        # Write metadata sidecar for DFIR audit trail
        meta_path = backup_path.with_suffix(backup_path.suffix + ".meta.json")
        meta = {
            "original_path": str(path),
            "backup_path": str(backup_path),
            "sha256": sha256,
            "size": size,
            "backed_up_at": datetime.now(UTC).isoformat(),
            "match_rule_id": action.match.rule_id if action.match else None,
            "match_rule_type": action.match.rule_type if action.match else None,
            "match_severity": action.match.severity if action.match else None,
            "match_tags": action.match.tags if action.match else None,
            "scan_id": self._plan.scan_id if self._plan else None,
        }
        meta_path.write_text(json.dumps(meta, indent=2))

        return str(backup_path)

    def _compute_sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1_048_576), b""):
                h.update(chunk)
        return h.hexdigest()

    # -- database row operations --------------------------------------------

    async def _execute_db_action(self, action: CleanAction) -> None:
        if not self.database or not self.connection:
            action.status = "failed"
            action.error = "Not connected to database"
            return

        # Parse target_id: [schema.]table:pk_value
        parts = action.target_id.split(":", 1)
        if len(parts) != 2:
            action.status = "failed"
            action.error = f"Invalid target_id format: {action.target_id}"
            return

        table_part, pk_str = parts
        schema = None
        if "." in table_part:
            schema, table = table_part.split(".", 1)
        else:
            table = table_part

        # Get primary key columns from match meta
        match = action.match
        pk_columns = match.meta.get("pk_columns", []) if match else []
        if not pk_columns:
            action.status = "failed"
            action.error = "No primary key columns in match metadata"
            return

        # Parse PK value(s)
        if len(pk_columns) == 1:
            pk_values = {pk_columns[0]: self._parse_pk_value(pk_str)}
        else:
            # Composite key - pk_str should be JSON
            try:
                pk_values = json.loads(pk_str)
            except json.JSONDecodeError:
                action.status = "failed"
                action.error = f"Composite PK requires JSON format: {pk_str}"
                return

        if action.action == "quarantine":
            await self._quarantine_db_row(table, schema, pk_columns, pk_values, action)
        elif action.action == "delete":
            await self._delete_db_row(table, schema, pk_columns, pk_values, action)
        elif action.action == "restore":
            await self._restore_db_row(table, schema, pk_columns, pk_values, action)
        elif action.action == "backup":
            await self._backup_db_row(table, schema, pk_columns, pk_values, action)
        else:
            action.status = "skipped"
            action.error = f"Unknown DB action: {action.action}"

    def _qualified(self, schema: str | None, table: str) -> str:
        """Return the quoted, schema-qualified table name."""

        quoted = self.database.quote_identifier(table)
        if schema:
            return f"{self.database.quote_identifier(schema)}.{quoted}"
        return quoted

    def _parse_pk_value(self, value: str) -> Any:
        # Try to parse as int, float, or keep as string
        try:
            return int(value)
        except ValueError:
            try:
                return float(value)
            except ValueError:
                return value

    async def _quarantine_db_row(
        self,
        table: str,
        schema: str | None,
        pk_columns: list[str],
        pk_values: dict[str, Any],
        action: CleanAction,
    ) -> None:
        """Backup row then delete it (quarantine = backup + delete)."""
        await self._backup_db_row(table, schema, pk_columns, pk_values, action)
        if action.status != "done":
            return
        await self._delete_db_row(table, schema, pk_columns, pk_values, action)

    async def _backup_db_row(
        self,
        table: str,
        schema: str | None,
        pk_columns: list[str],
        pk_values: dict[str, Any],
        action: CleanAction,
    ) -> None:
        """Backup a single row to quarantine DB."""
        qdb = self._init_quarantine_db()

        # Fetch the full row
        where_clauses = [f"{self.database.quote_identifier(col)} = ?" for col in pk_columns]
        where_sql = " AND ".join(where_clauses)
        params = [pk_values[col] for col in pk_columns]

        full_table = self._qualified(schema, table)
        row = await self.connection.fetch_one(
            f"SELECT * FROM {full_table} WHERE {where_sql}", params
        )

        if not row:
            action.status = "failed"
            action.error = f"Row not found: {action.target_id}"
            return

        # Store in quarantine DB
        row_json = json.dumps(row, default=str)
        with sqlite3.connect(qdb) as conn:
            conn.execute(
                """
                INSERT INTO quarantine (
                    original_path, quarantine_path, sha256, size,
                    match_rule_id, match_rule_type, match_severity, match_tags,
                    match_meta, quarantined_at, scan_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"db://{schema}.{table}" if schema else f"db://{table}",
                    row_json,
                    "",
                    len(row_json),
                    action.match.rule_id if action.match else None,
                    action.match.rule_type if action.match else None,
                    action.match.severity if action.match else None,
                    json.dumps(action.match.tags, default=str) if action.match else None,
                    json.dumps(
                        {
                            **action.match.meta,
                            "db_row": row,
                            "pk_columns": pk_columns,
                            "pk_values": pk_values,
                        },
                        default=str,
                    )
                    if action.match
                    else None,
                    datetime.now(UTC).isoformat(),
                    self._plan.scan_id if self._plan else None,
                ),
            )

        action.status = "done"
        action.backup_path = f"quarantine://{action.target_id}"

    async def _delete_db_row(
        self,
        table: str,
        schema: str | None,
        pk_columns: list[str],
        pk_values: dict[str, Any],
        action: CleanAction,
    ) -> None:
        """Delete a single row from the database."""
        where_clauses = [f"{self.database.quote_identifier(col)} = ?" for col in pk_columns]
        where_sql = " AND ".join(where_clauses)
        params = [pk_values[col] for col in pk_columns]

        full_table = self._qualified(schema, table)
        affected = await self.connection.execute(
            f"DELETE FROM {full_table} WHERE {where_sql}", params
        )

        if affected == 0:
            action.status = "failed"
            action.error = f"Row not found or already deleted: {action.target_id}"
        else:
            action.status = "done"

    async def _restore_db_row(
        self,
        table: str,
        schema: str | None,
        pk_columns: list[str],
        pk_values: dict[str, Any],
        action: CleanAction,
    ) -> None:
        """Restore a row from quarantine backup."""
        qdb = self._init_quarantine_db()

        original_path = f"db://{schema}.{table}" if schema else f"db://{table}"

        with sqlite3.connect(qdb) as conn:
            cursor = conn.execute(
                "SELECT quarantine_path FROM quarantine "
                "WHERE original_path = ? AND restored_at IS NULL "
                "ORDER BY quarantined_at DESC LIMIT 1",
                (original_path,),
            )
            row = cursor.fetchone()

        if not row:
            action.status = "failed"
            action.error = f"No quarantine backup found for {action.target_id}"
            return

        try:
            backup_data = json.loads(row[0])
        except json.JSONDecodeError:
            action.status = "failed"
            action.error = "Corrupted quarantine backup data"
            return

        # Insert back into database
        columns = list(backup_data.keys())
        placeholders = ", ".join(["?" for _ in columns])
        col_sql = ", ".join(self.database.quote_identifier(c) for c in columns)
        values = [backup_data[c] for c in columns]

        full_table = self._qualified(schema, table)
        await self.connection.execute(
            f"INSERT INTO {full_table} ({col_sql}) VALUES ({placeholders})", values
        )

        # Update quarantine DB
        with sqlite3.connect(qdb) as conn:
            conn.execute(
                "UPDATE quarantine SET restored_at = ?, restore_path = ? "
                "WHERE original_path = ? AND quarantine_path = ?",
                (datetime.now(UTC).isoformat(), original_path, original_path, row[0]),
            )

        action.status = "done"

    # -- quarantine management -----------------------------------------------

    def list_quarantine(self, scan_id: str | None = None) -> list[dict[str, Any]]:
        """List quarantined items."""
        qdb = self._init_quarantine_db()
        with sqlite3.connect(qdb) as conn:
            conn.row_factory = sqlite3.Row
            if scan_id:
                cursor = conn.execute(
                    "SELECT * FROM quarantine WHERE scan_id = ? "
                    "ORDER BY quarantined_at DESC",
                    (scan_id,),
                )
            else:
                cursor = conn.execute("SELECT * FROM quarantine ORDER BY quarantined_at DESC")
            return [dict(row) for row in cursor.fetchall()]

    def cleanup_quarantine(self, older_than_days: int | None = None) -> int:
        """Remove quarantine entries older than N days (and their files)."""
        qdb = self._init_quarantine_db()
        days = older_than_days or self.clean_cfg.quarantine_retention_days
        cutoff = datetime.now(UTC).timestamp() - (days * 86400)

        with sqlite3.connect(qdb) as conn:
            cursor = conn.execute(
                "SELECT quarantine_path FROM quarantine "
                "WHERE quarantined_at < ? AND restored_at IS NULL",
                (datetime.fromtimestamp(cutoff, UTC).isoformat(),),
            )
            removed = 0
            for (qpath,) in cursor.fetchall():
                qfile = Path(qpath)
                if qfile.exists():
                    qfile.unlink()
                removed += 1
            conn.execute(
                "DELETE FROM quarantine "
                "WHERE quarantined_at < ? AND restored_at IS NULL",
                (datetime.fromtimestamp(cutoff, UTC).isoformat(),),
            )
            return removed
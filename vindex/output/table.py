"""Table output handler: writes matches to a database results table."""

from __future__ import annotations

from typing import Any

from vindex.db.base import AbstractDatabase, AbstractConnection
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler
from vindex.exceptions import OutputError


class TableHandler(AbstractOutputHandler):
    """Inserts matches into a results table in a target database."""

    CREATE_TABLE_SQL = """
    CREATE TABLE IF NOT EXISTS scan_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT,
        rule_id TEXT,
        rule_type TEXT,
        rule_name TEXT,
        severity TEXT,
        tags TEXT,
        matched_data TEXT,
        row_pk TEXT,
        table_name TEXT,
        timestamp TEXT,
        source TEXT
    );
    """

    INSERT_SQL = """
    INSERT INTO scan_results
        (scan_id, rule_id, rule_type, rule_name, severity, tags, matched_data,
         row_pk, table_name, timestamp, source)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    """

    def __init__(
        self,
        database: AbstractDatabase,
        connection: AbstractConnection,
        table: str = "scan_results",
        scan_id: str | None = None,
    ) -> None:
        self.database = database
        self.connection = connection
        self.table = table
        self.scan_id = scan_id
        self._initialized = False

    async def initialize(self) -> None:
        """Create the results table if it does not exist."""

        conn = self.connection
        # SQLite-specific execution; keep generic for the abstraction.
        sqlite_conn = getattr(conn, "_conn", None)
        if sqlite_conn is None:
            raise OutputError("TableHandler requires a SQLiteConnection")
        await sqlite_conn.execute(self.CREATE_TABLE_SQL)
        await sqlite_conn.commit()
        self._initialized = True

    def write_match(self, match: RuleMatch) -> None:
        raise OutputError("TableHandler.write_match is async; use write_match_async")

    async def write_match_async(self, match: RuleMatch) -> None:
        if not self._initialized:
            await self.initialize()
        sqlite_conn = getattr(self.connection, "_conn", None)
        if sqlite_conn is None:
            raise OutputError("TableHandler requires a SQLiteConnection")
        await sqlite_conn.execute(
            self.INSERT_SQL,
            (
                self.scan_id,
                match.rule_id,
                match.rule_type,
                match.rule_name,
                match.severity,
                ",".join(match.tags),
                str(match.matched_data),
                str(match.row_pk) if match.row_pk is not None else None,
                match.table,
                match.timestamp.isoformat() if match.timestamp else None,
                match.meta.get("source", ""),
            ),
        )
        await sqlite_conn.commit()

    def write_result(self, result: ScanResult) -> None:
        pass

    def finalize(self) -> None:
        pass

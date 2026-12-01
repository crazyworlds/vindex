"""Table output handler: writes matches to a database results table."""

from __future__ import annotations

import asyncio
import json

from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler

_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS "{table}" (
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

_INSERT = """
INSERT INTO "{table}"
    (scan_id, rule_id, rule_type, rule_name, severity, tags, matched_data,
     row_pk, table_name, timestamp, source)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""


class TableHandler(AbstractOutputHandler):
    """Inserts matches into a results table in a target database.

    Only SQLite connections are supported for now; the handler is async, so the
    scanner calls ``write_match_async`` when present.
    """

    def __init__(
        self,
        database: AbstractDatabase,
        connection: AbstractConnection,
        table: str = "scan_results",
        scan_id: str | None = None,
    ) -> None:
        if not table.isidentifier():
            raise OutputError(f"Invalid results table name: {table!r}")
        self.database = database
        self.connection = connection
        self.table = table
        self.scan_id = scan_id
        self._initialized = False
        self._lock = asyncio.Lock()

    def _sqlite_connection(self):
        sqlite_conn = getattr(self.connection, "_conn", None)
        if sqlite_conn is None:
            raise OutputError("TableHandler currently supports SQLite connections only")
        return sqlite_conn

    async def initialize(self) -> None:
        """Create the results table if it does not exist."""

        if self._initialized:
            return
        conn = self._sqlite_connection()
        await conn.execute(_CREATE_TABLE.format(table=self.table))
        await conn.commit()
        self._initialized = True

    async def write_match_async(self, match: RuleMatch) -> None:
        """Insert a single match into the results table."""

        conn = self._sqlite_connection()
        async with self._lock:
            if not self._initialized:
                await self.initialize()
            await conn.execute(
                _INSERT.format(table=self.table),
                (
                    self.scan_id,
                    match.rule_id,
                    match.rule_type,
                    match.rule_name,
                    match.severity,
                    ",".join(match.tags),
                    json.dumps(match.matched_data, default=str),
                    str(match.row_pk) if match.row_pk is not None else None,
                    match.table,
                    match.timestamp.isoformat() if match.timestamp else None,
                    match.meta.get("source", ""),
                ),
            )
            await conn.commit()

    def write_match(self, match: RuleMatch) -> None:
        raise OutputError(
            "TableHandler.write_match is async; the scanner calls write_match_async"
        )

    def write_result(self, result: ScanResult) -> None:
        """Per-table results are not stored individually."""

    def finalize(self) -> None:
        """Nothing to flush: rows are committed per match."""

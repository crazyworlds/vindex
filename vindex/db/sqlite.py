"""SQLite database implementation (aiosqlite)."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from typing import Any

import aiosqlite

from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.models import ColumnInfo, RowBatch


class SQLiteConnection(AbstractConnection):
    def __init__(self, conn: aiosqlite.Connection) -> None:
        self._conn = conn

    async def close(self) -> None:
        await self._conn.close()

    async def execute(self, sql: str, params: list[Any] | None = None) -> int:
        cursor = await self._conn.execute(sql, params or [])
        return cursor.rowcount

    async def fetch_one(
        self, sql: str, params: list[Any] | None = None
    ) -> dict[str, Any] | None:
        cursor = await self._conn.execute(sql, params or [])
        row = await cursor.fetchone()
        return dict(row) if row else None


class SQLiteDatabase(AbstractDatabase):
    dialect = "sqlite"

    async def connect(
        self, uri: str | None = None, config: Any = None
    ) -> AbstractConnection:
        # Strip the sqlite:// scheme using the same rules as the URI parser so
        # `sqlite:///relative.db` and `sqlite:////absolute.db` both behave.
        from vindex.db.uri import resolve_target

        target = resolve_target(uri, config)
        conn = await aiosqlite.connect(target.database)
        conn.row_factory = aiosqlite.Row
        return SQLiteConnection(conn)

    async def list_tables(
        self, conn: AbstractConnection, schema: str | None
    ) -> list[str]:
        """List user tables. SQLite has no schemas: ``schema`` is ignored."""

        sqlite_conn = conn._conn  # type: ignore[attr-defined]
        cursor = await sqlite_conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
        rows = await cursor.fetchall()
        return [r[0] for r in rows]

    async def get_columns(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> list[ColumnInfo]:
        sqlite_conn = conn._conn  # type: ignore[attr-defined]
        quoted_table = self.quote_identifier(table)
        cursor = await sqlite_conn.execute(f"PRAGMA table_info({quoted_table})")
        rows = await cursor.fetchall()
        columns: list[ColumnInfo] = []
        for row in rows:
            cid, name, ctype, notnull, default_val, pk = row
            columns.append(
                ColumnInfo(
                    name=name,
                    type=ctype,
                    generic_type=_map_sqlite_type(ctype),
                    is_nullable=notnull == 0,
                    is_primary_key=bool(pk),
                )
            )
        return columns

    async def stream_table(
        self,
        conn: AbstractConnection,
        table: str,
        batch_size: int,
        columns: list[str] | None = None,
        schema: str | None = None,
        checkpoint: Any | None = None,
        where: str | None = None,
        params: list[Any] | None = None,
        pk_column: str | None = None,
    ) -> AsyncIterator[RowBatch]:
        sqlite_conn = conn._conn  # type: ignore[attr-defined]
        quoted_table = self.quote_identifier(table)
        col_list = ", ".join(self.quote_identifier(c) for c in columns) if columns else "*"
        offset = int(checkpoint.get("last_offset") or 0) if checkpoint else 0
        last_pk = checkpoint.get("last_pk") if checkpoint else None
        use_keyset = (
            bool(pk_column)
            and (columns is None or pk_column in columns)
            and not isinstance(last_pk, dict)
            and not (offset > 0 and last_pk is None)
        )
        quoted_pk = self.quote_identifier(pk_column) if pk_column else ""
        use_rowid = True

        while True:
            if use_keyset:
                clauses = [f"({where})"] if where else []
                query_params = list(params or [])
                if last_pk is not None:
                    clauses.append(f"{quoted_pk} > ?")
                    query_params.append(last_pk)
                where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
                sql = (
                    f"SELECT {col_list} FROM {quoted_table}{where_sql} "
                    f"ORDER BY {quoted_pk} LIMIT ?"
                )
                query_params.append(batch_size)
                cursor = await sqlite_conn.execute(sql, query_params)
            else:
                where_sql = f" WHERE {where}" if where else ""
                order_by = " ORDER BY rowid" if use_rowid else ""
                try:
                    cursor = await sqlite_conn.execute(
                        (
                            f"SELECT {col_list} FROM {quoted_table}"
                            f"{where_sql}{order_by} LIMIT ? OFFSET ?"
                        ),
                        [*(params or []), batch_size, offset],
                    )
                except sqlite3.OperationalError:
                    # WITHOUT ROWID tables have no rowid; fall back to natural order once.
                    if not use_rowid:
                        raise
                    use_rowid = False
                    continue

            rows = await cursor.fetchall()
            if not rows:
                break
            dict_rows = [dict(r) for r in rows]
            yield RowBatch(
                rows=dict_rows,
                table=table,
                schema=schema,
                offset=offset,
            )
            offset += len(rows)
            if use_keyset and pk_column:
                next_pk = dict_rows[-1].get(pk_column)
                if next_pk is None:
                    use_keyset = False
                else:
                    last_pk = next_pk
            if len(rows) < batch_size:
                break

    async def fetch_all(
        self,
        conn: AbstractConnection,
        sql: str,
        params: list[Any] | None = None,
    ) -> list[dict[str, Any]]:
        sqlite_conn = conn._conn  # type: ignore[attr-defined]
        cursor = await sqlite_conn.execute(sql, params or [])
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def quote_identifier(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    async def estimate_row_count(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> int:
        sqlite_conn = conn._conn  # type: ignore[attr-defined]
        quoted_table = self.quote_identifier(table)
        cursor = await sqlite_conn.execute(f"SELECT COUNT(*) FROM {quoted_table}")
        row = await cursor.fetchone()
        return int(row[0]) if row else 0


def _map_sqlite_type(ctype: str) -> str:
    c = (ctype or "").upper()
    if c in ("INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT"):
        return "NUMERIC"
    if c in ("TEXT", "VARCHAR", "CHAR", "CLOB"):
        return "TEXT"
    if c in ("BLOB", "BINARY", "VARBINARY"):
        return "BINARY"
    if c in ("REAL", "FLOAT", "DOUBLE", "NUMERIC", "DECIMAL"):
        return "NUMERIC"
    if c in ("BOOLEAN", "BOOL"):
        return "BOOLEAN"
    if c in ("DATETIME", "DATE", "TIME", "TIMESTAMP"):
        return "TEMPORAL"
    if c == "JSON":
        return "JSON"
    return "OTHER"

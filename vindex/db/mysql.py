"""MySQL database implementation (asyncmy)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.db.types import map_generic_type
from vindex.db.uri import parse_uri
from vindex.exceptions import DatabaseError
from vindex.models import ColumnInfo, RowBatch


class MySQLConnection(AbstractConnection):
    def __init__(self, conn: Any, database: str) -> None:
        self._conn = conn
        self.database = database

    async def close(self) -> None:
        self._conn.close()


class MySQLDatabase(AbstractDatabase):
    """MySQL support through asyncmy."""

    async def connect(self, uri: str) -> AbstractConnection:
        try:
            import asyncmy  # type: ignore
        except ImportError as exc:
            raise DatabaseError(
                "asyncmy is not installed. Install it with `pip install vindex[mysql]`."
            ) from exc

        parsed = parse_uri(uri)
        kwargs: dict[str, Any] = {
            "host": parsed.host or "localhost",
            "port": parsed.port or 3306,
            "user": parsed.username or "root",
            "db": parsed.database,
            "charset": "utf8mb4",
            "autocommit": True,
        }
        if parsed.password:
            kwargs["password"] = parsed.password
        if parsed.params.get("ssl_ca"):
            kwargs["ssl"] = {"ca": parsed.params["ssl_ca"]}

        try:
            connection = await asyncmy.connect(**kwargs)
        except Exception as exc:  # pragma: no cover - driver specific
            raise DatabaseError(f"MySQL connection failed: {exc}") from exc
        return MySQLConnection(connection, parsed.database or "")

    async def list_tables(
        self, conn: AbstractConnection, schema: str | None
    ) -> list[str]:
        mysql_conn = conn._conn  # type: ignore[attr-defined]
        database = schema or _current_database(conn)
        async with mysql_conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema = %s AND table_type = 'BASE TABLE'
                ORDER BY table_name
                """,
                (database,),
            )
            rows = await cursor.fetchall()
        return [row[0] for row in rows]

    async def get_columns(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> list[ColumnInfo]:
        mysql_conn = conn._conn  # type: ignore[attr-defined]
        database = schema or _current_database(conn)
        async with mysql_conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT column_name, column_type, is_nullable, column_key
                FROM information_schema.columns
                WHERE table_schema = %s AND table_name = %s
                ORDER BY ordinal_position
                """,
                (database, table),
            )
            rows = await cursor.fetchall()

        return [
            ColumnInfo(
                name=row[0],
                type=row[1],
                generic_type=map_generic_type("mysql", row[1]),
                is_nullable=(row[2] or "").upper() == "YES",
                is_primary_key=(row[3] or "").upper() == "PRI",
            )
            for row in rows
        ]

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
    ) -> AsyncIterator[RowBatch]:
        mysql_conn = conn._conn  # type: ignore[attr-defined]
        database = schema or _current_database(conn)
        qualified = f"`{database}`.`{table}`"
        column_list = ", ".join(f"`{c}`" for c in columns) if columns else "*"
        offset = int(checkpoint.get("last_offset") or 0) if checkpoint else 0
        where_sql = f" WHERE {where}" if where else ""
        # Translated filters use "?" markers; MySQL's driver expects "%s".
        normalized_where = where_sql.replace("?", "%s")

        while True:
            try:
                async with mysql_conn.cursor() as cursor:
                    await cursor.execute(
                        f"SELECT {column_list} FROM {qualified}{normalized_where} "
                        "LIMIT %s OFFSET %s",
                        [*(params or []), batch_size, offset],
                    )
                    names = [description[0] for description in cursor.description or []]
                    raw_rows = await cursor.fetchall()
            except Exception as exc:  # pragma: no cover - driver specific
                raise DatabaseError(f"Failed to stream table {table}: {exc}") from exc

            if not raw_rows:
                break
            yield RowBatch(
                rows=[dict(zip(names, row, strict=False)) for row in raw_rows],
                table=table,
                schema=database,
                offset=offset,
            )
            offset += len(raw_rows)

    @staticmethod
    def quote_identifier(name: str) -> str:
        return "`" + name.replace("`", "``") + "`"

    async def estimate_row_count(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> int:
        mysql_conn = conn._conn  # type: ignore[attr-defined]
        database = schema or _current_database(conn)
        async with mysql_conn.cursor() as cursor:
            await cursor.execute(f"SELECT COUNT(*) FROM `{database}`.`{table}`")
            row = await cursor.fetchone()
        return int(row[0]) if row else 0


def _current_database(connection: AbstractConnection) -> str:
    database = getattr(connection, "database", None)
    if not database:
        raise DatabaseError("No MySQL database/schema selected")
    return str(database)

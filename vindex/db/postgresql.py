"""PostgreSQL database implementation (asyncpg)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.db.types import map_generic_type
from vindex.db.uri import build_postgres_dsn, resolve_target
from vindex.exceptions import DatabaseError
from vindex.models import ColumnInfo, RowBatch


class PostgresConnection(AbstractConnection):
    def __init__(self, conn: Any) -> None:
        self._conn = conn

    async def close(self) -> None:
        await self._conn.close()

    async def execute(self, sql: str, params: list[Any] | None = None) -> int:
        result = await self._conn.execute(sql, *(params or []))
        # asyncpg returns "DELETE 5" etc., extract the number
        try:
            return int(result.split()[-1])
        except (ValueError, IndexError):
            return 0

    async def fetch_one(
        self, sql: str, params: list[Any] | None = None
    ) -> dict[str, Any] | None:
        row = await self._conn.fetchrow(sql, *(params or []))
        return dict(row) if row else None


class PostgresDatabase(AbstractDatabase):
    """PostgreSQL support through asyncpg.

    Authentication accepts a URI, structured fields or both:

    * TCP: ``host``, ``port``, ``username``, ``password``, ``database``
    * Unix socket: ``unix_socket`` replaced via the libpq ``host`` parameter
    * TLS: ``ssl_mode``, ``ssl_root_cert`` (or ``ssl_ca``), ``ssl_cert``, ``ssl_key``
    * Other: ``connect_timeout``, ``application_name``, ``passfile`` (pgpass)
    """

    dialect = "postgresql"

    async def connect(
        self, uri: str | None = None, config: Any = None
    ) -> AbstractConnection:
        try:
            import asyncpg  # type: ignore
        except ImportError as exc:
            raise DatabaseError(
                "asyncpg is not installed. Install it with `pip install vindex[postgresql]`."
            ) from exc

        target = resolve_target(uri, config)
        dsn = build_postgres_dsn(target)

        # asyncpg takes these as keyword arguments, not libpq DSN parameters.
        kwargs: dict[str, Any] = {}
        if target.param("connect_timeout") is not None:
            kwargs["timeout"] = float(target.param("connect_timeout"))
        if target.param("statement_cache_size") is not None:
            kwargs["statement_cache_size"] = int(target.param("statement_cache_size"))

        try:
            connection = await asyncpg.connect(dsn, **kwargs)
        except Exception as exc:  # pragma: no cover - driver specific
            raise DatabaseError(f"PostgreSQL connection failed: {exc}") from exc
        return PostgresConnection(connection)

    async def list_tables(
        self, conn: AbstractConnection, schema: str | None
    ) -> list[str]:
        postgres_conn = conn._conn  # type: ignore[attr-defined]
        if schema:
            rows = await postgres_conn.fetch(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema = $1 AND table_type = 'BASE TABLE'
                ORDER BY table_name
                """,
                schema,
            )
        else:
            rows = await postgres_conn.fetch(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                  AND table_type = 'BASE TABLE'
                ORDER BY table_name
                """
            )
        return [row["table_name"] for row in rows]

    async def get_columns(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> list[ColumnInfo]:
        postgres_conn = conn._conn  # type: ignore[attr-defined]
        rows = await postgres_conn.fetch(
            """
            SELECT c.column_name,
                   c.data_type,
                   c.udt_name,
                   c.is_nullable,
                   EXISTS (
                       SELECT 1
                       FROM information_schema.table_constraints tc
                       JOIN information_schema.key_column_usage kcu
                         ON tc.constraint_name = kcu.constraint_name
                        AND tc.table_schema = kcu.table_schema
                       WHERE tc.constraint_type = 'PRIMARY KEY'
                         AND tc.table_name = c.table_name
                         AND tc.table_schema = c.table_schema
                         AND kcu.column_name = c.column_name
                   ) AS is_pk
            FROM information_schema.columns c
            WHERE c.table_name = $1 AND c.table_schema = COALESCE($2, 'public')
            ORDER BY c.ordinal_position
            """,
            table,
            schema,
        )
        return [
            ColumnInfo(
                name=row["column_name"],
                type=row["data_type"],
                generic_type=map_generic_type("postgresql", row["data_type"]),
                is_nullable=row["is_nullable"] == "YES",
                is_primary_key=bool(row["is_pk"]),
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
        postgres_conn = conn._conn  # type: ignore[attr-defined]
        qualified = f'"{schema}"."{table}"' if schema else f'"{table}"'
        column_list = ", ".join(f'"{c}"' for c in columns) if columns else "*"
        offset = int(checkpoint.get("last_offset") or 0) if checkpoint else 0
        where_sql = f" WHERE {where}" if where else ""
        # Placeholders are positional: rewrite the translated "?" markers to $n.
        base_params = list(params or [])
        where_placeholders = where_sql.count("?")
        limit_index = where_placeholders + 1
        offset_index = where_placeholders + 2
        rewritten = _rewrite_placeholders(where_sql, 0) if where_sql else ""

        while True:
            try:
                rows = await postgres_conn.fetch(
                    f"SELECT {column_list} FROM {qualified}{rewritten} "
                    f"ORDER BY ctid LIMIT ${limit_index} OFFSET ${offset_index}",
                    *base_params,
                    batch_size,
                    offset,
                )
            except Exception as exc:  # pragma: no cover - driver specific
                raise DatabaseError(f"Failed to stream table {table}: {exc}") from exc
            if not rows:
                break
            yield RowBatch(
                rows=[dict(row) for row in rows],
                table=table,
                schema=schema,
                offset=offset,
            )
            offset += len(rows)

    @staticmethod
    def quote_identifier(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    async def estimate_row_count(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> int:
        postgres_conn = conn._conn  # type: ignore[attr-defined]
        qualified = f'"{schema}"."{table}"' if schema else f'"{table}"'
        value = await postgres_conn.fetchval(f"SELECT count(*) FROM {qualified}")
        return int(value or 0)


def _rewrite_placeholders(sql: str, start_index: int) -> str:
    """Convert ``?`` placeholders to PostgreSQL ``$n`` positional markers."""

    result: list[str] = []
    index = start_index
    for char in sql:
        if char == "?":
            index += 1
            result.append(f"${index}")
        else:
            result.append(char)
    return "".join(result)

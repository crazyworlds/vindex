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
        rewritten = _rewrite_placeholders(sql, 0) if params else sql
        result = await self._conn.execute(rewritten, *(params or []))
        # asyncpg returns "DELETE 5" etc., extract the number
        try:
            return int(result.split()[-1])
        except (ValueError, IndexError):
            return 0

    async def fetch_one(
        self, sql: str, params: list[Any] | None = None
    ) -> dict[str, Any] | None:
        rewritten = _rewrite_placeholders(sql, 0) if params else sql
        row = await self._conn.fetchrow(rewritten, *(params or []))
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
                "asyncpg is not installed. Reinstall Vindex with `pip install vindex-dfir`."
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
        pk_column: str | None = None,
    ) -> AsyncIterator[RowBatch]:
        postgres_conn = conn._conn  # type: ignore[attr-defined]
        qualified = (
            f"{self.quote_identifier(schema)}.{self.quote_identifier(table)}"
            if schema
            else self.quote_identifier(table)
        )
        column_list = (
            ", ".join(self.quote_identifier(c) for c in columns) if columns else "*"
        )
        offset = int(checkpoint.get("last_offset") or 0) if checkpoint else 0
        last_pk = checkpoint.get("last_pk") if checkpoint else None
        use_keyset = (
            bool(pk_column)
            and (columns is None or pk_column in columns)
            and not isinstance(last_pk, dict)
            and not (offset > 0 and last_pk is None)
        )
        quoted_pk = self.quote_identifier(pk_column) if pk_column else ""
        base_params = list(params or [])

        while True:
            if use_keyset:
                clauses = [f"({where})"] if where else []
                query_params = list(base_params)
                if last_pk is not None:
                    clauses.append(f"{quoted_pk} > ?")
                    query_params.append(last_pk)
                where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
                rewritten = _rewrite_placeholders(where_sql, 0) if where_sql else ""
                limit_index = len(query_params) + 1
                sql = (
                    f"SELECT {column_list} FROM {qualified}{rewritten} "
                    f"ORDER BY {quoted_pk} LIMIT ${limit_index}"
                )
                query_params.append(batch_size)
            else:
                where_sql = f" WHERE {where}" if where else ""
                rewritten = _rewrite_placeholders(where_sql, 0) if where_sql else ""
                limit_index = len(base_params) + 1
                offset_index = len(base_params) + 2
                sql = (
                    f"SELECT {column_list} FROM {qualified}{rewritten} "
                    f"ORDER BY ctid LIMIT ${limit_index} OFFSET ${offset_index}"
                )
                query_params = [*base_params, batch_size, offset]

            try:
                rows = await postgres_conn.fetch(sql, *query_params)
            except Exception as exc:  # pragma: no cover - driver specific
                raise DatabaseError(f"Failed to stream table {table}: {exc}") from exc
            if not rows:
                break
            dict_rows = [dict(row) for row in rows]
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

    @staticmethod
    def quote_identifier(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    async def estimate_row_count(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> int:
        postgres_conn = conn._conn  # type: ignore[attr-defined]
        qualified = (
            f"{self.quote_identifier(schema)}.{self.quote_identifier(table)}"
            if schema
            else self.quote_identifier(table)
        )
        value = await postgres_conn.fetchval(f"SELECT count(*) FROM {qualified}")
        return int(value or 0)


def _rewrite_placeholders(sql: str, start_index: int) -> str:
    """Convert ``?`` placeholders to PostgreSQL ``$n`` positional markers."""

    result: list[str] = []
    index = start_index
    in_single_quote = False
    i = 0
    n = len(sql)
    while i < n:
        char = sql[i]
        if char == "'":
            result.append(char)
            if in_single_quote and i + 1 < n and sql[i + 1] == "'":
                result.append("'")
                i += 2
                continue
            in_single_quote = not in_single_quote
        elif char == "?" and not in_single_quote:
            index += 1
            result.append(f"${index}")
        else:
            result.append(char)
        i += 1
    return "".join(result)

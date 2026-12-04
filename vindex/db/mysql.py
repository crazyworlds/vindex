"""MySQL database implementation (asyncmy)."""

from __future__ import annotations

import inspect
from collections.abc import AsyncIterator
from typing import Any

from vindex.db.base import AbstractConnection, AbstractDatabase
from vindex.db.types import map_generic_type
from vindex.db.uri import ParsedURI, resolve_target
from vindex.exceptions import DatabaseError
from vindex.models import ColumnInfo, RowBatch


class MySQLConnection(AbstractConnection):
    def __init__(self, conn: Any, database: str, pool: Any) -> None:
        self._conn = conn
        self.database = database
        self._pool = pool

    async def close(self) -> None:
        # Return the connection to the pool instead of closing the physical
        # connection, so it can be reused by the next acquirer.
        if self._pool is not None:
            result = self._pool.release(self._conn)
            if inspect.isawaitable(result):
                await result

    async def execute(self, sql: str, params: list[Any] | None = None) -> int:
        normalized = sql.replace("?", "%s")
        async with self._conn.cursor() as cursor:
            await cursor.execute(normalized, params or [])
            return cursor.rowcount

    async def fetch_one(
        self, sql: str, params: list[Any] | None = None
    ) -> dict[str, Any] | None:
        normalized = sql.replace("?", "%s")
        async with self._conn.cursor() as cursor:
            await cursor.execute(normalized, params or [])
            row = await cursor.fetchone()
            if row is None:
                return None
            names = [description[0] for description in cursor.description or []]
            return dict(zip(names, row, strict=False))


class MySQLDatabase(AbstractDatabase):
    """MySQL/MariaDB support through asyncmy.

    Authentication accepts a URI, structured fields or both:

    * TCP: ``host``, ``port``, ``username``, ``password``, ``database``
    * Unix socket: ``unix_socket``
    * TLS: ``ssl_ca``, ``ssl_cert``, ``ssl_key``
    * Driver: ``connect_timeout``, ``charset``, ``auth_plugin``

    Connections are drawn from a driver-level :meth:`asyncmy.create_pool` so
    physical connections are reused across ``connect()`` calls instead of
    paying a full handshake and authentication per connection.
    """

    dialect = "mysql"

    def __init__(self) -> None:
        self._pool: Any = None

    async def connect(
        self, uri: str | None = None, config: Any = None
    ) -> AbstractConnection:
        try:
            import asyncmy  # type: ignore
        except ImportError as exc:
            raise DatabaseError(
                "asyncmy is not installed. Reinstall Vindex with `pip install vindex-dfir`."
            ) from exc

        # asyncmy prints MySQL server warnings (e.g. "Truncated incorrect
        # datetime value: ''") straight to stderr instead of routing them
        # through Python's warnings module, so filterwarnings() cannot
        # suppress them. Wrap stderr to drop those noisy conversion warnings.
        import sys

        if not getattr(sys.stderr, "_vindex_filtered", False):
            original = sys.stderr

            class _FilteredStderr:
                _vindex_filtered = True

                def write(self, text: str) -> int:
                    if "Truncated incorrect" in text:
                        return len(text)
                    return original.write(text)

                def flush(self) -> None:
                    original.flush()

                def __getattr__(self, name: str) -> Any:
                    return getattr(original, name)

            sys.stderr = _FilteredStderr()

        target = resolve_target(uri, config)
        kwargs = _connect_kwargs(target)

        try:
            if self._pool is None:
                self._pool = await asyncmy.create_pool(**kwargs)
            connection = await self._pool.acquire()
        except Exception as exc:  # pragma: no cover - driver specific
            raise DatabaseError(f"MySQL connection failed: {exc}") from exc
        return MySQLConnection(connection, target.database or "", self._pool)

    async def terminate(self) -> None:
        """Close every pooled connection and release the driver pool."""

        if self._pool is None:
            return
        pool = self._pool
        self._pool = None
        pool.terminate()
        try:
            await pool.wait_closed()
        except Exception:  # pragma: no cover - driver specific
            pass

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
        pk_column: str | None = None,
    ) -> AsyncIterator[RowBatch]:
        mysql_conn = conn._conn  # type: ignore[attr-defined]
        database = schema or _current_database(conn)
        qualified = f"{self.quote_identifier(database)}.{self.quote_identifier(table)}"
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
        base_where = where.replace("?", "%s") if where else ""

        while True:
            if use_keyset:
                clauses = [f"({base_where})"] if base_where else []
                query_params = list(params or [])
                if last_pk is not None:
                    clauses.append(f"{quoted_pk} > %s")
                    query_params.append(last_pk)
                where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
                sql = (
                    f"SELECT {column_list} FROM {qualified}{where_sql} "
                    f"ORDER BY {quoted_pk} LIMIT %s"
                )
                query_params.append(batch_size)
            else:
                where_sql = f" WHERE {base_where}" if base_where else ""
                order_by = f" ORDER BY {quoted_pk}" if pk_column else ""
                sql = (
                    f"SELECT {column_list} FROM {qualified}{where_sql}{order_by} "
                    "LIMIT %s OFFSET %s"
                )
                query_params = [*(params or []), batch_size, offset]

            try:
                async with mysql_conn.cursor() as cursor:
                    await cursor.execute(sql, query_params)
                    names = [description[0] for description in cursor.description or []]
                    raw_rows = await cursor.fetchall()
            except Exception as exc:  # pragma: no cover - driver specific
                raise DatabaseError(f"Failed to stream table {table}: {exc}") from exc

            if not raw_rows:
                break
            dict_rows = [dict(zip(names, row, strict=False)) for row in raw_rows]
            yield RowBatch(
                rows=dict_rows,
                table=table,
                schema=database,
                offset=offset,
            )
            offset += len(raw_rows)
            if use_keyset and pk_column:
                next_pk = dict_rows[-1].get(pk_column)
                if next_pk is None:
                    use_keyset = False
                else:
                    last_pk = next_pk
            if len(raw_rows) < batch_size:
                break

    async def fetch_all(
        self,
        conn: AbstractConnection,
        sql: str,
        params: list[Any] | None = None,
    ) -> list[dict[str, Any]]:
        mysql_conn = conn._conn  # type: ignore[attr-defined]
        normalized = sql.replace("?", "%s")
        async with mysql_conn.cursor() as cursor:
            await cursor.execute(normalized, params or [])
            names = [description[0] for description in cursor.description or []]
            rows = await cursor.fetchall()
        return [dict(zip(names, row, strict=False)) for row in rows]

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


def _connect_kwargs(target: ParsedURI) -> dict[str, Any]:
    """Translate a parsed target into asyncmy connection keyword arguments."""

    kwargs: dict[str, Any] = {
        "db": target.database,
        "charset": str(target.param("charset") or "utf8mb4"),
        "autocommit": True,
    }
    if target.username:
        kwargs["user"] = target.username
    if target.password:
        kwargs["password"] = target.password

    unix_socket = target.param("unix_socket")
    if unix_socket:
        kwargs["unix_socket"] = str(unix_socket)
    else:
        kwargs["host"] = target.host or "localhost"
        kwargs["port"] = target.port or 3306

    if target.param("connect_timeout") is not None:
        kwargs["connect_timeout"] = int(target.param("connect_timeout"))
    if target.param("auth_plugin"):
        kwargs["auth_plugin"] = str(target.param("auth_plugin"))

    ssl_options = {
        "ca": target.param("ssl_ca"),
        "cert": target.param("ssl_cert"),
        "key": target.param("ssl_key"),
    }
    ssl_options = {key: value for key, value in ssl_options.items() if value}
    if ssl_options:
        kwargs["ssl"] = ssl_options

    return kwargs


def _current_database(connection: AbstractConnection) -> str:
    database = getattr(connection, "database", None)
    if not database:
        raise DatabaseError("No MySQL database/schema selected")
    return str(database)

"""Abstract database interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from typing import Any

from vindex.models import ColumnInfo, RowBatch


class AbstractConnection(ABC):
    """A single database connection."""

    @abstractmethod
    async def close(self) -> None: ...

    @abstractmethod
    async def execute(self, sql: str, params: list[Any] | None = None) -> int:
        """Execute a write query (INSERT/UPDATE/DELETE) and return affected row count."""

    @abstractmethod
    async def fetch_one(
        self, sql: str, params: list[Any] | None = None
    ) -> dict[str, Any] | None:
        """Run a read query and return a single row as dictionary, or None."""


class AbstractDatabase(ABC):
    """Vendor-specific database implementation."""

    @abstractmethod
    async def connect(
        self, uri: str | None = None, config: Any = None
    ) -> AbstractConnection:
        """Connect using a URI, structured configuration, or both."""

    @abstractmethod
    async def list_tables(
        self, conn: AbstractConnection, schema: str | None
    ) -> list[str]: ...

    @abstractmethod
    async def get_columns(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> list[ColumnInfo]: ...

    @abstractmethod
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
    ) -> AsyncIterator[RowBatch]: ...

    @abstractmethod
    async def fetch_all(
        self,
        conn: AbstractConnection,
        sql: str,
        params: list[Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Run a read-only query and return rows as dictionaries."""

    @abstractmethod
    def quote_identifier(self, name: str) -> str:
        """Quote a SQL identifier for this vendor."""

    @abstractmethod
    async def estimate_row_count(
        self, conn: AbstractConnection, table: str, schema: str | None
    ) -> int: ...

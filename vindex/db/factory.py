"""Database factory: build a database implementation from a URI or config."""

from __future__ import annotations

from urllib.parse import urlparse

from vindex.db.base import AbstractDatabase
from vindex.db.sqlite import SQLiteDatabase
from vindex.exceptions import DatabaseError


def create_database(uri: str) -> AbstractDatabase:
    """Create a database implementation based on the URI scheme."""

    parsed = urlparse(uri)
    scheme = (parsed.scheme or "").lower()

    if scheme in ("sqlite", "sqlite+aiosqlite"):
        return SQLiteDatabase()
    if scheme in ("mysql", "mysql+asyncmy", "mysql+pymysql"):
        raise DatabaseError("MySQL support not yet implemented (asyncmy/PyMySQL)")
    if scheme in ("postgresql", "postgres", "postgresql+asyncpg"):
        raise DatabaseError("PostgreSQL support not yet implemented (asyncpg)")

    raise DatabaseError(f"Unsupported database scheme: {scheme!r}")

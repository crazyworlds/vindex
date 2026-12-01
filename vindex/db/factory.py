"""Database factory: build a database implementation from a URI."""

from __future__ import annotations

from urllib.parse import urlparse

from vindex.db.base import AbstractDatabase
from vindex.db.mysql import MySQLDatabase
from vindex.db.postgresql import PostgresDatabase
from vindex.db.sqlite import SQLiteDatabase
from vindex.exceptions import DatabaseError

_SQLITE = {"sqlite", "sqlite+aiosqlite"}
_MYSQL = {"mysql", "mysql+asyncmy", "mysql+pymysql"}
_POSTGRES = {"postgresql", "postgres", "postgresql+asyncpg"}


def create_database(uri: str) -> AbstractDatabase:
    """Create the database implementation matching the URI scheme.

    Raises:
        DatabaseError: if the scheme is not supported.
    """

    scheme = (urlparse(uri).scheme or "").lower()
    if scheme in _SQLITE:
        return SQLiteDatabase()
    if scheme in _MYSQL:
        return MySQLDatabase()
    if scheme in _POSTGRES:
        return PostgresDatabase()
    raise DatabaseError(f"Unsupported database scheme: {scheme!r}")

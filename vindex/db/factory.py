"""Database factory: build a database implementation from a URI and/or config."""

from __future__ import annotations

from typing import Any

from vindex.db.base import AbstractDatabase
from vindex.db.mysql import MySQLDatabase
from vindex.db.postgresql import PostgresDatabase
from vindex.db.sqlite import SQLiteDatabase
from vindex.db.uri import resolve_target
from vindex.exceptions import DatabaseError

_SQLITE = {"sqlite"}
_MYSQL = {"mysql"}
_POSTGRES = {"postgresql"}


def create_database(uri: str | None = None, config: Any = None) -> AbstractDatabase:
    """Create the database implementation for a URI and/or configuration.

    Raises:
        DatabaseError: if the target scheme is not supported.
    """

    try:
        target = resolve_target(uri, config)
    except ValueError as exc:
        raise DatabaseError(str(exc)) from exc

    scheme = target.driver_scheme
    if scheme in _SQLITE:
        return SQLiteDatabase()
    if scheme in _MYSQL:
        return MySQLDatabase()
    if scheme in _POSTGRES:
        return PostgresDatabase()
    raise DatabaseError(f"Unsupported database scheme: {scheme!r}")

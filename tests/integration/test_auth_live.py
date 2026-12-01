"""Optional live authentication tests for MySQL and PostgreSQL.

These run only when the corresponding environment variables are set::

    VINDEX_TEST_MYSQL="mysql://user:pass@127.0.0.1:3306/db" pytest
    VINDEX_TEST_POSTGRES="postgresql://user:pass@127.0.0.1:5432/db" pytest

They verify that structured (URI-less) authentication works end to end, which
is the configuration shape used with secrets from the environment.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from vindex.db.factory import create_database
from vindex.db.uri import parse_uri

MYSQL_DSN = os.environ.get("VINDEX_TEST_MYSQL")
POSTGRES_DSN = os.environ.get("VINDEX_TEST_POSTGRES")


def _structured(dsn: str) -> dict:
    target = parse_uri(dsn)
    return {
        "type": target.scheme,
        "host": target.host,
        "port": target.port,
        "username": target.username,
        "password": target.password,
        "database": target.database,
        "connect_timeout": 5,
    }


@pytest.mark.skipif(not MYSQL_DSN, reason="VINDEX_TEST_MYSQL not set")
def test_mysql_structured_auth():
    config = _structured(MYSQL_DSN)
    database = create_database(None, config)
    connection = asyncio.run(database.connect(None, config))
    try:
        tables = asyncio.run(database.list_tables(connection, None))
        assert isinstance(tables, list)
    finally:
        asyncio.run(connection.close())


@pytest.mark.skipif(not POSTGRES_DSN, reason="VINDEX_TEST_POSTGRES not set")
def test_postgres_structured_auth():
    config = _structured(POSTGRES_DSN)
    config["ssl_mode"] = "disable"
    database = create_database(None, config)
    connection = asyncio.run(database.connect(None, config))
    try:
        tables = asyncio.run(database.list_tables(connection, None))
        assert isinstance(tables, list)
    finally:
        asyncio.run(connection.close())

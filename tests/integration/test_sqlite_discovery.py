"""Integration test: SQLite table discovery and column introspection.

Skipped if aiosqlite is not installed.
"""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

import pytest

try:
    from vindex.db.factory import create_database
except ImportError:  # pragma: no cover - aiosqlite missing
    create_database = None


@pytest.mark.skipif(create_database is None, reason="aiosqlite not installed")
def test_sqlite_list_tables_and_columns():
    import asyncio

    with tempfile.TemporaryDirectory() as td:
        db_file = Path(td) / "test.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER)")
        conn.commit()
        conn.close()

        async def _run():
            database = create_database(f"sqlite:///{db_file}")
            c = await database.connect(f"sqlite:///{db_file}")
            try:
                tables = await database.list_tables(c, None)
                assert set(tables) == {"users", "orders"}
                cols = await database.get_columns(c, "users", None)
                col_names = {c.name for c in cols}
                assert col_names == {"id", "name"}
                pk_cols = [c for c in cols if c.is_primary_key]
                assert len(pk_cols) == 1
                assert pk_cols[0].name == "id"
            finally:
                await c.close()

        asyncio.run(_run())

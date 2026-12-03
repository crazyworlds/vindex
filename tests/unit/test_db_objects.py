"""Tests for schema-object scanning (triggers, views, UDFs)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from vindex.db.factory import create_database
from vindex.db.objects import collect_objects, scan_db_objects


@pytest.fixture()
def sqlite_db(tmp_path: Path) -> str:
    path = tmp_path / "objects.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    conn.execute(
        """
        CREATE TRIGGER t_ai AFTER INSERT ON t BEGIN
          SELECT load_extension('lib_mysqludf_sys.so');
        END
        """
    )
    conn.execute("CREATE VIEW v_union AS SELECT id FROM t UNION SELECT 1 FROM t")
    conn.execute("CREATE VIEW v_plain AS SELECT id FROM t")
    conn.commit()
    conn.close()
    return f"sqlite:///{path}"


@pytest.mark.asyncio
async def test_collects_triggers_and_views(sqlite_db: str) -> None:
    database = create_database(sqlite_db)
    conn = await database.connect(sqlite_db)
    try:
        objects = await collect_objects(database, conn, None)
    finally:
        await conn.close()
    kinds = {(obj["kind"], obj["name"]) for obj in objects}
    assert ("trigger", "t_ai") in kinds
    assert ("view", "v_union") in kinds


@pytest.mark.asyncio
async def test_flags_trigger_with_udf_and_view_with_union(sqlite_db: str) -> None:
    database = create_database(sqlite_db)
    conn = await database.connect(sqlite_db)
    try:
        matches = await scan_db_objects(database, conn, None)
    finally:
        await conn.close()
    by_object = {match.meta["object_name"]: match for match in matches}
    assert by_object["t_ai"].severity == "CRITICAL"
    assert by_object["v_union"].severity == "HIGH"
    # A view that only selects from one table is not reported.
    assert "v_plain" not in by_object


@pytest.mark.asyncio
async def test_trigger_body_snippet_is_bounded(sqlite_db: str) -> None:
    database = create_database(sqlite_db)
    conn = await database.connect(sqlite_db)
    try:
        matches = await scan_db_objects(database, conn, None)
    finally:
        await conn.close()
    for match in matches:
        for finding in match.matched_data["findings"]:
            assert len(finding["snippet"]) <= 200

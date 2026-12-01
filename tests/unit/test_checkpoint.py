"""Unit tests for the checkpoint store and manager."""

from __future__ import annotations

import tempfile
from pathlib import Path

from vindex.checkpoint.store import CheckpointStore
from vindex.checkpoint.manager import CheckpointManager


def test_save_and_load(tmp_path):
    db = tmp_path / "cp.db"
    store = CheckpointStore(str(db))

    store.save("scan-1", "users", None, {"id": 42}, 100, 100)
    row = store.load("scan-1", "users", None)
    assert row is not None
    assert row["last_pk"] == {"id": 42}
    assert row["last_offset"] == 100
    assert row["rows_processed"] == 100


def test_load_missing_returns_none(tmp_path):
    store = CheckpointStore(str(tmp_path / "cp.db"))
    assert store.load("scan-1", "users", None) is None


def test_list_scans(tmp_path):
    store = CheckpointStore(str(tmp_path / "cp.db"))
    store.save("scan-1", "users", None, None, 0, 10)
    store.save("scan-1", "orders", None, None, 0, 5)
    store.save("scan-2", "users", None, None, 0, 3)

    scans = store.list_scans()
    assert len(scans) == 3

    scans_1 = store.list_scans(scan_id="scan-1")
    assert len(scans_1) == 2


def test_manager_save_and_get(tmp_path):
    mgr = CheckpointManager(scan_id="s1")
    # override store path to temp
    mgr.store = CheckpointStore(str(tmp_path / "cp.db"))

    mgr.save("users", None, {"id": 1}, 10, 10)
    row = mgr.get("users", None)
    assert row is not None
    assert row["last_offset"] == 10


def test_manager_clear(tmp_path):
    mgr = CheckpointManager(scan_id="s1")
    mgr.store = CheckpointStore(str(tmp_path / "cp.db"))
    mgr.save("users", None, None, 0, 1)
    assert mgr.clear() == 1
    assert mgr.get("users", None) is None

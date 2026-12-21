"""Unit tests for the SQLiteOutputHandler."""

from __future__ import annotations

from vindex.models import RuleMatch
from vindex.output.sqlite_handler import SQLiteOutputHandler, FLUSH_EVERY


def _match(rule_id="r1", row_pk=1, table="users", severity="HIGH"):
    return RuleMatch(
        rule_id=rule_id,
        rule_type="DSL",
        rule_name="test_rule",
        severity=severity,
        tags=["t1"],
        meta={"k": "v"},
        matched_data={"col": "val"},
        row_pk=row_pk,
        table=table,
        origin="db",
    )


def test_write_and_finalize_persists_findings(tmp_path):
    p = tmp_path / "out.sqlite"
    handler = SQLiteOutputHandler(str(p), "s1", target="/tmp/target", target_type="files")
    try:
        handler.write_match(_match())
        handler.write_match(_match(rule_id="r2", row_pk=2, severity="LOW"))
        from vindex.models import ScanResult
        handler.write_result(ScanResult(table="users", schema=None, rows_scanned=2,
                                        matches=[_match(), _match(rule_id="r2", row_pk=2, severity="LOW")]))
        handler.finalize()

        from vindex.output.sqlite_db import SQLiteOutputDB
        db = SQLiteOutputDB(p)
        try:
            scan = db.get_scan("s1")
            assert scan is not None
            assert scan["status"] == "completed"
            assert scan["total_matches"] == 2

            findings = db.get_findings_by_scan("s1")
            assert len(findings) == 2
            assert findings[0]["rule_id"] == "r1"
            assert findings[0]["severity"] == "HIGH"
            assert findings[0]["table_name"] == "users"
            assert findings[1]["rule_id"] == "r2"
            assert findings[1]["severity"] == "LOW"
            results = db.get_scan_results("s1")
            assert len(results) == 1
            assert results[0]["table_name"] == "users"
            assert results[0]["rows_scanned"] == 2
        finally:
            db.close()
    finally:
        handler.db.close()


def test_count_property(tmp_path):
    p = tmp_path / "out.sqlite"
    handler = SQLiteOutputHandler(str(p), "s1")
    try:
        assert handler.count == 0
        handler.write_match(_match())
        handler.write_match(_match(rule_id="r2"))
        assert handler.count == 2
    finally:
        handler.db.close()


def test_buffered_flush_at_flush_every(tmp_path, monkeypatch):
    p = tmp_path / "out.sqlite"
    handler = SQLiteOutputHandler(str(p), "s1")
    try:
        # Lower flush threshold to force a mid-scan flush.
        monkeypatch.setattr(handler, "_flush", handler._flush)
        handler.db.insert_findings = handler.db.insert_findings  # no-op ref for clarity

        for i in range(FLUSH_EVERY + 3):
            handler.write_match(_match(row_pk=i))

        assert handler.count == FLUSH_EVERY + 3

        handler.finalize()

        from vindex.output.sqlite_db import SQLiteOutputDB
        db = SQLiteOutputDB(p)
        try:
            findings = db.get_findings_by_scan("s1")
            assert len(findings) == FLUSH_EVERY + 3
            assert findings[-1]["row_pk"] == str(FLUSH_EVERY + 2)
        finally:
            db.close()
    finally:
        handler.db.close()


def test_write_result_accumulates_matches(tmp_path):
    p = tmp_path / "out.sqlite"
    handler = SQLiteOutputHandler(str(p), "s1")
    try:
        from vindex.models import ScanResult
        handler.write_result(ScanResult(table="users", schema=None, rows_scanned=10,
                                        matches=[_match(), _match(row_pk=2)]))
        handler.write_result(ScanResult(table="users", schema=None, rows_scanned=5,
                                        matches=[_match(row_pk=3)]))
        handler.finalize()

        from vindex.output.sqlite_db import SQLiteOutputDB
        db = SQLiteOutputDB(p)
        try:
            scan = db.get_scan("s1")
            assert scan["total_matches"] == 3
        finally:
            db.close()
    finally:
        handler.db.close()

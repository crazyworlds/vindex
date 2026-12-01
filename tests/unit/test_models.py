"""Unit tests for core data models."""

from __future__ import annotations

from datetime import datetime

from vindex.models import ColumnInfo, RowBatch, RuleMatch, ScanResult, TableSpec


def test_column_info():
    c = ColumnInfo(
        name="id",
        type="INTEGER",
        generic_type="NUMERIC",
        is_nullable=False,
        is_primary_key=True,
    )
    assert c.name == "id"
    assert c.generic_type == "NUMERIC"
    assert c.is_primary_key is True


def test_row_batch():
    batch = RowBatch(
        rows=[{"id": 1, "name": "a"}, {"id": 2, "name": "b"}],
        table="users",
        schema="public",
        offset=0,
    )
    assert len(batch.rows) == 2
    assert batch.table == "users"
    assert batch.schema == "public"


def test_table_spec():
    spec = TableSpec(name="users", schema="public", row_count=100)
    assert spec.name == "users"
    assert spec.row_count == 100
    assert spec.columns == []


def test_rule_match():
    m = RuleMatch(
        rule_id="test:1",
        rule_type="DSL",
        rule_name="test rule",
        severity="HIGH",
        matched_data={"col": "val"},
        row_pk=42,
        table="users",
    )
    assert m.rule_id == "test:1"
    assert m.severity == "HIGH"
    assert isinstance(m.timestamp, datetime)


def test_scan_result():
    r = ScanResult(table="users", schema="public", rows_scanned=50)
    assert r.rows_scanned == 50
    assert r.matches == []
    assert r.errors == []

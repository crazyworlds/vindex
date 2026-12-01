"""Unit tests for the DSL rule engine."""

from __future__ import annotations

import pytest

from vindex.db.base import RowBatch
from vindex.exceptions import RuleError
from vindex.rules.dsl_engine import DslEngine


def _batch(rows):
    return RowBatch(rows=rows, table="users")


def test_compile_and_scan_eq():
    engine = DslEngine()
    rule = engine.compile(
        {"column": "status", "op": "eq", "value": "active", "severity": "HIGH"}
    )
    matches = asyncio_scan(engine, _batch([{"status": "active"}, {"status": "inactive"}]), rule)
    assert len(matches) == 1
    assert matches[0].severity == "HIGH"
    assert matches[0].matched_data == {"status": "active"}


def test_compile_and_scan_regex():
    engine = DslEngine()
    rule = engine.compile({"column": "email", "op": "regex", "value": r"@evil\.com$"})
    matches = asyncio_scan(
        engine,
        _batch([{"email": "a@evil.com"}, {"email": "b@good.com"}]),
        rule,
    )
    assert len(matches) == 1
    assert matches[0].matched_data == {"email": "a@evil.com"}


def test_compile_invalid_operator():
    engine = DslEngine()
    with pytest.raises(RuleError):
        engine.compile({"column": "x", "op": "bogus", "value": 1})


def test_missing_column():
    engine = DslEngine()
    rule = engine.compile({"column": "nonexistent", "op": "eq", "value": 1})
    matches = asyncio_scan(engine, _batch([{"id": 1}]), rule)
    assert matches == []


def asyncio_scan(engine, batch, rule):
    import asyncio

    return asyncio.run(engine.scan_batch(batch, rule))

"""YARA engine behaviour for database cells."""

from __future__ import annotations

import asyncio

import pytest

from vindex.models import RowBatch
from vindex.rules.yara_engine import YaraEngine


def _compiled(tmp_path, body: str):
    pytest.importorskip("yara")
    path = tmp_path / "rule.yar"
    path.write_text(body, encoding="utf-8")
    engine = YaraEngine()
    return engine, engine.compile(path)


def test_scan_batch_caches_repeated_content(tmp_path):
    engine, compiled = _compiled(
        tmp_path,
        'rule t { strings: $a = "webshell" condition: $a }',
    )

    calls: list[bytes] = []
    original = engine._match_content

    def counting(rule, data):
        calls.append(data)
        return original(rule, data)

    engine._match_content = counting  # type: ignore[method-assign]

    batch = RowBatch(
        rows=[{"body": "webshell"}, {"body": "webshell"}, {"body": "other"}],
        table="content",
        pk_values=[1, 2, 3],
    )
    matches = asyncio.run(engine.scan_batch(batch, compiled))

    # Identical bytes are matched once, but every affected row is reported.
    assert calls.count(b"webshell") == 1
    assert len(matches) == 2
    assert [match.row_pk for match in matches] == [1, 2]
    assert all(match.meta["column"] == "body" for match in matches)


def test_scan_batch_caches_non_matching_content(tmp_path):
    engine, compiled = _compiled(
        tmp_path,
        'rule t { strings: $a = "webshell" condition: $a }',
    )

    calls: list[bytes] = []
    original = engine._match_content

    def counting(rule, data):
        calls.append(data)
        return original(rule, data)

    engine._match_content = counting  # type: ignore[method-assign]

    batch = RowBatch(
        rows=[{"flag": "1"}, {"flag": "1"}, {"flag": "1"}],
        table="users",
    )
    matches = asyncio.run(engine.scan_batch(batch, compiled))

    assert calls == [b"1"]
    assert matches == []

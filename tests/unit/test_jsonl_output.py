"""Unit tests for the JSONL output handler."""

from __future__ import annotations

import json
from pathlib import Path

from vindex.models import RuleMatch
from vindex.output.jsonl import JSONLHandler


def test_write_and_finalize(tmp_path):
    p = tmp_path / "out.jsonl"
    handler = JSONLHandler(str(p))

    m = RuleMatch(
        rule_id="r1",
        rule_type="DSL",
        rule_name="test",
        severity="MEDIUM",
        matched_data={"col": "v"},
        row_pk=1,
        table="users",
    )
    handler.write_match(m)
    handler.finalize()

    lines = p.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["rule_id"] == "r1"
    assert data["severity"] == "MEDIUM"
    assert data["row_pk"] == 1


def test_count_property(tmp_path):
    handler = JSONLHandler(str(tmp_path / "out.jsonl"))
    assert handler.count == 0

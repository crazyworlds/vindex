"""Unit tests for the Python rule engine."""

from __future__ import annotations

import tempfile
from pathlib import Path

from vindex.db.base import RowBatch
from vindex.models import RuleMatch
from vindex.rules.python_engine import PythonEngine


def _write_rule(tmp_path: Path, code: str) -> Path:
    p = tmp_path / "rule.py"
    p.write_text(code, encoding="utf-8")
    return p


def test_python_rule_returns_true(tmp_path):
    p = _write_rule(tmp_path, "def rule(row):\n    return row.get('failed', 0) > 5\n")
    engine = PythonEngine()
    compiled = engine.compile(str(p))

    batch = RowBatch(rows=[{"failed": 10}, {"failed": 1}], table="logins")
    matches = __import__("asyncio").run(engine.scan_batch(batch, compiled))
    assert len(matches) == 1
    assert matches[0].rule_type == "PYTHON"


def test_python_rule_returns_rulematch(tmp_path):
    p = _write_rule(
        tmp_path,
        "from vindex.models import RuleMatch\n"
        "def rule(row):\n"
        "    if row.get('failed', 0) > 5:\n"
        "        return RuleMatch(\n"
        "            rule_id='custom:1', rule_type='PYTHON', rule_name='brute',\n"
        "            severity='CRITICAL', matched_data={'failed': row['failed']}\n"
        "        )\n"
        "    return False\n",
    )
    engine = PythonEngine()
    compiled = engine.compile(str(p))

    batch = RowBatch(rows=[{"failed": 100, "id": 7}], table="logins")
    matches = __import__("asyncio").run(engine.scan_batch(batch, compiled))
    assert len(matches) == 1
    assert matches[0].rule_id == "custom:1"
    assert matches[0].severity == "CRITICAL"
    assert matches[0].row_pk == 7

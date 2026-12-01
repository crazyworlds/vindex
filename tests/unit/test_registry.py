"""Unit tests for the rule registry and discovery."""

from __future__ import annotations

import tempfile
from pathlib import Path

from vindex.rules.registry import RuleRegistry, discover_rule_files


def test_registry_register_and_get():
    reg = RuleRegistry()
    reg.register("YARA", "rule-a")
    reg.register("YARA", "rule-b")
    reg.register("DSL", "rule-c")
    assert reg.get("YARA") == ["rule-a", "rule-b"]
    assert reg.get("DSL") == ["rule-c"]
    assert reg.get("SIGMA") == []
    assert set(reg.engines()) == {"YARA", "DSL"}


def test_discover_rule_files(tmp_path):
    yara_dir = tmp_path / "yara"
    yara_dir.mkdir()
    (yara_dir / "a.yar").write_text("rule a { condition: true }")
    (yara_dir / "b.yar").write_text("rule b { condition: false }")
    (yara_dir / "notes.txt").write_text("ignore")

    found = discover_rule_files([str(yara_dir)], (".yar", ".yara"))
    names = sorted(p.name for p in found)
    assert names == ["a.yar", "b.yar"]


def test_discover_missing_dir_is_empty():
    assert discover_rule_files(["/nonexistent/path"], (".yar",)) == []

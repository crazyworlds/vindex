"""Noise-rule pruning for the public YARA set."""

from __future__ import annotations

from pathlib import Path

from vindex.rules.yara_prune import drop_noise_rules

SOURCE = """
import "pe"

rule Big_Numbers1
{
    meta:
        description = "hex run"
    strings:
        $c0 = /[0-9a-fA-F]{32}/ fullword wide ascii
    condition:
        $c0
}

rule keep_me
{
    strings:
        $a = "eval("
    condition:
        $a
}

private rule possible_includes_base64_packed_functions
{
    strings:
        $a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    condition:
        $a
}
"""


def test_noise_rules_are_removed():
    pruned = drop_noise_rules(SOURCE)
    assert "Big_Numbers1" not in pruned
    assert "possible_includes_base64_packed_functions" not in pruned
    assert "keep_me" in pruned
    assert pruned.count("{") == pruned.count("}")


def test_rules_without_noise_are_unchanged():
    text = 'rule x {\n  condition:\n    true\n}\n'
    assert drop_noise_rules(text) == text


def test_open_brace_inside_regex_does_not_break_parsing():
    text = (
        "rule Big_Numbers0\n{\n"
        "    strings:\n"
        "        $c0 = /[0-9a-fA-F]{20}/ fullword ascii\n"
        "    condition:\n"
        "        $c0\n"
        "}\n"
        "rule keep {\n    condition: true\n}\n"
    )
    pruned = drop_noise_rules(text)
    assert "Big_Numbers0" not in pruned
    assert "keep {" in pruned


def test_pruned_sources_keep_their_original_path(tmp_path):
    """Reports and path-based policies must see the real rule location."""

    import pytest

    pytest.importorskip("yara")
    from vindex.rules.yara_engine import YaraEngine

    rule_file = tmp_path / "crypto" / "signatures.yar"
    rule_file.parent.mkdir()
    rule_file.write_text(
        "rule Big_Numbers9 { strings: $a = /[0-9a-f]{32}/ condition: $a }\n"
        'rule real_rule { strings: $a = "eval(" condition: $a }\n',
        encoding="utf-8",
    )
    engine = YaraEngine()
    compiled = engine.compile_many([rule_file])
    assert len(compiled) == 1
    hits = compiled[0].match(b'eval( 0123456789abcdef0123456789abcdef')
    assert hits, "the kept rule should still be compiled"
    reported = compiled[0].source_for(hits[0])
    assert Path(reported) == rule_file
    assert "/crypto/" in reported.replace("\\", "/")

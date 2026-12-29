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


def test_document_and_raw_shellcode_noise_rules_are_removed():
    source = """
rule multiple_filtering : PDF raw { condition: true }
rule suspicious_launch_action : PDF raw { condition: true }
rule rar_with_js { condition: true }
rule maldoc_indirect_function_call_3 : maldoc { condition: true }
rule maldoc_getEIP_method_1 : maldoc { condition: true }
rule header_evasion : PDF raw { condition: true }
rule invalid_xref_numbers : PDF raw { condition: true }
rule RockLoader { condition: true }
"""
    pruned = drop_noise_rules(source)
    for name in (
        "multiple_filtering",
        "suspicious_launch_action",
        "rar_with_js",
        "maldoc_indirect_function_call_3",
        "maldoc_getEIP_method_1",
        "invalid_xref_numbers",
    ):
        assert name not in pruned
    assert "header_evasion" in pruned
    assert "RockLoader" in pruned
    assert pruned.count("{") == pruned.count("}")


def test_cache_keys_follow_the_prune_list(tmp_path, monkeypatch):
    import types

    from vindex.rules import yara_engine, yara_x_engine

    rule = tmp_path / "rule.yar"
    rule.write_text('rule keep { condition: true }\n', encoding="utf-8")
    cache = tmp_path / "cache"
    fake_yara = types.SimpleNamespace(__version__="1")

    before_py = yara_engine._yara_cache_paths([str(rule)], cache, fake_yara)
    before_x = yara_x_engine._yara_x_cache_paths([str(rule)], cache)
    monkeypatch.setattr(yara_x_engine, "prune_fingerprint", lambda: "changed")
    monkeypatch.setattr(yara_engine, "prune_fingerprint", lambda: "changed")
    after_py = yara_engine._yara_cache_paths([str(rule)], cache, fake_yara)
    after_x = yara_x_engine._yara_x_cache_paths([str(rule)], cache)

    assert before_py != after_py
    assert before_x != after_x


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

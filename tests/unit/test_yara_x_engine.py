"""YARA-X engine and hybrid fallback behaviour."""

from __future__ import annotations

import asyncio

import pytest

from vindex.models import RowBatch

pytest.importorskip("yara")
pytest.importorskip("yara_x")

from vindex.config import VindexSettings  # noqa: E402
from vindex.exceptions import RuleError  # noqa: E402
from vindex.rules import create_yara_engine  # noqa: E402
from vindex.rules.yara_engine import YaraCompiledRule, YaraEngine  # noqa: E402
from vindex.rules.yara_hybrid import HybridYaraEngine  # noqa: E402
from vindex.rules.yara_x_engine import (  # noqa: E402
    YaraXCompiledRule,
    YaraXEngine,
)


def _write(tmp_path, name: str, body: str):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


# -- YARA-X engine ----------------------------------------------------------


def test_scan_batch_caches_repeated_content(tmp_path):
    path = _write(
        tmp_path, "rule.yar", 'rule t { strings: $a = "webshell" condition: $a }'
    )
    engine = YaraXEngine()
    compiled = engine.compile(path)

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

    assert calls.count(b"webshell") == 1
    assert len(matches) == 2
    assert [match.row_pk for match in matches] == [1, 2]
    assert all(match.rule_type == "YARA" for match in matches)
    assert all(match.meta["column"] == "body" for match in matches)


def test_compile_many_maps_namespace_back_to_source(tmp_path):
    first = _write(tmp_path, "first.yar", 'rule a { strings: $x = "aaaa" condition: $x }')
    second = _write(
        tmp_path, "second.yar", 'rule b { strings: $y = "bbbb" condition: $y }'
    )
    engine = YaraXEngine()
    compiled = engine.compile_many([first, second])

    assert len(compiled) == 1
    bundled = compiled[0]
    assert isinstance(bundled, YaraXCompiledRule)

    hits = bundled.match(b"aaaa and bbbb")
    sources = {bundled.source_for(hit) for hit in hits}
    assert sources == {str(first), str(second)}
    assert {hit.rule for hit in hits} == {"a", "b"}


def test_compiled_cache_roundtrip(tmp_path):
    path = _write(tmp_path, "rule.yar", 'rule t { strings: $a = "webshell" condition: $a }')
    cache_dir = tmp_path / "cache"
    engine = YaraXEngine()

    first = engine.compile_many([path], cache_dir=cache_dir)
    assert first and first[0].serialized is not None
    assert list(cache_dir.glob("yara_x_bundle_*.yarax"))

    second = engine.compile_many([path], cache_dir=cache_dir)
    assert len(second) == 1
    hits = second[0].match(b"a webshell")
    assert [hit.rule for hit in hits] == ["t"]


def test_hit_shim_exposes_yara_python_attributes(tmp_path):
    path = _write(tmp_path, "rule.yar", 'rule t : test { strings: $a = "x" condition: $a }')
    compiled = YaraXEngine().compile(path)

    hits = compiled.match(b"x")
    assert len(hits) == 1
    assert hits[0].rule == "t"
    assert hits[0].tags == ["test"]
    assert hits[0].strings == ["$a"]
    assert compiled.source_for(hits[0]) == str(path)


def test_hit_shim_lists_only_matched_patterns(tmp_path):
    path = _write(
        tmp_path,
        "rule.yar",
        'rule t { strings: $a = "alpha" $b = "beta" $c = "gamma" condition: any of them }',
    )
    compiled = YaraXEngine().compile(path)

    hits = compiled.match(b"alpha only")
    assert len(hits) == 1
    assert hits[0].rule == "t"
    assert hits[0].strings == ["$a"]


def test_zero_timeout_means_no_timeout(tmp_path):
    path = _write(tmp_path, "rule.yar", 'rule t { strings: $a = "x" condition: $a }')
    compiled = YaraXEngine().compile(path)

    # yara-x treats set_timeout(0) as "expire immediately"; the engine must not
    # forward a zero timeout as-is.
    hits = compiled.match(b"x", timeout=0)
    assert [hit.rule for hit in hits] == ["t"]


def test_incomplete_bundle_is_not_reused_from_cache(tmp_path):
    good = _write(tmp_path, "good.yar", 'rule good { strings: $a = "aaaa" condition: $a }')
    bad = _write(
        tmp_path, "bad.yar", 'rule bad { strings: $a = "ab" base64 condition: $a }'
    )
    cache_dir = tmp_path / "cache"
    engine = YaraXEngine()

    first: list[object] = []
    engine.compile_many([good, bad], on_error=lambda p, e: first.append(p), cache_dir=cache_dir)
    # The good-only bundle must not be cached under the full input key.
    second: list[object] = []
    compiled = engine.compile_many(
        [good, bad], on_error=lambda p, e: second.append(p), cache_dir=cache_dir
    )

    assert first == [str(bad)]
    assert second == [str(bad)]  # the rejected rule is still reported
    assert len(compiled) == 1


# -- hybrid engine ----------------------------------------------------------


def _hybrid() -> HybridYaraEngine:
    return HybridYaraEngine(YaraXEngine(), YaraEngine())


def test_hybrid_falls_back_for_rules_yara_x_rejects(tmp_path):
    modern = _write(
        tmp_path, "modern.yar", 'rule modern { strings: $a = "webshell" condition: $a }'
    )
    # A two-byte base64 pattern is valid in yara-python but rejected by
    # YARA-X, which requires at least three bytes.
    legacy = _write(
        tmp_path, "legacy.yar", 'rule legacy { strings: $a = "ab" base64 condition: $a }'
    )

    errors: list[object] = []
    engine = _hybrid()
    compiled = engine.compile_many([modern, legacy], on_error=lambda p, e: errors.append(p))

    assert errors == []  # fallback succeeded, nothing was skipped
    assert engine.fallback_files == 1
    kinds = {type(rule) for rule in compiled}
    assert YaraXCompiledRule in kinds
    assert YaraCompiledRule in kinds

    # Both compiled sets are scannable through the hybrid dispatcher.
    batch = RowBatch(rows=[{"body": "webshell"}], table="t", pk_values=[1])
    found = asyncio.run(engine.scan_batch(batch, compiled[0]))
    assert [match.rule_name for match in found] == ["modern"]


def test_hybrid_reports_files_both_engines_reject(tmp_path):
    broken = _write(tmp_path, "broken.yar", "rule broken { condition: }")
    engine = _hybrid()
    skipped: list[object] = []

    compiled = engine.compile_many([broken], on_error=lambda p, e: skipped.append(p))

    assert compiled == []
    assert skipped == [str(broken)]


def test_hybrid_cache_keeps_fallback_rules_on_later_runs(tmp_path):
    modern = _write(
        tmp_path, "modern.yar", 'rule modern { strings: $a = "webshell" condition: $a }'
    )
    legacy = _write(
        tmp_path, "legacy.yar", 'rule legacy { strings: $a = "ab" base64 condition: $a }'
    )
    cache_dir = tmp_path / "cache"
    engine = _hybrid()

    first = engine.compile_many([modern, legacy], cache_dir=cache_dir)
    assert engine.fallback_files == 1

    second = engine.compile_many([modern, legacy], cache_dir=cache_dir)
    assert engine.fallback_files == 1
    assert any(isinstance(rule, YaraCompiledRule) for rule in second)
    assert {type(rule) for rule in second} == {type(rule) for rule in first}


def test_hybrid_compile_single_rule_falls_back(tmp_path):
    legacy = _write(
        tmp_path, "legacy.yar", 'rule legacy { strings: $a = "ab" base64 condition: $a }'
    )
    engine = _hybrid()

    compiled = engine.compile(legacy)
    assert isinstance(compiled, YaraCompiledRule)


# -- factory ----------------------------------------------------------------


def test_factory_defaults_to_hybrid():
    settings = VindexSettings()
    assert settings.scan.yara_engine == "auto"
    assert isinstance(create_yara_engine(settings), HybridYaraEngine)


def test_factory_default_without_yara_x_uses_legacy(monkeypatch):
    settings = VindexSettings()
    monkeypatch.setattr("vindex.rules._yara_x_available", lambda: False)
    assert isinstance(create_yara_engine(settings), YaraEngine)


def test_factory_yara_x_requires_package(monkeypatch):
    settings = VindexSettings()
    settings.scan.yara_engine = "yara-x"
    monkeypatch.setattr("vindex.rules._yara_x_available", lambda: False)
    with pytest.raises(RuleError):
        create_yara_engine(settings)


def test_factory_rejects_unknown_engine():
    settings = VindexSettings()
    settings.scan.yara_engine = "nope"
    with pytest.raises(RuleError):
        create_yara_engine(settings)

def test_file_scanner_uses_yara_x_rules(tmp_path):
    """The files module consumes YARA-X hits through the same interface."""

    from vindex.core.file_scanner import FileScanner

    rule = _write(
        tmp_path, "rule.yar", 'rule ws { strings: $a = "eval($_POST" condition: $a }'
    )
    (tmp_path / "shell.php").write_text("<?php eval($_POST['x']); ?>", encoding="utf-8")

    settings = VindexSettings.model_validate(
        {
            "scan": {"modules": ["files"], "max_workers": 4, "yara_engine": "yara-x"},
            "files": {"paths": [str(tmp_path)]},
            "iocs": {"dirs": []},
        }
    )
    compiled = YaraXEngine().compile(rule)

    for _ in range(2):  # repeated scans catch scanner lifecycle/threading bugs
        scanner = FileScanner(settings, [compiled], None)
        try:
            result = asyncio.run(scanner.scan())
        finally:
            scanner.close()
        matches = [
            match
            for match in result.matches
            if match.rule_name == "ws" and match.meta.get("file", "").endswith("shell.php")
        ]
        assert result.errors == []
        assert len(matches) == 1
        assert matches[0].rule_type == "YARA"
        assert matches[0].meta["strings"] == ["$a"]
        # Reports normalise separators to "/" on every platform.
        assert matches[0].meta["source"] == rule.as_posix()

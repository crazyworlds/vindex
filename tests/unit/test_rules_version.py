"""Unit tests for the rule-set version fingerprint."""

from __future__ import annotations

from types import SimpleNamespace

from vindex.rules.version import compute_rules_version


def _ioc(value: str) -> SimpleNamespace:
    return SimpleNamespace(
        type="domain", value=value, severity="HIGH", tags=[], source="x", meta={}
    )


def test_rules_version_is_deterministic(tmp_path):
    rule = tmp_path / "r.yar"
    rule.write_text("rule a { condition: true }", encoding="utf-8")
    iocs = [_ioc("evil.com")]

    first = compute_rules_version([rule], config={"k": 1}, iocs=iocs)
    second = compute_rules_version([rule], config={"k": 1}, iocs=iocs)
    assert first == second
    assert len(first) == 64


def test_rules_version_changes_with_content_config_and_iocs(tmp_path):
    rule = tmp_path / "r.yar"
    rule.write_text("rule a { condition: true }", encoding="utf-8")
    ioc = _ioc("evil.com")

    base = compute_rules_version([rule], config={"k": 1}, iocs=[ioc])

    assert compute_rules_version([rule], config={"k": 2}, iocs=[ioc]) != base
    assert compute_rules_version([rule], config={"k": 1}, iocs=[]) != base

    rule.write_text("rule a { condition: false }", encoding="utf-8")
    assert compute_rules_version([rule], config={"k": 1}, iocs=[ioc]) != base


def test_rules_version_independent_of_input_order(tmp_path):
    r1 = tmp_path / "a.yar"
    r2 = tmp_path / "b.yar"
    r1.write_text("rule a { condition: true }", encoding="utf-8")
    r2.write_text("rule b { condition: true }", encoding="utf-8")
    ioc1 = _ioc("a.com")
    ioc2 = _ioc("b.com")

    assert compute_rules_version([r1, r2], config={}, iocs=[ioc1, ioc2]) == (
        compute_rules_version([r2, r1], config={}, iocs=[ioc2, ioc1])
    )

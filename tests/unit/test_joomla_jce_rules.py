"""Tests for the bundled Joomla/JCE example rules (CVE-2026-48907)."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

from vindex.db.base import RowBatch
from vindex.models import RuleMatch
from vindex.rules.sigma_engine import SigmaEngine

RULES_DIR = Path(__file__).resolve().parents[2] / "examples" / "rules" / "joomla"
PYTHON_RULE = RULES_DIR / "jce_profile_php_upload.py"
SIGMA_RULE = RULES_DIR / "jce_imported_profile.yml"


def _load_python_rule():
    spec = importlib.util.spec_from_file_location("jce_rule", PYTHON_RULE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.rule


def _row(profile_id: int, name: str, params: str) -> dict:
    return {"id": profile_id, "name": name, "params": params}


def test_clean_default_profile_is_ignored():
    rule = _load_python_rule()
    params = '{"browser":{"dir":"images","extensions":"jpg,png,gif","upload":1}}'
    assert rule(_row(1, "Default", params)) is None


def test_php_upload_profile_is_critical():
    rule = _load_python_rule()
    params = (
        '{"imgmanager":{"dir":"images","extensions":"jpg,php,phtml",'
        '"upload":"1","upload_validate":"0","upload_check_mime":"0"}}'
    )
    match = rule(_row(9, "jce_1780943715", params))
    assert isinstance(match, RuleMatch)
    assert match.severity == "CRITICAL"
    assert match.row_pk == 9
    assert match.matched_data["suspicious_name"] is True
    assert any("php" in finding for finding in match.matched_data["findings"])


def test_random_name_alone_is_not_enough():
    rule = _load_python_rule()
    params = '{"browser":{"extensions":"jpg,png","upload":1}}'
    assert rule(_row(5, "default_btsm", params)) is None


def test_php_without_upload_is_ignored():
    rule = _load_python_rule()
    params = '{"browser":{"extensions":"php","upload":0}}'
    assert rule(_row(6, "exploit", params)) is None


def test_php_mentioned_outside_extensions_is_ignored():
    rule = _load_python_rule()
    params = '{"browser":{"dir":"php-docs","extensions":"jpg","upload":1}}'
    assert rule(_row(7, "profile", params)) is None


def test_malformed_params_are_ignored():
    rule = _load_python_rule()
    assert rule(_row(8, "profile", "not json")) is None
    assert rule({"id": 8, "name": "profile"}) is None


def test_sigma_rule_flags_generated_names_only():
    engine = SigmaEngine()
    compiled = engine.compile(str(SIGMA_RULE))

    rows = [
        {"id": 1, "name": "Default"},
        {"id": 2, "name": "jce_1780943715"},
        {"id": 3, "name": "default_btsm"},
        {"id": 4, "name": "exploit"},
        {"id": 5, "name": "Blogger"},
    ]
    batch = RowBatch(rows=rows, table="wf_profiles")
    matches = asyncio.run(engine.scan_batch(batch, compiled))
    assert sorted(match.row_pk for match in matches) == [2, 3, 4]


def _load_version_rule():
    spec = importlib.util.spec_from_file_location(
        "jce_version_rule", RULES_DIR / "jce_vulnerable_version.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.rule


def _extension(version: str, element: str = "com_jce") -> dict:
    return {
        "extension_id": 10003,
        "name": "COM_JCE",
        "element": element,
        "manifest_cache": f'{{"name":"COM_JCE","version":"{version}"}}',
    }


def test_vulnerable_jce_version_is_flagged():
    rule = _load_version_rule()
    match = rule(_extension("2.9.61"))
    assert isinstance(match, RuleMatch)
    assert match.severity == "CRITICAL"
    assert match.matched_data["version"] == "2.9.61"


def test_fixed_jce_version_is_ignored():
    rule = _load_version_rule()
    assert rule(_extension("2.9.99.5")) is None
    assert rule(_extension("2.9.99.8")) is None
    assert rule(_extension("2.10.0")) is None


def test_version_rule_ignores_non_jce_rows():
    rule = _load_version_rule()
    assert rule(_extension("2.9.61", element="com_content")) is None
    assert rule({"extension_id": 1, "name": "Files", "element": "files_joomla"}) is None


def test_version_rule_ignores_missing_manifest():
    rule = _load_version_rule()
    assert rule({"extension_id": 1, "name": "COM_JCE", "element": "com_jce"}) is None

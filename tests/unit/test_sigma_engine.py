"""Unit tests for the Sigma rule engine (real detection semantics)."""

from __future__ import annotations

import asyncio

import pytest

from vindex.exceptions import RuleError
from vindex.models import RowBatch
from vindex.rules.sigma_engine import SigmaEngine


def _batch(rows):
    return RowBatch(rows=rows, table="events")


def _scan(engine, rule, rows):
    return asyncio.run(engine.scan_batch(_batch(rows), rule))


def test_contains_modifier():
    rule = SigmaEngine().compile(
        {
            "title": "contains test",
            "level": "high",
            "detection": {"selection": {"CommandLine|contains": "enc"}, "condition": "selection"},
        }
    )
    matches = asyncio.run(SigmaEngine().scan_batch(
        _batch([{"CommandLine": "powershell -enc AAA"}, {"CommandLine": "calc.exe"}]), rule
    ))
    assert len(matches) == 1
    assert matches[0].severity == "HIGH"


def test_startswith_and_endswith():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "path test",
            "detection": {
                "selection": {"Image|endswith": "\\cmd.exe", "User|startswith": "SYSTEM"},
                "condition": "selection",
            },
        }
    )
    rows = [
        {"Image": "C:\\Windows\\System32\\cmd.exe", "User": "SYSTEM"},
        {"Image": "C:\\Windows\\System32\\cmd.exe", "User": "alice"},
    ]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_list_values_are_or():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "list",
            "detection": {
                "selection": {"note|contains": ["beacon", "exfil"]},
                "condition": "selection",
            },
        }
    )
    rows = [{"note": "beacon observed"}, {"note": "exfil started"}, {"note": "nothing"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 2


def test_all_modifier_requires_every_value():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "all",
            "detection": {
                "selection": {"note|contains|all": ["alpha", "beta"]},
                "condition": "selection",
            },
        }
    )
    rows = [{"note": "alpha beta"}, {"note": "alpha only"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_condition_and_or_not():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "boolean",
            "detection": {
                "sel_a": {"x": "1"},
                "sel_b": {"y": "2"},
                "filter": {"trusted": "yes"},
                "condition": "(sel_a or sel_b) and not filter",
            },
        }
    )
    rows = [
        {"x": "1", "y": "0", "trusted": "no"},
        {"x": "0", "y": "2", "trusted": "no"},
        {"x": "1", "y": "0", "trusted": "yes"},
        {"x": "0", "y": "0", "trusted": "no"},
    ]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 2


def test_one_of_and_them():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "quantifiers",
            "detection": {
                "selection_a": {"a": "1"},
                "selection_b": {"b": "2"},
                "condition": "1 of selection*",
            },
        }
    )
    rows = [{"a": "1", "b": "0"}, {"a": "0", "b": "2"}, {"a": "0", "b": "0"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 2

    rule_them = engine.compile(
        {
            "title": "them",
            "detection": {
                "selection_a": {"a": "1"},
                "selection_b": {"b": "2"},
                "condition": "all of them",
            },
        }
    )
    rows = [{"a": "1", "b": "2"}, {"a": "1", "b": "0"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule_them))) == 1


def test_wildcard_without_modifier():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "wildcard",
            "detection": {"selection": {"Image": "*\\powershell.exe"}, "condition": "selection"},
        }
    )
    rows = [{"Image": "C:\\Windows\\powershell.exe"}, {"Image": "C:\\Windows\\notepad.exe"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_regex_modifier():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "regex",
            "detection": {"selection": {"Path|re": r".*\.php[0-9]?$"}, "condition": "selection"},
        }
    )
    rows = [{"Path": "/var/www/shell.php"}, {"Path": "/var/www/index.html"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_field_lookup_is_case_insensitive():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "case",
            "detection": {"selection": {"commandline|contains": "enc"}, "condition": "selection"},
        }
    )
    rows = [{"CommandLine": "powershell -enc AAA"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_unknown_selection_in_condition_raises():
    with pytest.raises(RuleError):
        SigmaEngine().compile(
            {
                "title": "broken",
                "detection": {"selection": {"a": "1"}, "condition": "missing"},
            }
        )


def test_mapping_overrides_are_applied():
    """sigma_mapping.overrides maps Sigma field names onto real columns."""

    from vindex.utils.mapping import SigmaFieldMapper

    mapper = SigmaFieldMapper(
        overrides={"EventID": "audit_event_id"}, auto_discover=False
    )
    engine = SigmaEngine(mapper=mapper)
    rule = engine.compile(
        {
            "title": "override",
            "detection": {"selection": {"EventID": 4624}, "condition": "selection"},
        }
    )
    rows = [{"audit_event_id": 4624}, {"audit_event_id": 1}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_rule_without_detection_raises():
    with pytest.raises(RuleError):
        SigmaEngine().compile({"title": "no detection"})


def test_compiled_rule_is_picklable_after_rebuild():
    """Predicates are lambdas: they are dropped on pickle and rebuilt on access."""

    import pickle

    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "pickle",
            "detection": {"selection": {"a|contains": "x"}, "condition": "selection"},
        }
    )
    restored = pickle.loads(pickle.dumps(rule))
    assert restored.predicate is not None
    assert len(asyncio.run(engine.scan_batch(_batch([{"a": "xyz"}]), restored))) == 1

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


def test_informational_level_normalized_to_info():
    rule = SigmaEngine().compile(
        {
            "title": "informational alias",
            "level": "informational",
            "detection": {"selection": {"x": "1"}, "condition": "selection"},
        }
    )
    assert rule.level == "INFO"
    matches = asyncio.run(SigmaEngine().scan_batch(_batch([{"x": "1"}]), rule))
    assert len(matches) == 1
    assert matches[0].severity == "INFO"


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


def test_keyword_selection_matches_any_field_case_insensitively():
    """Official rules use `keywords:` lists matched against the whole event."""

    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "keywords",
            "detection": {
                "keywords": ["monitor capture point", "set span"],
                "condition": "keywords",
            },
        }
    )
    rows = [
        {"a": "nothing"},
        {"b": "Set SPAN session 1"},
        {"c": None},
    ]
    matches = asyncio.run(engine.scan_batch(_batch(rows), rule))
    assert len(matches) == 1


def test_keyword_requires_word_boundary_for_alphanumeric_edges():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "keywords",
            "detection": {
                "keywords": ["rcp", "dir", "O:\\\\Windows\\\\"],
                "condition": "keywords",
            },
        }
    )
    rows = [
        {"line": "notice srcport=54322 action=accept"},
        {"line": "listing directory contents"},
        {"line": "ran rcp file.tar host:"},
        {"line": "checked O:\\\\Windows\\\\System32"},
    ]
    matches = asyncio.run(engine.scan_batch(_batch(rows), rule))
    assert [match.row_index for match in matches] == [2, 3]


def test_null_value_matches_missing_field():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "null",
            "detection": {
                "selection": {"cs-referer": None},
                "condition": "selection",
            },
        }
    )
    rows = [
        {"cs-referer": "-"},
        {"cs-referer": None},
        {},
    ]
    matches = asyncio.run(engine.scan_batch(_batch(rows), rule))
    assert len(matches) == 2


def test_exists_modifier():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "exists",
            "detection": {
                "present": {"user_agent|exists": True},
                "condition": "present",
            },
        }
    )
    rows = [{"user_agent": "curl"}, {}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_comparisons_are_case_insensitive_by_default():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "case",
            "detection": {
                "selection": {"Image|endswith": "\\CMD.EXE"},
                "condition": "selection",
            },
        }
    )
    rows = [{"Image": "C:\\Windows\\System32\\cmd.exe"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_cased_modifier_keeps_case_sensitivity():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "cased",
            "detection": {
                "selection": {"Image|endswith|cased": "\\CMD.EXE"},
                "condition": "selection",
            },
        }
    )
    rows = [
        {"Image": "C:\\Windows\\System32\\cmd.exe"},
        {"Image": "C:\\Windows\\System32\\CMD.EXE"},
    ]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_windash_matches_slash_variants():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "windash",
            "detection": {
                "selection": {"CommandLine|contains|windash": " -d "},
                "condition": "selection",
            },
        }
    )
    rows = [
        {"CommandLine": "tool -d payload"},
        {"CommandLine": "tool /d payload"},
        {"CommandLine": "tool -e payload"},
    ]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 2


def test_cidr_modifier():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "cidr",
            "detection": {"selection": {"ip|cidr": "10.0.0.0/8"}, "condition": "selection"},
        }
    )
    rows = [{"ip": "10.1.2.3"}, {"ip": "192.168.0.1"}, {"ip": "not-an-ip"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_fieldref_compares_two_fields():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "fieldref",
            "detection": {"selection": {"a|fieldref": "b"}, "condition": "selection"},
        }
    )
    rows = [{"a": "x", "b": "x"}, {"a": "x", "b": "y"}, {"a": "x"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_base64offset_matches_shifted_encoding():
    import base64

    payload = "cmd.exe /c whoami"
    encoded = base64.b64encode(b"\x00" + payload.encode()).decode()
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "base64offset",
            "detection": {
                "selection": {"blob|base64offset|contains": payload},
                "condition": "selection",
            },
        }
    )
    rows = [{"blob": "junk" + encoded}, {"blob": "nothing"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), rule))) == 1


def test_regex_is_case_sensitive_unless_i_modifier():
    engine = SigmaEngine()
    lower = engine.compile(
        {"title": "re", "detection": {"s": {"p|re": "cmd"}, "condition": "s"}}
    )
    insensitive = engine.compile(
        {"title": "re i", "detection": {"s": {"p|re|i": "cmd"}, "condition": "s"}}
    )
    rows = [{"p": "CMD"}, {"p": "cmd"}]
    assert len(asyncio.run(engine.scan_batch(_batch(rows), lower))) == 1
    assert len(asyncio.run(engine.scan_batch(_batch(rows), insensitive))) == 2


def test_unknown_modifier_is_rejected():
    with pytest.raises(RuleError):
        SigmaEngine().compile(
            {"title": "x", "detection": {"s": {"a|bogus": 1}, "condition": "s"}}
        )


def test_missing_field_does_not_match_empty_literal():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "empty user agent",
            "detection": {"selection": {"c-useragent": ""}, "condition": "selection"},
        }
    )
    assert asyncio.run(engine.scan_batch(_batch([{}]), rule)) == []
    assert len(asyncio.run(engine.scan_batch(_batch([{"c-useragent": ""}]), rule))) == 1


def test_missing_field_does_not_match_contains_empty():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "empty contains",
            "detection": {"selection": {"CommandLine|contains": ""}, "condition": "selection"},
        }
    )
    assert asyncio.run(engine.scan_batch(_batch([{}]), rule)) == []
    assert len(asyncio.run(engine.scan_batch(_batch([{"CommandLine": "x"}]), rule))) == 1


def test_exists_false_still_matches_absent_field():
    engine = SigmaEngine()
    rule = engine.compile(
        {
            "title": "absent",
            "detection": {"selection": {"Image|exists": False}, "condition": "selection"},
        }
    )
    assert len(asyncio.run(engine.scan_batch(_batch([{}]), rule))) == 1
    assert asyncio.run(engine.scan_batch(_batch([{"Image": "x"}]), rule)) == []


def test_gate_metadata_for_field_rule():
    rule = SigmaEngine().compile(
        {
            "title": "field",
            "detection": {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"},
        }
    )
    assert rule.gate_enabled
    assert rule.gate_fields == frozenset({"Image"})


def test_gate_metadata_disabled_for_keyword_rule():
    rule = SigmaEngine().compile(
        {
            "title": "keyword",
            "detection": {"keywords": ["evil"], "condition": "keywords"},
        }
    )
    assert not rule.gate_enabled


def test_gate_metadata_disabled_for_negation_only_rule():
    rule = SigmaEngine().compile(
        {
            "title": "not selection",
            "detection": {"selection": {"Image": "x"}, "condition": "not selection"},
        }
    )
    assert not rule.gate_enabled

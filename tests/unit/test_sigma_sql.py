"""Unit tests for Sigma -> SQL push-down translation."""

from __future__ import annotations

import pytest

from vindex.rules.sigma_engine import SigmaEngine


def _quote(name: str) -> str:
    return '"' + name + '"'


def _to_sql(detection, columns=None, mapper=None):
    engine = SigmaEngine(mapper=mapper)
    return engine.to_sql(detection, columns or ["note", "email", "EventID"], _quote)


def test_contains_becomes_like():
    sql, params = _to_sql(
        {"selection": {"note|contains": "evil"}, "condition": "selection"}
    )
    assert sql == '"note" LIKE ? ESCAPE \'!\''
    assert params == ["%evil%"]


def test_startswith_and_endswith():
    sql, params = _to_sql(
        {
            "selection": {"email|startswith": "bob", "note|endswith": ".com"},
            "condition": "selection",
        }
    )
    assert "LIKE" in sql
    assert params == ["bob%", "%.com"]


def test_equality_with_numeric_literal():
    sql, params = _to_sql(
        {"selection": {"EventID": 4624}, "condition": "selection"}
    )
    assert sql == '"EventID" = ?'
    assert params == [4624]


def test_list_values_are_or_ed():
    sql, params = _to_sql(
        {"selection": {"note|contains": ["beacon", "exfil"]}, "condition": "selection"}
    )
    assert '"note" LIKE ?' in sql
    assert sql.count(" OR ") == 1
    assert params == ["%beacon%", "%exfil%"]


def test_all_modifier_is_and_ed():
    sql, params = _to_sql(
        {
            "selection": {"note|contains|all": ["alpha", "beta"]},
            "condition": "selection",
        }
    )
    assert " AND " in sql
    assert params == ["%alpha%", "%beta%"]


def test_wildcards_become_like():
    sql, params = _to_sql(
        {"selection": {"note": "*evil?"}, "condition": "selection"}
    )
    assert "LIKE" in sql
    assert params == ["%evil_"]


def test_like_metacharacters_are_escaped():
    sql, params = _to_sql(
        {"selection": {"note|contains": "100%_done"}, "condition": "selection"}
    )
    assert params == ["%100!%!_done%"]


def test_condition_referencing_unknown_selection_is_not_translatable():
    result = _to_sql(
        {
            "sel_a": {"note|contains": "a"},
            "condition": "sel_a and missing",
        }
    )
    assert result is None


def test_nested_boolean_condition():
    sql, params = _to_sql(
        {
            "sel_a": {"note|contains": "a"},
            "sel_b": {"note|contains": "b"},
            "filter": {"email|endswith": "@good.com"},
            "condition": "(sel_a or sel_b) and not filter",
        }
    )
    assert sql == (
        '(("note" LIKE ? ESCAPE \'!\' OR "note" LIKE ? ESCAPE \'!\') '
        'AND (NOT ("email" LIKE ? ESCAPE \'!\')))'
    )
    assert params == ["%a%", "%b%", "%@good.com"]


def test_quantifier_condition():
    sql, params = _to_sql(
        {
            "selection_a": {"note|contains": "a"},
            "selection_b": {"note|contains": "b"},
            "condition": "1 of selection*",
        }
    )
    assert " OR " in sql
    assert params == ["%a%", "%b%"]


def test_regex_is_not_translatable():
    assert _to_sql({"selection": {"note|re": ".*"}, "condition": "selection"}) is None


def test_unknown_column_is_not_translatable():
    assert (
        _to_sql({"selection": {"missing|contains": "x"}, "condition": "selection"}) is None
    )


def test_field_mapping_overrides():
    from vindex.utils.mapping import SigmaFieldMapper

    mapper = SigmaFieldMapper(overrides={"EventID": "audit_event_id"}, auto_discover=False)
    sql, params = _to_sql(
        {"selection": {"EventID": 4624}, "condition": "selection"},
        columns=["audit_event_id"],
        mapper=mapper,
    )
    assert sql == '"audit_event_id" = ?'
    assert params == [4624]


def test_base64_modifier_is_translated():
    sql, params = _to_sql(
        {"selection": {"note|base64": "abc"}, "condition": "selection"}
    )
    assert sql == '"note" = ?'
    assert params == ["YWJj"]


def test_mysql_quoting_is_used():
    engine = SigmaEngine()
    sql, params = engine.to_sql(
        {"selection": {"note|contains": "x"}, "condition": "selection"},
        ["note"],
        lambda name: f"`{name}`",
    )
    assert sql == "`note` LIKE ? ESCAPE '!'"
    assert params == ["%x%"]


def test_all_modifier_without_values_is_none():
    assert _to_sql({"selection": {"note|contains|all": []}, "condition": "selection"}) is None


@pytest.mark.parametrize("value", ["1", "1.5"])
def test_numeric_strings_are_scalars(value):
    sql, params = _to_sql({"selection": {"EventID": value}, "condition": "selection"})
    assert isinstance(params[0], (int, float))

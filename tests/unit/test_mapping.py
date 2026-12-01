"""Unit tests for Sigma field mapper."""

from __future__ import annotations

from vindex.utils.mapping import SigmaFieldMapper


def test_auto_discover_direct_match():
    mapper = SigmaFieldMapper(auto_discover=True, overrides={})
    columns = ["event_id", "image_path", "cmdline"]
    assert mapper.map_field("event_id", columns) == "event_id"
    assert mapper.map_field("image_path", columns) == "image_path"


def test_auto_discover_dotted_segment():
    mapper = SigmaFieldMapper(auto_discover=True, overrides={})
    columns = ["audit_logs.event_id", "processes.image_path"]
    assert mapper.map_field("event_id", columns) == "audit_logs.event_id"
    assert mapper.map_field("image_path", columns) == "processes.image_path"


def test_override_takes_precedence():
    mapper = SigmaFieldMapper(
        auto_discover=True, overrides={"EventID": "custom_events.eid"}
    )
    columns = ["event_id", "custom_events.eid"]
    assert mapper.map_field("EventID", columns) == "custom_events.eid"


def test_unmapped_returns_none():
    mapper = SigmaFieldMapper(auto_discover=True, overrides={})
    assert mapper.map_field("nonexistent", ["a", "b"]) is None


def test_map_row_renames_keys():
    mapper = SigmaFieldMapper(
        auto_discover=False, overrides={"EventID": "logs.event_id"}
    )
    row = {"logs.event_id": 123, "other": "x"}
    mapped = mapper.map_row(row, ["logs.event_id", "other"])
    assert mapped["EventID"] == 123
    assert mapped["other"] == "x"

"""Generic aggregation of repeated log/EVTX findings."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from vindex.config import VindexSettings
from vindex.core.aggregate import aggregate_repeated_findings
from vindex.models import RuleMatch


def _evtx_match(
    *,
    record: int,
    timestamp: datetime,
    fields: dict | None = None,
    rule: str = "Test Rule",
    rule_id: str = "sigma:test",
    origin: str = "evtx",
    meta: dict | None = None,
) -> RuleMatch:
    fields = fields or {}
    return RuleMatch(
        rule_id=rule_id,
        rule_type="SIGMA_MEMORY",
        rule_name=rule,
        severity="MEDIUM",
        origin=origin,
        timestamp=timestamp,
        row_pk=record,
        table="/evidence/Security.evtx",
        meta={
            "module": origin,
            "file": "/evidence/Security.evtx",
            "record_number": record,
            "event_id": "4625",
            "channel": "Security",
            "event_time": timestamp.isoformat(),
            **(meta or {}),
        },
        matched_data={
            "file": "/evidence/Security.evtx",
            "record_number": record,
            "channel": "Security",
            "event_id": "4625",
            "event_time": timestamp.isoformat(),
            "fields": fields,
        },
    )


def test_repeated_findings_are_collapsed():
    start = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    matches = [
        _evtx_match(
            record=index,
            timestamp=start + timedelta(seconds=index),
            fields={"Computer": "HOST1", "IpAddress": "203.0.113.10", "TargetUserName": "admin"},
        )
        for index in range(6)
    ]
    result = aggregate_repeated_findings(matches, threshold=5)
    assert len(result) == 1
    aggregated = result[0]
    assert aggregated.meta["aggregated"] is True
    assert aggregated.meta["occurrences"] == 6
    assert aggregated.meta["first_seen"] == start.isoformat()
    assert aggregated.meta["last_seen"] == (start + timedelta(seconds=5)).isoformat()
    assert aggregated.meta["aggregation_key"]["subject_field"] == "ipaddress"
    assert aggregated.meta["aggregation_key"]["subject"] == "203.0.113.10"
    assert len(aggregated.meta["sample_locations"]) == 6
    assert aggregated.matched_data["occurrences"] == 6
    assert aggregated.matched_data["fields"]["TargetUserName"] == "admin"


def test_below_threshold_stays_individual():
    start = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    matches = [
        _evtx_match(
            record=index,
            timestamp=start + timedelta(seconds=index),
            fields={"Computer": "HOST1", "IpAddress": "203.0.113.10"},
        )
        for index in range(4)
    ]
    result = aggregate_repeated_findings(matches, threshold=5)
    assert result == matches


def test_different_host_or_subject_are_separate_groups():
    start = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    matches = [
        _evtx_match(
            record=index,
            timestamp=start + timedelta(seconds=index),
            fields={"Computer": host, "SubjectUserName": user},
        )
        for index, (host, user) in enumerate(
            [
                ("HOST1", "ADSync"),
                ("HOST1", "ADSync"),
                ("HOST1", "ADSync"),
                ("HOST1", "ADSync"),
                ("HOST1", "ADSync"),
                ("HOST2", "ADSync"),
                ("HOST2", "ADSync"),
                ("HOST2", "ADSync"),
                ("HOST2", "ADSync"),
                ("HOST2", "ADSync"),
            ]
        )
    ]
    result = aggregate_repeated_findings(matches, threshold=5)
    assert len(result) == 2
    assert {item.meta["aggregation_key"]["host"] for item in result} == {
        "computer:HOST1",
        "computer:HOST2",
    }
    assert {item.meta["aggregation_key"]["subject_field"] for item in result} == {"subjectusername"}


def test_process_subject_and_non_stream_origins():
    start = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    matches = [
        _evtx_match(
            record=index,
            timestamp=start,
            fields={"Computer": "HOST1", "Image": "C:\\Windows\\System32\\smss.exe"},
        )
        for index in range(5)
    ]
    db_match = RuleMatch(
        rule_id="python:test",
        rule_type="PYTHON",
        rule_name="DB rule",
        severity="LOW",
        origin="db",
    )
    result = aggregate_repeated_findings([db_match, *matches], threshold=5)
    assert result[0] is db_match
    assert len(result) == 2
    assert result[1].meta["aggregation_key"]["subject_field"] == "image"


def test_scanner_postprocess_applies_suppression_then_aggregation():
    from vindex.core.scanner import Scanner

    settings = VindexSettings.model_validate(
        {
            "scan": {"aggregate_repeats": True, "aggregate_repeat_threshold": 5},
            "suppress": [
                {"rule": "Noise Rule", "origin": "evtx"}
            ],
        }
    )
    scanner = Scanner(settings, use_cache=False)
    start = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    matches = [
        _evtx_match(
            record=index,
            timestamp=start,
            fields={"Computer": "HOST1", "IpAddress": "203.0.113.10"},
        )
        for index in range(5)
    ]
    matches.append(
        _evtx_match(
            record=99,
            timestamp=start,
            fields={"Computer": "HOST1", "IpAddress": "203.0.113.10"},
            rule="Noise Rule",
            rule_id="sigma:noise",
        )
    )
    processed = scanner._postprocess_stream_matches(matches)
    assert len(processed) == 1
    assert processed[0].meta["occurrences"] == 5

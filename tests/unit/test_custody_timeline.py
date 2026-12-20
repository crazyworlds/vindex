"""Chain of custody, time window, DFIR timeline and external event reconciliation."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vindex.config import VindexSettings
from vindex.core import timeline as tl
from vindex.core.custody import EvidenceManifest, hash_file
from vindex.core.evtx_scanner import EvtxScanner
from vindex.core.external_events import (
    read_external_events,
    reconcile,
    timeline_rows,
    to_findings,
)
from vindex.core.timewindow import in_window, parse_bound
from vindex.exceptions import VindexError
from vindex.rules.sigma_engine import SigmaEngine

T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

SYSTEM_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
  <Provider Name="Microsoft-Windows-Security-Auditing"></Provider>
  <EventID>4688</EventID>
  <TimeCreated SystemTime="2026-12-01 10:00:00.000000+00:00"></TimeCreated>
  <EventRecordID>{rid}</EventRecordID>
  <Channel>Security</Channel>
  <Computer>HOST.corp.example</Computer>
</System>
<EventData>
  <Data Name="SubjectUserName">alice</Data>
  <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
  <Data Name="CommandLine">cmd /c whoami</Data>
</EventData>
</Event>"""


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _row(rid: int, event_id: str, when: datetime, host: str = "host", channel: str = "security"):
    return tl.build_row(
        event_time=when,
        host=host,
        channel=channel,
        event_id=event_id,
        record_id=rid,
        origin="evtx",
        summary="x",
    )


# --- hashing and manifest ---------------------------------------------------


def test_hash_file_matches_hashlib(tmp_path):
    path = tmp_path / "blob.bin"
    data = b"chain of custody" * 100_000
    path.write_bytes(data)
    assert hash_file(path) == hashlib.sha256(data).hexdigest()
    assert hash_file(tmp_path / "missing") is None


def test_manifest_write_records_statuses_and_artifact_digests(tmp_path):
    source = _write(tmp_path / "in" / "a.evtx", "ElfFile")
    copy = _write(tmp_path / "in" / "b.evtx", "ElfFile")
    other = _write(tmp_path / "in" / "c.png", "png")
    manifest = EvidenceManifest()
    manifest.add_file(source, module="evtx")
    manifest.add_file(copy, module="evtx", status="duplicate", duplicate_of=source)
    manifest.add_file(other, module="evtx", status="skipped", detail="not an EVTX file")
    artifact = _write(tmp_path / "out" / "report.csv", "x,y\n1,2\n")

    paths = manifest.write(
        tmp_path / "out",
        "20261201_100000",
        run={"run_id": "20261201_100000"},
        artifacts=[artifact],
    )

    with paths["manifest"].open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["status"] for row in rows] == ["scanned", "duplicate", "skipped"]
    assert rows[1]["duplicate_of"] == str(source)
    assert rows[0]["sha256"] == hash_file(source)

    record = json.loads(paths["record"].read_text(encoding="utf-8"))
    assert record["counts"] == {"scanned": 1, "duplicate": 1, "skipped": 1}
    assert record["manifest"]["sha256"] == hash_file(paths["manifest"])
    assert record["artifacts"][0]["sha256"] == hash_file(artifact)
    assert record["tool"] == "vindex" and record["version"]
    assert "password" not in paths["record"].read_text(encoding="utf-8").lower()


# --- time window -------------------------------------------------------------


def test_parse_bound_reads_naive_as_utc_and_rejects_garbage():
    assert parse_bound("2026-12-01", "since") == datetime(2026, 12, 1, tzinfo=UTC)
    assert parse_bound("2026-12-01T11:00:00+01:00", "since") == datetime(
        2026, 12, 1, 10, 0, tzinfo=UTC
    )
    assert parse_bound(None, "since") is None
    with pytest.raises(VindexError, match="Invalid since"):
        parse_bound("ieri", "since")


def test_in_window_keeps_untimed_events_and_respects_bounds():
    since = parse_bound("2026-12-01", "since")
    until = parse_bound("2026-12-02", "until")
    assert in_window(None, since, until)
    assert in_window(T0, None, None)
    assert in_window(T0, since, until)
    assert not in_window(datetime(2026, 11, 30, tzinfo=UTC), since, until)
    assert not in_window(datetime(2026, 12, 3, tzinfo=UTC), since, until)


# --- timeline ----------------------------------------------------------------


def test_format_time_is_fixed_width_utc_and_sortable():
    assert tl.format_time(T0) == "2026-12-01T10:00:00.000000Z"
    later = T0 + timedelta(microseconds=5)
    assert tl.format_time(later) > tl.format_time(T0)
    assert tl.format_time(None) == ""


def test_merge_shards_sorts_across_many_shards_and_filters_findings(tmp_path):
    shard_dir = tmp_path / "shards"
    shard_dir.mkdir()
    shards = []
    expected = []
    for index in range(300):  # more than the merge fan-in, so groups are merged twice
        when = T0 + timedelta(seconds=(300 - index) * 7 % 300)
        row = _row(index, "4688", when)
        if index % 10 == 0:
            row["sigma"] = "rule"
        shards.append(tl.write_shard([row], shard_dir))
        expected.append((tl.format_time(when), bool(row["sigma"])))

    out = tmp_path / "timeline.csv"
    count = tl.merge_shards(shards, out)
    assert count == 300
    with out.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    stamps = [row["datetime"] for row in rows]
    assert stamps == sorted(stamps)
    assert rows[0]["timestamp_desc"] == tl.TIMESTAMP_DESC

    filtered = tmp_path / "findings.csv"
    assert tl.merge_shards(shards, filtered, only_findings=True) == 30
    assert all(row["sigma"] for row in csv.DictReader(filtered.open(encoding="utf-8")))


# --- external events ---------------------------------------------------------


WAZUH_HEADER = (
    "_index,_id,_source.data.win.system.computer,_source.data.win.system.channel,"
    "_source.data.win.system.eventID,_source.data.win.system.eventRecordID,"
    "_source.data.win.system.systemTime,_source.data.win.system.message\n"
)


def test_read_wazuh_export_and_normalize_hosts_and_channels(tmp_path):
    path = _write(
        tmp_path / "wazuh.csv",
        WAZUH_HEADER
        + "1,x,HOST.corp.it,Security,4688,42,2026-12-01T10:00:00.000Z,cmd\n"
        + "2,x,HOST.corp.it,Security,4624,,2026-12-01T10:05:00.000Z,logon\n"
        + "3,x,HOST.corp.it,Security,,9,2026-12-01T10:06:00.000Z,no id skipped\n",
    )
    fmt, events = read_external_events(path)
    assert fmt == "wazuh"
    assert len(events) == 2
    assert events[0].host == "host" and events[0].channel == "security"
    assert events[0].record_id == 42 and events[1].record_id is None


def test_read_hayabusa_style_timeline_with_offset_and_abbreviated_channel(tmp_path):
    path = _write(
        tmp_path / "timeline.csv",
        '"Timestamp","RuleTitle","Level","Computer","Channel","EventID","RecordID"\n'
        '"2025-04-10 10:47:05.308 +02:00","Suspicious cmd","high",'
        '"APPSRV.corp.example","Sec",4688,"2174"\n',
    )
    fmt, events = read_external_events(path)
    assert fmt == "hayabusa"
    event = events[0]
    assert event.time == datetime(2025, 4, 10, 8, 47, 5, 308000, tzinfo=UTC)
    assert event.channel == "security" and event.host == "appsrv"
    assert event.title == "Suspicious cmd"


def test_read_rejects_files_that_are_not_event_exports(tmp_path):
    path = _write(tmp_path / "other.csv", "a,b\n1,2\n")
    with pytest.raises(VindexError, match="not a recognized event export"):
        read_external_events(path)


def _evtx_row(rid, event_id, when, host="host", channel="security"):
    return _row(rid, event_id, when, host=host, channel=channel)


def test_reconcile_covered_conflict_missing_and_time_fallback(tmp_path):
    path = _write(
        tmp_path / "ext.csv",
        WAZUH_HEADER
        + "1,x,host,Security,4688,1,2026-12-01T10:00:00.400Z,covered\n"
        + "2,x,host,Security,4624,2,2026-12-01T10:00:05Z,conflict on event id\n"
        + "3,x,host,Security,4688,3,2026-12-01T10:30:00Z,missing record\n"
        + "4,x,host,Security,4688,,2026-12-01T10:00:00Z,time-only covered\n",
    )
    _, events = read_external_events(path)
    evtx_rows = [
        _evtx_row(1, "4688", T0),
        _evtx_row(2, "4625", T0 + timedelta(seconds=5)),  # record 2 is 4625 here, 4624 in export
        _evtx_row(9, "4688", T0),
    ]
    outcome = reconcile(events, evtx_rows)
    assert outcome.covered == 2  # record 1 (within 1 s) and the time-only event
    assert [event.record_id for event, _ in outcome.conflicts] == [2]
    assert [event.record_id for event in outcome.missing] == [3]

    findings = to_findings(str(path), outcome)
    names = sorted(f.rule_type for f in findings)
    assert names == ["CORRELATION", "EXTERNAL"]
    missing = next(f for f in findings if f.rule_type == "EXTERNAL")
    assert missing.meta["count"] == 1 and missing.meta["sample_record_ids"] == [3]

    rows = timeline_rows(outcome, str(path), "wazuh")
    assert {row["origin"] for row in rows} == {"external:wazuh"}
    assert len(rows) == 2  # missing + conflict; covered events are not repeated


def test_reconcile_applies_time_window_before_matching(tmp_path):
    path = _write(
        tmp_path / "ext.csv",
        WAZUH_HEADER + "1,x,host,Security,4688,1,2025-01-01T00:00:00Z,old\n",
    )
    _, events = read_external_events(path)
    outcome = reconcile(
        events,
        [],
        since=parse_bound("2026-12-01", "since"),
    )
    assert outcome.missing == [] and outcome.covered == 0


def test_missing_events_are_grouped_into_one_finding(tmp_path):
    lines = "".join(
        f"{i},x,host,Security,4688,{100 + i},2026-12-01T10:0{i % 9}:00Z,proc\n" for i in range(25)
    )
    path = _write(tmp_path / "ext.csv", WAZUH_HEADER + lines)
    _, events = read_external_events(path)
    # One unrelated EVTX record puts host/Security inside the scanned scope.
    scanned = [_evtx_row(999, "4624", T0 + timedelta(days=1))]
    findings = to_findings(str(path), reconcile(events, scanned))
    assert len(findings) == 1
    assert findings[0].rule_type == "EXTERNAL"
    assert findings[0].meta["count"] == 25
    assert len(findings[0].meta["sample_record_ids"]) == 20


# --- scanner integration -----------------------------------------------------


def _settings(tmp_path: Path, evtx_path: Path, **evtx) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "scan": {"modules": ["evtx"], "max_workers": 1, "use_processes": False},
            "evtx": {"paths": [str(evtx_path)], "ioc_matching": False, **evtx},
            "rules": {"yara_dirs": [], "sigma_dirs": [], "python_dirs": [], "dsl_dirs": []},
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "scenarios": {"enabled": False},
            "timeline": {"enabled": True, "scope": "all"},
            "output": {"handlers": [{"type": "jsonl", "path": str(tmp_path / "o.jsonl")}]},
        }
    )


def _rule(tmp_path: Path) -> list:
    engine = SigmaEngine(mode="memory")
    rule_path = _write(
        tmp_path / "rules" / "cmd.yml",
        "title: cmd\nlogsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection\n",
    )
    return [engine.compile(rule_path)], engine


def test_scanner_writes_timeline_shards_manifest_and_skips_non_evtx(tmp_path, monkeypatch):
    evtx = _write(tmp_path / "in" / "app.evtx", "ElfFile\x00payload")
    dup = _write(tmp_path / "in" / "copy" / "app2.evtx", "ElfFile\x00payload")
    _write(tmp_path / "in" / "banner.png", "png")
    records = [
        (1, SYSTEM_XML.format(rid=1), T0),
        (2, SYSTEM_XML.format(rid=2), T0 + timedelta(hours=5)),
    ]
    monkeypatch.setattr(EvtxScanner, "_iter_records", lambda self, path: iter(records))
    rules, engine = _rule(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    settings = _settings(tmp_path, tmp_path / "in", since="2026-12-01T09:00:00Z")
    settings.timeline.work_dir = str(work)
    custody = EvidenceManifest()
    scanner = EvtxScanner(settings, engine, rules, [], None, custody=custody)

    result = asyncio.run(scanner.scan())[0]

    assert result.rows_scanned == 2  # the window keeps both records (both are later than 09:00)
    assert len(result.matches) == 2  # sigma hit on each record, from the one scanned file
    statuses = {Path(e.path).name: e.status for e in custody.entries}
    # Non-EVTX inputs are not analysed, so they are neither hashed nor listed.
    assert statuses == {"app.evtx": "scanned", "app2.evtx": "duplicate"}
    assert all(e.sha256 for e in custody.entries)
    dup_entry = next(e for e in custody.entries if e.status == "duplicate")
    assert dup_entry.duplicate_of == str(evtx)

    shards = list(work.glob("*.csv"))
    assert shards
    rows = [row for shard in shards for row in tl.read_rows(shard)]
    assert len(rows) == 2
    assert all(row["origin"] == "evtx" and row["sigma"] == "cmd" for row in rows)
    assert rows[0]["host"] == "HOST.corp.example" and rows[0]["user"] == "alice"
    assert "NewProcessName=" in rows[0]["summary"]
    assert dup.exists()


def test_scanner_time_window_drops_records_outside_bounds(tmp_path, monkeypatch):
    _write(tmp_path / "in" / "app.evtx", "ElfFile\x00a")
    records = [
        (1, SYSTEM_XML.format(rid=1), T0 - timedelta(days=2)),
        (2, SYSTEM_XML.format(rid=2), T0),
    ]
    monkeypatch.setattr(EvtxScanner, "_iter_records", lambda self, path: iter(records))
    rules, engine = _rule(tmp_path)
    settings = _settings(tmp_path, tmp_path / "in", since="2026-12-01")
    scanner = EvtxScanner(settings, engine, rules, [], None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 1
    assert len(result.matches) == 1


def test_scanner_without_timeline_keeps_no_rows(tmp_path, monkeypatch):
    _write(tmp_path / "in" / "app.evtx", "ElfFile\x00a")
    monkeypatch.setattr(
        EvtxScanner, "_iter_records", lambda self, path: iter([(1, SYSTEM_XML.format(rid=1), T0)])
    )
    rules, engine = _rule(tmp_path)
    settings = _settings(tmp_path, tmp_path / "in")
    settings.timeline.enabled = False
    settings.timeline.work_dir = str(tmp_path / "work")
    (tmp_path / "work").mkdir()
    scanner = EvtxScanner(settings, engine, rules, [], None)
    asyncio.run(scanner.scan())
    assert list((tmp_path / "work").glob("*.csv")) == []


def test_events_from_unscanned_channels_are_coverage_not_gaps(tmp_path):
    path = _write(
        tmp_path / "ext.csv",
        WAZUH_HEADER
        + "1,x,host,System,7036,50,2026-12-01T10:00:00Z,service state\n"
        + "2,x,host,System,7036,51,2026-12-01T10:01:00Z,service state\n",
    )
    _, events = read_external_events(path)
    # This run scanned only Security records of the same host.
    outcome = reconcile(events, [_evtx_row(1, "4688", T0, host="host", channel="security")])
    assert outcome.missing == []
    assert len(outcome.out_of_scope) == 2
    findings = to_findings(str(path), outcome)
    assert len(findings) == 1
    assert findings[0].rule_type == "CORRELATION" and findings[0].severity == "INFO"
    assert findings[0].meta["count"] == 2
    assert len(timeline_rows(outcome, str(path), "wazuh")) == 2

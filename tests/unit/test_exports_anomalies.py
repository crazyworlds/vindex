"""Tests for network/auth export reading and anomaly extraction."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from vindex.core.anomalies import AnomalyAnalyzer, AnomalyConfig, write_iocs
from vindex.core.anomalies import timeline_rows as anomaly_timeline_rows
from vindex.core.exports import is_export, iter_events, parse_export_time


def _csv(path: Path, rows: list[str]) -> Path:
    header = '"_time",devname,srcip,dstip,dstport,action'
    path.write_text("\ufeff" + header + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    return path


def _row(second: int, src: str, dst: str, port: int, action: str = "allowed") -> str:
    stamp = f"2026-12-18 16:{second // 60:02d}:{second % 60:02d}.000 CET"
    return f'"{stamp}","FW",{src},{dst},{port},{action}'


def _analyze(path: Path, **overrides) -> object:
    cfg = AnomalyConfig(internal=["100.64.10.0/24"], **overrides)
    analyzer = AnomalyAnalyzer(cfg)
    for event in iter_events([path]):
        analyzer.feed(event)
    return analyzer.report([path.name])


def test_export_time_zone_name_is_europe_rome() -> None:
    when = parse_export_time("2026-12-18 16:40:38.000 CET", default_timezone="Europe/Rome")
    assert when == datetime(2026, 12, 18, 15, 40, 38, tzinfo=UTC)


def test_export_time_naive_defaults_to_utc() -> None:
    when = parse_export_time("2026-12-18 16:40:38.000")
    assert when == datetime(2026, 12, 18, 16, 40, 38, tzinfo=UTC)


def test_export_time_numeric_offset_is_respected() -> None:
    when = parse_export_time("2026-12-15 17:47:00", "+0100")
    assert when == datetime(2026, 12, 15, 16, 47, 0, tzinfo=UTC)


def test_kv_export_is_detected_and_parsed(tmp_path: Path) -> None:
    path = tmp_path / "traffic.log"
    path.write_text(
        'date=2026-12-15 time=17:47:00 tz="+0100" srcip=1.2.3.4 dstip=100.64.10.5 '
        'dstport=22 action=deny\n',
        encoding="utf-8",
    )
    assert is_export(path)
    events = list(iter_events([path]))
    assert len(events) == 1
    assert events[0].src_ip == "1.2.3.4"
    assert events[0].denied


def test_inbound_allowed_is_reported_as_extract_finding(tmp_path: Path) -> None:
    path = _csv(tmp_path / "fw.csv", [_row(i, "8.8.8.8", "100.64.10.5", 443) for i in range(6)])
    report = _analyze(path)
    inbound = [f for f in report.findings if f.meta["anomaly"] == "inbound_allowed"]
    assert len(inbound) == 1
    assert inbound[0].rule_type == "ANOMALY"
    assert "extract" in inbound[0].tags
    assert "extract" in inbound[0].meta["provenance"]


def test_extract_iocs_are_low_severity(tmp_path: Path) -> None:
    path = _csv(tmp_path / "fw.csv", [_row(i, "8.8.8.8", "100.64.10.5", 443) for i in range(6)])
    report = _analyze(path)
    ioc = next(row for row in report.iocs if row["value"] == "8.8.8.8")
    assert ioc["severity"] == "LOW"
    assert ioc["tags"].startswith("extract")


def test_regular_interval_is_flagged_as_beaconing(tmp_path: Path) -> None:
    rows = [_row(i * 60, "100.64.10.9", "1.2.3.4", 443, "allowed") for i in range(25)]
    report = _analyze(_csv(tmp_path / "beacon.csv", rows), beacon_min_interval=5.0)
    assert any(f.meta["anomaly"] == "beaconing" for f in report.findings)


def test_fanout_is_flagged_as_scan_pattern(tmp_path: Path) -> None:
    rows = [_row(i, "100.64.10.2", f"8.8.{i // 250}.{i % 250 + 1}", 80) for i in range(60)]
    report = _analyze(_csv(tmp_path / "scan.csv", rows), fanout_min=50)
    assert any(f.meta["anomaly"] == "fanout" for f in report.findings)


def test_anomaly_findings_become_timeline_rows(tmp_path: Path) -> None:
    path = _csv(tmp_path / "fw.csv", [_row(i, "8.8.8.8", "100.64.10.5", 443) for i in range(6)])
    report = _analyze(path)
    rows = anomaly_timeline_rows(report, path.name)
    inbound = [row for row in rows if row["event_id"] == "inbound_allowed"]
    assert len(inbound) == 1
    assert inbound[0]["origin"] == "exports:anomaly"
    assert inbound[0]["host"] == "8.8.8.8"
    assert inbound[0]["channel"] == "exports"
    assert inbound[0]["datetime"].startswith("2026-12-18T")
    assert "External source reached internal hosts" in inbound[0]["message"]


def test_timeline_scope_matches_keeps_export_anomaly_rows(tmp_path: Path) -> None:
    from vindex.core import timeline as tl

    path = _csv(tmp_path / "fw.csv", [_row(i, "8.8.8.8", "100.64.10.5", 443) for i in range(6)])
    rows = anomaly_timeline_rows(_analyze(path), path.name)
    shard = tl.write_shard(rows, tmp_path)
    out = tmp_path / "out.csv"
    assert tl.merge_shards([shard], out, only_findings=True) == len(rows) > 0


def test_write_iocs_produces_loadable_csv(tmp_path: Path) -> None:
    path = _csv(tmp_path / "fw.csv", [_row(i, "8.8.8.8", "100.64.10.5", 443) for i in range(6)])
    report = _analyze(path)
    out = tmp_path / "iocs.csv"
    count = write_iocs(report.iocs, out)
    assert count == len(report.iocs)
    header = out.read_text(encoding="utf-8").splitlines()[0]
    assert header == "type,value,source,tags,severity,meta_json"

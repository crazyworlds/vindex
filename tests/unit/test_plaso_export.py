"""Tests for the plaso L2T CSV export (vindex.output.plaso)."""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vindex.core.timeline import TIMELINE_COLUMNS, build_row
from vindex.output.plaso import L2T_COLUMNS, write_plaso_csv

T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)


def _write_timeline_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=TIMELINE_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def test_plaso_export_l2t_columns_and_mapping(tmp_path: Path) -> None:
    csv_path = tmp_path / "scan_timeline.csv"
    rows = [
        build_row(
            event_time=T0,
            host="HOST-A",
            channel="security",
            event_id="4688",
            provider="Microsoft-Windows-Security-Auditing",
            user="ALICE",
            origin="evtx",
            source_file="/evtx/security.evtx",
            sigma=["SigmaRule"],
            ioc=["1.2.3.4"],
            summary="Process created",
        ),
    ]
    _write_timeline_csv(csv_path, rows)

    out_path = tmp_path / "scan_plaso.csv"
    written = write_plaso_csv(csv_path, out_path)

    assert written == 1
    assert out_path.exists()
    with out_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == L2T_COLUMNS
        row = next(reader)

    assert row["date"] == "2026-12-01"
    assert row["time"].startswith("10:00:00")
    assert row["timezone"] == "UTC"
    assert row["source"] == "evtx"
    assert row["sourcetype"] == "security"
    assert row["user"] == "ALICE"
    assert row["host"] == "HOST-A"
    assert row["short"] == "4688"
    assert "Process created" in row["desc"]
    assert "SigmaRule" in row["notes"] and "1.2.3.4" in row["notes"]
    assert row["extra"] == "/evtx/security.evtx"
    assert row["MACB"] == ""


def test_plaso_export_only_findings(tmp_path: Path) -> None:
    csv_path = tmp_path / "scan_timeline.csv"
    rows = [
        build_row(event_time=T0, host="HOST-A", origin="evtx", summary="plain"),
        build_row(
            event_time=T0,
            host="HOST-B",
            origin="external:wazuh",
            sigma=["SigmaRule"],
            summary="finding",
        ),
    ]
    _write_timeline_csv(csv_path, rows)
    out_path = tmp_path / "scan_plaso.csv"
    written = write_plaso_csv(csv_path, out_path, only_findings=True)
    assert written == 1
    with out_path.open(newline="", encoding="utf-8") as handle:
        assert sum(1 for _ in csv.DictReader(handle)) == 1


def test_plaso_export_empty(tmp_path: Path) -> None:
    csv_path = tmp_path / "scan_timeline.csv"
    _write_timeline_csv(csv_path, [])
    out_path = tmp_path / "scan_plaso.csv"
    written = write_plaso_csv(csv_path, out_path)
    assert written == 0
    with out_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == L2T_COLUMNS
        assert list(reader) == []

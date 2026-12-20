"""Tests for the DFIR timeline HTML report (vindex.output.timeline_report)."""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vindex.core.timeline import TIMELINE_COLUMNS, build_row
from vindex.output.timeline_report import write_timeline_report

T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 1, 10, 5, 30, tzinfo=UTC)


def _write_timeline_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=TIMELINE_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def test_report_renders_rows_and_stats(tmp_path: Path) -> None:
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
            summary="Process created",
        ),
        build_row(
            event_time=T1,
            host="HOST-B",
            channel="system",
            event_id="7045",
            provider="Service Control Manager",
            sigma=["SigmaRule"],
            ioc=["1.2.3.4"],
            origin="evtx",
            source_file="/evtx/system.evtx",
            summary="Service installed",
        ),
    ]
    _write_timeline_csv(csv_path, rows)

    report_path = tmp_path / "scan_timeline_report.html"
    written = write_timeline_report(csv_path, report_path, meta={"run_id": "run-1"})

    assert written == 2
    assert report_path.exists()
    html = report_path.read_text(encoding="utf-8")

    # Header / title / run id.
    assert "DFIR timeline report" in html
    assert "run-1" in html

    # Summary stats.
    assert "Eventi" in html
    assert "2" in html  # total events
    assert "1" in html  # one finding

    # Rows rendered chronologically.
    assert "2026-12-01T10:00:00" in html
    assert "2026-12-01T10:05:30" in html
    assert "HOST-A" in html and "HOST-B" in html
    assert "4688" in html and "7045" in html
    assert "SigmaRule" in html and "1.2.3.4" in html

    # Finding row highlighted.
    assert 'class="event-row finding"' in html
    assert "Process created" in html and "Service installed" in html

    # Client-side filters present.
    assert "findingOnly" in html
    assert "fHost" in html and "fSearch" in html
    assert "<script>" in html


def test_report_highlights_external_origin_as_finding(tmp_path: Path) -> None:
    csv_path = tmp_path / "scan_timeline.csv"
    rows = [
        build_row(
            event_time=T0,
            host="HOST-C",
            channel="security",
            event_id="4624",
            origin="external:wazuh",
            source_file="/exports/wazuh.csv",
            summary="external logon",
        ),
    ]
    _write_timeline_csv(csv_path, rows)
    report_path = tmp_path / "scan_timeline_report.html"
    write_timeline_report(csv_path, report_path)
    html = report_path.read_text(encoding="utf-8")
    assert "1" in html  # one finding
    assert 'class="event-row finding"' in html
    assert "HOST-C" in html


def test_report_empty_timeline(tmp_path: Path) -> None:
    csv_path = tmp_path / "scan_timeline.csv"
    _write_timeline_csv(csv_path, [])
    report_path = tmp_path / "scan_timeline_report.html"
    written = write_timeline_report(csv_path, report_path)
    assert written == 0
    html = report_path.read_text(encoding="utf-8")
    assert "Eventi" in html
    assert "0" in html

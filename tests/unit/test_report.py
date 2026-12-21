"""Tests for post-scan report rendering and the unified ``vindex report`` CLI."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vindex.cli import app
from vindex.output.report import (
    CSV_FIELDS,
    normalize_finding,
    render_findings_csv,
    render_findings_json,
)
from vindex.output.sqlite_db import SQLiteOutputDB

SCAN_ID = "scan_report_test"


def _findings_payload() -> list[dict[str, object]]:
    return [
        {
            "rule_id": "sigma:suspicious",
            "rule_type": "sigma",
            "rule_name": "Suspicious Activity",
            "severity": "HIGH",
            "tags": ["persistence", "t1053"],
            "meta": {"file": "/etc/cron.d/evil", "line": 12, "status": "matched"},
            "matched_data": {"line": "*/5 * * * * root /tmp/.x"},
            "row_pk": "42",
            "table_name": "crons",
            "origin": "files",
            "timestamp": "2026-12-01T10:00:00+00:00",
        },
        {
            "rule_id": "ioc:ipv4:203.0.113.7",
            "rule_type": "IOC",
            "rule_name": "Known C2",
            "severity": "CRITICAL",
            "tags": ["c2"],
            "meta": {
                "ioc_type": "ipv4",
                "ioc_value": "203.0.113.7",
                "ioc_tags": ["c2"],
            },
            "matched_data": {"ip": "203.0.113.7"},
            "row_pk": None,
            "table_name": "",
            "origin": "files",
            "timestamp": "2026-12-01T10:01:00+00:00",
        },
    ]


def _seed_db(path: Path) -> str:
    db = SQLiteOutputDB(path)
    try:
        db.create_scan(SCAN_ID, "files:/tmp/target", "files")
        db.insert_findings(SCAN_ID, _findings_payload())
        db.insert_timeline_events(
            SCAN_ID,
            [
                {
                    "datetime": "2026-12-01T10:00:00+00:00",
                    "message": "cron changed",
                    "origin": "files",
                    "source_file": "/etc/cron.d/evil",
                    "sigma": "Suspicious Activity",
                    "summary": "cron modified",
                }
            ],
        )
        db.finalize_scan(SCAN_ID, status="completed", total_matches=2)
    finally:
        db.close()
    return SCAN_ID


def _db_findings() -> list[dict[str, object]]:
    # Findings as stored in the DB: JSON columns are strings.
    return [
        {
            "rule_id": "R1",
            "rule_type": "sigma",
            "rule_name": "Suspicious",
            "severity": "HIGH",
            "tags": '["persistence"]',
            "meta": '{"file": "/etc/passwd", "line": 12}',
            "matched_data": '{"line": "root:x:0:0"}',
            "row_pk": "42",
            "table_name": "users",
            "origin": "files",
            "timestamp": "2026-12-01T10:00:00+00:00",
            "source_file": "",
        }
    ]


def test_normalize_finding_decodes_json_columns():
    out = normalize_finding(_db_findings()[0])
    assert out["tags"] == ["persistence"]
    assert out["meta"] == {"file": "/etc/passwd", "line": 12}
    assert out["matched_data"] == {"line": "root:x:0:0"}


def test_render_findings_csv_maps_columns():
    text = render_findings_csv(_db_findings())
    rows = list(csv.DictReader(io.StringIO(text)))
    assert list(rows[0].keys()) == CSV_FIELDS
    assert rows[0]["rule_id"] == "R1"
    assert rows[0]["file"] == "/etc/passwd"
    assert rows[0]["tags"] == "persistence"
    assert rows[0]["matched"] == "root:x:0:0"


def test_render_findings_csv_header_only_for_no_findings():
    text = render_findings_csv([])
    assert text.strip().splitlines() == [",".join(CSV_FIELDS)]


def test_render_findings_json_structure():
    text = render_findings_json(
        _db_findings(),
        scan={"id": SCAN_ID, "target": "files:/tmp"},
        stats={"total": 1, "by_severity": {"HIGH": 1}},
    )
    payload = json.loads(text)
    assert payload["scan"]["id"] == SCAN_ID
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["by_severity"] == {"HIGH": 1}
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["tags"] == ["persistence"]


def test_report_html_subcommand(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "report.html"
    result = CliRunner().invoke(
        app,
        ["report", "html", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    body = out.read_text(encoding="utf-8")
    assert "Suspicious Activity" in body
    assert "Known C2" in body
    assert SCAN_ID in body
    # Same rich renderer as the live scan HTML output.
    assert 'id="ruleFilter"' in body
    assert 'id="excludeRules"' in body
    assert 'id="excludeRuleSearch"' in body
    assert "Exclude rules" in body


def test_report_html_replays_scan_telemetry(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    handle = SQLiteOutputDB(db)
    try:
        handle.insert_scan_results(
            SCAN_ID,
            [
                {
                    "table": "files",
                    "rows_scanned": 78,
                    "bytes_scanned": 553_851_392,
                    "files_scanned": 78,
                    "duration": 159.0,
                    "errors_count": 0,
                },
                {
                    "table": "logs",
                    "rows_scanned": 8_902_843,
                    "bytes_scanned": 12_000_000,
                    "files_scanned": 75,
                    "duration": 2313.9,
                    "errors_count": 2,
                },
            ],
        )
    finally:
        handle.close()

    out = tmp_path / "report.html"
    result = CliRunner().invoke(
        app,
        ["report", "html", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    body = out.read_text(encoding="utf-8")
    assert "Scan coverage" in body
    assert "8,902,843" in body
    assert "528.2 MB" in body
    assert "2 scan error(s)" in body
    assert "telemetry was not recorded" not in body


def test_report_html_subcommand_severity_filter(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "report.html"
    result = CliRunner().invoke(
        app,
        [
            "report",
            "html",
            SCAN_ID,
            "-o",
            str(out),
            "--db-path",
            str(db),
            "--severity",
            "CRITICAL",
        ],
    )
    assert result.exit_code == 0, result.output
    body = out.read_text(encoding="utf-8")
    assert "Known C2" in body
    assert "Suspicious Activity" not in body


def test_report_csv_subcommand_writes_file(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "findings.csv"
    result = CliRunner().invoke(
        app,
        ["report", "csv", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert {row["rule_name"] for row in rows} == {"Suspicious Activity", "Known C2"}


def test_report_json_subcommand_writes_file(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "findings.json"
    result = CliRunner().invoke(
        app,
        ["report", "json", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["scan"]["id"] == SCAN_ID
    assert payload["summary"]["total"] == 2
    assert len(payload["findings"]) == 2


def test_report_timeline_subcommand_writes_file(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "timeline.csv"
    result = CliRunner().invoke(
        app,
        ["report", "timeline", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert len(rows) == 1
    assert rows[0]["message"] == "cron changed"


def test_report_plaso_subcommand_requires_output(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    result = CliRunner().invoke(
        app,
        ["report", "plaso", SCAN_ID, "--db-path", str(db)],
    )
    assert result.exit_code == 1
    assert "--output is required" in result.output


def test_report_plaso_subcommand_writes_l2t(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "plaso.csv"
    result = CliRunner().invoke(
        app,
        ["report", "plaso", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert len(rows) == 1
    assert rows[0]["desc"] == "cron changed"


@pytest.mark.parametrize("fmt", ["csv", "stix2", "firewall"])
def test_report_ioc_subcommand(tmp_path: Path, fmt: str):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / f"iocs.{fmt}"
    result = CliRunner().invoke(
        app,
        [
            "report",
            "ioc",
            SCAN_ID,
            "-o",
            str(out),
            "--format",
            fmt,
            "--db-path",
            str(db),
        ],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    assert "203.0.113.7" in out.read_text(encoding="utf-8")


def test_ai_export_subcommand(tmp_path: Path):
    db = tmp_path / "out.sqlite"
    _seed_db(db)
    out = tmp_path / "triage.json"
    result = CliRunner().invoke(
        app,
        [
            "ai",
            "export",
            SCAN_ID,
            "-o",
            str(out),
            "--format",
            "json",
            "--db-path",
            str(db),
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["scan_id"] == SCAN_ID
    assert payload["findings"] or payload.get("summary")


def test_ai_encode_subcommand(tmp_path: Path):
    from vindex.pseudo import MappingStore

    db = tmp_path / "out.sqlite"
    _seed_db(db)
    store = MappingStore(SCAN_ID, tmp_path / "maps")
    mapping_path = store.db_path
    store.close()

    out = tmp_path / "anon.jsonl"
    result = CliRunner().invoke(
        app,
        [
            "ai",
            "encode",
            SCAN_ID,
            "--mapping",
            str(mapping_path),
            "-o",
            str(out),
            "--db-path",
            str(db),
        ],
    )
    assert result.exit_code == 0, result.output
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["tags"] == ["persistence", "t1053"]


def test_ai_encode_and_decode_use_unified_db_mappings(tmp_path: Path):
    from vindex.pseudo import Generators, MappingStore

    db = tmp_path / "out.sqlite"
    _seed_db(db)
    store = MappingStore.from_output(db, SCAN_ID)
    token = store.get_or_create("email", "bob@evil.com", Generators.email)
    store.close()

    out = tmp_path / "anon.jsonl"
    result = CliRunner().invoke(
        app,
        ["ai", "encode", SCAN_ID, "-o", str(out), "--db-path", str(db)],
    )
    assert result.exit_code == 0, result.output
    assert "bob@evil.com" not in out.read_text(encoding="utf-8")

    response = tmp_path / "response.txt"
    response.write_text(f"contact {token} now", encoding="utf-8")
    decoded = CliRunner().invoke(
        app,
        [
            "ai",
            "decode",
            SCAN_ID,
            "--input",
            str(response),
            "--db-path",
            str(db),
        ],
    )
    assert decoded.exit_code == 0, decoded.output
    assert "bob@evil.com" in decoded.output

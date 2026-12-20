"""Tests for the DB-reference to file-scan join."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from vindex.core.correlation import correlate_db_files
from vindex.models import RuleMatch, ScanResult


def _reference(path: str, table: str = "app_options") -> ScanResult:
    match = RuleMatch(
        rule_id="python:db:upload_and_references",
        rule_type="PYTHON",
        rule_name="Script upload enabled",
        severity="MEDIUM",
        table=table,
        row_pk=7,
        matched_data={
            "findings": [
                {
                    "column": "option_value",
                    "kind": "script_referenced_in_upload_dir",
                    "severity": "MEDIUM",
                    "snippet": path,
                }
            ]
        },
    )
    return ScanResult(table=table, schema=None, rows_scanned=1, matches=[match])


def _file_match(path: Path, rule_type: str = "YARA") -> ScanResult:
    match = RuleMatch(
        rule_id="yara:test",
        rule_type=rule_type,
        rule_name="PHP.Webshell",
        severity="CRITICAL",
        table=str(path),
        meta={"module": "files", "file": str(path)},
    )
    return ScanResult(table="files", schema=None, rows_scanned=0, matches=[match])


def _settings(paths: list[str]) -> SimpleNamespace:
    return SimpleNamespace(
        scan=SimpleNamespace(modules=["sql", "files"]),
        files=SimpleNamespace(paths=paths),
    )


def test_reference_to_yara_hit_is_critical(tmp_path: Path) -> None:
    shell = tmp_path / "images" / "cache" / "shell.php"
    shell.parent.mkdir(parents=True)
    shell.write_text("<?php eval($_POST['x']);")
    results = [_reference("images/cache/shell.php"), _file_match(shell)]
    outcome = correlate_db_files(results, _settings([str(tmp_path)]))
    assert outcome is not None
    assert outcome.matches[0].severity == "CRITICAL"
    assert outcome.matches[0].meta["kind"] == "db_reference_to_scanned_file"


def test_reference_to_scanned_file_without_yara_is_high(tmp_path: Path) -> None:
    shell = tmp_path / "media" / "x.php"
    shell.parent.mkdir(parents=True)
    shell.write_text("<?php echo 1;")
    results = [_reference("media/x.php"), _file_match(shell, rule_type="IOC")]
    outcome = correlate_db_files(results, _settings([str(tmp_path)]))
    assert outcome is not None
    assert outcome.matches[0].severity == "HIGH"


def test_reference_to_existing_but_unscanned_file_is_medium(tmp_path: Path) -> None:
    shell = tmp_path / "uploads" / "a.php"
    shell.parent.mkdir(parents=True)
    shell.write_text("x")
    outcome = correlate_db_files(
        [_reference("uploads/a.php")], _settings([str(tmp_path)])
    )
    assert outcome is not None
    assert outcome.matches[0].severity == "MEDIUM"
    assert outcome.matches[0].meta["kind"] == "db_reference_file_exists"


def test_reference_to_missing_file_is_low(tmp_path: Path) -> None:
    outcome = correlate_db_files(
        [_reference("uploads/gone.php")], _settings([str(tmp_path)])
    )
    assert outcome is not None
    assert outcome.matches[0].severity == "LOW"
    assert outcome.matches[0].meta["kind"] == "db_reference_orphan"


def test_no_references_returns_none(tmp_path: Path) -> None:
    assert correlate_db_files([], _settings([str(tmp_path)])) is None

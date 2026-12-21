"""Per-file result cache for the logs and EVTX scanners."""

from __future__ import annotations

import asyncio
import hashlib

from vindex.config import VindexSettings
from vindex.core.evtx_scanner import EvtxScanner
from vindex.core.log_scanner import LogScanner
from vindex.core.scan_cache import encode_matches
from vindex.models import RuleMatch
from vindex.output.sqlite_db import SQLiteOutputDB
from vindex.rules.sigma_engine import SigmaEngine


def _settings(tmp_path, module: str, paths: list[str]) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "scan": {
                "modules": [module],
                "max_workers": 1,
                "use_processes": False,
            },
            module: {"paths": paths},
            "rules": {
                "yara_dirs": [],
                "sigma_dirs": [],
                "dsl_dirs": [],
                "python_dirs": [],
                "cache_dir": str(tmp_path / "cache"),
            },
            "iocs": {"dirs": []},
            "output": {"handlers": []},
        }
    )


def _seed_origin(db, module: str, path, matches, rows_scanned: int) -> None:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    db.create_scan(
        "s1", str(path.parent), module, engine_version="eng", rules_version="rules"
    )
    db.record_file_scan(
        "s1",
        str(path),
        digest,
        "eng",
        "rules",
        module=module,
        findings_count=len(matches),
        rows_scanned=rows_scanned,
        matches_blob=encode_matches(matches),
    )
    db.finalize_scan("s1", status="completed")
    db.create_scan(
        "s2", str(path.parent), module, engine_version="eng", rules_version="rules"
    )


def _match(module: str, path) -> RuleMatch:
    return RuleMatch(
        rule_id="sigma:test",
        rule_type="SIGMA_MEMORY",
        rule_name="test rule",
        severity="HIGH",
        tags=["test"],
        meta={"module": module, "file": str(path), "line": 2 if module == "logs" else None},
        matched_data={"file": str(path)},
        row_pk=2 if module == "logs" else 5,
        table=str(path),
        origin=module,
    )


def test_log_scanner_reuses_cached_file(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    log_file = target / "access.log"
    log_file.write_text("line1\nline2\n", encoding="utf-8")
    db = SQLiteOutputDB(tmp_path / "out.sqlite")
    try:
        match = _match("logs", log_file)
        _seed_origin(db, "logs", log_file, [match], rows_scanned=3)
        scanner = LogScanner(
            _settings(tmp_path, "logs", [str(target)]),
            SigmaEngine(mode="memory"),
            [],
            None,
            cache_db=db,
            scan_id="s2",
            engine_version="eng",
            rules_version="rules",
        )

        def _fail(*_args, **_kwargs):  # pragma: no cover - must not run
            raise AssertionError("_scan_file must not run on a cache hit")

        scanner._scan_file = _fail
        result = asyncio.run(scanner.scan())[0]
        assert scanner.cache_hits == 1
        assert result.rows_scanned == 3
        assert [m.rule_name for m in result.matches] == ["test rule"]
        assert result.matches[0].meta["reused_from_scan"] == "s1"
        rows = db.get_file_scans_by_scan("s2", module="logs")
        assert len(rows) == 1
        assert rows[0]["reused_from_scan"] == "s1"
        assert rows[0]["rows_scanned"] == 3
    finally:
        db.close()


def test_log_scanner_cache_miss_records_result(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    log_file = target / "access.log"
    log_file.write_text("line1\n", encoding="utf-8")
    db = SQLiteOutputDB(tmp_path / "out.sqlite")
    try:
        db.create_scan(
            "s2", str(target), "logs", engine_version="eng", rules_version="rules"
        )
        scanner = LogScanner(
            _settings(tmp_path, "logs", [str(target)]),
            SigmaEngine(mode="memory"),
            [],
            None,
            cache_db=db,
            scan_id="s2",
            engine_version="eng",
            rules_version="rules",
        )
        match = _match("logs", log_file)
        scanner._scan_file = lambda _path: ([match], 2, None)
        result = asyncio.run(scanner.scan())[0]
        assert scanner.cache_hits == 0
        assert result.rows_scanned == 2
        rows = db.get_file_scans_by_scan("s2", module="logs")
        assert len(rows) == 1
        assert rows[0]["path"] == str(log_file)
        assert rows[0]["reused_from_scan"] is None
        assert rows[0]["rows_scanned"] == 2
        assert db.get_file_scan_matches("s2", "logs", str(log_file)) is not None
    finally:
        db.close()


def test_evtx_scanner_reuses_cached_file(tmp_path, monkeypatch):
    from vindex.core import evtx_scanner

    monkeypatch.setattr(evtx_scanner, "_load_evtx_class", lambda: object)
    target = tmp_path / "target"
    target.mkdir()
    evtx_file = target / "Security.evtx"
    evtx_file.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
    db = SQLiteOutputDB(tmp_path / "out.sqlite")
    try:
        match = _match("evtx", evtx_file)
        _seed_origin(db, "evtx", evtx_file, [match], rows_scanned=4)
        scanner = EvtxScanner(
            _settings(tmp_path, "evtx", [str(target)]),
            SigmaEngine(mode="memory"),
            [],
            [],
            None,
            use_cache=False,
            cache_db=db,
            scan_id="s2",
            engine_version="eng",
            rules_version="rules",
        )

        def _fail(*_args, **_kwargs):  # pragma: no cover - must not run
            raise AssertionError("_scan_file must not run on a cache hit")

        scanner._scan_file = _fail
        result = asyncio.run(scanner.scan())[0]
        assert scanner.cache_hits == 1
        assert result.rows_scanned == 4
        assert [m.rule_name for m in result.matches] == ["test rule"]
        assert result.matches[0].meta["reused_from_scan"] == "s1"
        rows = db.get_file_scans_by_scan("s2", module="evtx")
        assert len(rows) == 1
        assert rows[0]["reused_from_scan"] == "s1"
    finally:
        db.close()


def test_evtx_scanner_cache_miss_records_result(tmp_path, monkeypatch):
    from vindex.core import evtx_scanner

    monkeypatch.setattr(evtx_scanner, "_load_evtx_class", lambda: object)
    target = tmp_path / "target"
    target.mkdir()
    evtx_file = target / "Security.evtx"
    evtx_file.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
    db = SQLiteOutputDB(tmp_path / "out.sqlite")
    try:
        db.create_scan(
            "s2", str(target), "evtx", engine_version="eng", rules_version="rules"
        )
        scanner = EvtxScanner(
            _settings(tmp_path, "evtx", [str(target)]),
            SigmaEngine(mode="memory"),
            [],
            [],
            None,
            use_cache=False,
            cache_db=db,
            scan_id="s2",
            engine_version="eng",
            rules_version="rules",
        )
        match = _match("evtx", evtx_file)
        scanner._scan_file = lambda _path: ([match], 7, None)
        result = asyncio.run(scanner.scan())[0]
        assert scanner.cache_hits == 0
        assert result.rows_scanned == 7
        rows = db.get_file_scans_by_scan("s2", module="evtx")
        assert len(rows) == 1
        assert rows[0]["path"] == str(evtx_file)
        assert rows[0]["rows_scanned"] == 7
        assert db.get_file_scan_matches("s2", "evtx", str(evtx_file)) is not None
    finally:
        db.close()

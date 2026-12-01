"""Integration test: full scan against a real SQLite database.

Covers rule evaluation, IOC matching, output emission and checkpoint resume.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import pytest

aiosqlite = pytest.importorskip("aiosqlite")

from vindex.config import VindexSettings  # noqa: E402
from vindex.core.scanner import Scanner  # noqa: E402


def _make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, note TEXT)")
    conn.executemany(
        "INSERT INTO users (email, note) VALUES (?, ?)",
        [
            ("alice@good.com", "normal login"),
            ("bob@evil.com", "contacted evil-c2.com"),
            ("carol@good.com", "beacon to evil-c2.com"),
        ],
    )
    conn.commit()
    conn.close()


def _settings(tmp_path: Path, scan_id: str = "test-scan", resume: bool = False) -> VindexSettings:
    rules_dir = tmp_path / "rules" / "dsl"
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / "evil_email.json").write_text(
        json.dumps(
            {
                "column": "email",
                "op": "regex",
                "value": r"@evil\.com$",
                "severity": "HIGH",
            }
        ),
        encoding="utf-8",
    )
    iocs_dir = tmp_path / "iocs"
    iocs_dir.mkdir(parents=True, exist_ok=True)
    (iocs_dir / "domains.csv").write_text(
        "type,value,source,tags,severity,meta_json\n"
        'domain,evil-c2.com,feed,c2,CRITICAL,"{}"\n',
        encoding="utf-8",
    )

    return VindexSettings.model_validate(
        {
            "database": {"uri": f"sqlite:///{tmp_path}/target.db"},
            "scan": {
                "tables": ["*"],
                "batch_size": 2,
                "scan_id": scan_id,
                "resume": resume,
                "max_workers": 1,
            },
            "rules": {
                "yara_dirs": [],
                "sigma_dirs": [],
                "dsl_dirs": [str(rules_dir)],
                "python_dirs": [],
                "cache_dir": str(tmp_path / "cache"),
            },
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "output": {
                "handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]
            },
        }
    )


def test_scan_finds_dsl_and_ioc_matches(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _settings(tmp_path)
    # IOC file loaded through the directory scanner
    settings.iocs.dirs = [str(tmp_path / "iocs")]

    results = asyncio.run(Scanner(settings, use_cache=False).scan())

    assert len(results) == 1
    assert results[0].rows_scanned == 3
    assert results[0].errors == []
    kinds = {m.rule_type for m in results[0].matches}
    assert "DSL" in kinds
    assert "IOC" in kinds

    lines = (tmp_path / "out.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    payloads = [json.loads(line) for line in lines]
    assert all(p["table"] == "users" for p in payloads)
    assert {p["row_pk"] for p in payloads} == {2, 3}


def test_scan_resume_skips_processed_rows(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _settings(tmp_path, scan_id="resume", resume=False)
    settings.iocs.dirs = [str(tmp_path / "iocs")]

    first = asyncio.run(Scanner(settings, use_cache=False).scan())
    assert first[0].rows_scanned == 3

    settings.scan.resume = True
    second = asyncio.run(Scanner(settings, use_cache=False).scan())
    assert second[0].rows_scanned == 0


def test_scan_excludes_tables(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    conn = sqlite3.connect(tmp_path / "target.db")
    conn.execute("CREATE TABLE tmp_scratch (id INTEGER PRIMARY KEY, v TEXT)")
    conn.commit()
    conn.close()

    settings = _settings(tmp_path)
    settings.iocs.dirs = [str(tmp_path / "iocs")]
    settings.scan.exclude_tables = ["tmp_*"]

    results = asyncio.run(Scanner(settings, use_cache=False).scan())
    assert [r.table for r in results] == ["users"]


def _sigma_settings(tmp_path: Path, sigma_mode: str = "sql") -> VindexSettings:
    sigma_dir = tmp_path / "rules" / "sigma"
    sigma_dir.mkdir(parents=True, exist_ok=True)
    (sigma_dir / "c2.yml").write_text(
        "title: C2 contact\n"
        "level: high\n"
        "detection:\n"
        "  selection:\n"
        "    note|contains: 'evil-c2.com'\n"
        "  condition: selection\n",
        encoding="utf-8",
    )
    return VindexSettings.model_validate(
        {
            "database": {"uri": f"sqlite:///{tmp_path}/target.db"},
            "scan": {"tables": ["users"], "batch_size": 1, "max_workers": 1},
            "rules": {
                "yara_dirs": [],
                "sigma_dirs": [str(sigma_dir)],
                "sigma_mode": sigma_mode,
                "dsl_dirs": [],
                "python_dirs": [],
                "cache_dir": str(tmp_path / "cache"),
            },
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "output": {"handlers": []},
        }
    )


def test_sigma_pushdown_filters_rows_in_the_database(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _sigma_settings(tmp_path, sigma_mode="sql")

    results = asyncio.run(Scanner(settings, use_cache=False).scan())

    assert results[0].errors == []
    # Only the two rows containing the indicator are read from the table.
    assert results[0].rows_scanned == 2
    assert len(results[0].matches) == 2


def test_sigma_memory_mode_scans_every_row(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _sigma_settings(tmp_path, sigma_mode="memory")

    results = asyncio.run(Scanner(settings, use_cache=False).scan())

    assert results[0].rows_scanned == 3
    assert len(results[0].matches) == 2


def test_pushdown_is_disabled_when_other_engines_are_active(tmp_path: Path):
    """DSL/IOC rules need every row, so the Sigma filter must not be applied."""

    _make_db(tmp_path / "target.db")
    settings = _sigma_settings(tmp_path, sigma_mode="sql")

    dsl_dir = tmp_path / "rules" / "dsl"
    dsl_dir.mkdir(parents=True, exist_ok=True)
    (dsl_dir / "any_good.json").write_text(
        json.dumps({"column": "email", "op": "endswith", "value": "@good.com"}),
        encoding="utf-8",
    )
    settings.rules.dsl_dirs = [str(dsl_dir)]

    results = asyncio.run(Scanner(settings, use_cache=False).scan())

    # Full table read: the DSL rule matched a row that has no C2 indicator.
    assert results[0].rows_scanned == 3
    assert len(results[0].matches) == 4  # 2 sigma + 2 dsl


def test_parallel_workers_use_separate_connections(tmp_path: Path):
    """Each worker checks out its own connection; drivers are not concurrency-safe."""

    _make_db(tmp_path / "target.db")
    conn = sqlite3.connect(tmp_path / "target.db")
    for index in range(3):
        conn.execute(f"CREATE TABLE extra_{index} (id INTEGER PRIMARY KEY, note TEXT)")
        conn.execute(f"INSERT INTO extra_{index} (note) VALUES ('evil-c2.com')")
    conn.commit()
    conn.close()

    settings = _sigma_settings(tmp_path, sigma_mode="memory")
    settings.scan.tables = ["users", "extra_0", "extra_1", "extra_2"]
    settings.scan.max_workers = 4

    results = asyncio.run(Scanner(settings, use_cache=False).scan())

    assert {r.table for r in results} == {"users", "extra_0", "extra_1", "extra_2"}
    assert all(r.errors == [] for r in results)
    assert sum(r.rows_scanned for r in results) == 6

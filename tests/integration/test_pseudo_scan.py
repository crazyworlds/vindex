"""Integration test: pseudonymized dual output across a full SQLite scan.

Verifies that enabling pseudonymization produces BOTH a clear report and a
``.ai.*`` twin, that the clear report keeps originals while the twin does not,
and that ``vindex ai decode`` restores originals from the mapping DB.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import pytest

aiosqlite = pytest.importorskip("aiosqlite")

from vindex.cli import _decode_exact, _decode_fuzzy  # noqa: E402
from vindex.config import VindexSettings  # noqa: E402
from vindex.core.scanner import Scanner  # noqa: E402
from vindex.pseudo import MappingStore  # noqa: E402


def _make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, note TEXT)")
    conn.executemany(
        "INSERT INTO users (email, note) VALUES (?, ?)",
        [
            ("alice@good.com", "normal login"),
            ("bob@evil.com", "contacted evil-c2.com"),
        ],
    )
    conn.commit()
    conn.close()


def _settings(tmp_path: Path, pseudo: bool) -> VindexSettings:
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
    return VindexSettings.model_validate(
        {
            "database": {"uri": f"sqlite:///{tmp_path}/target.db"},
            "scan": {"tables": ["*"], "batch_size": 10, "scan_id": "pseudo-scan", "max_workers": 1},
            "rules": {
                "yara_dirs": [],
                "sigma_dirs": [],
                "dsl_dirs": [str(rules_dir)],
                "python_dirs": [],
                "cache_dir": str(tmp_path / "cache"),
            },
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "output": {
                "handlers": [
                    {"type": "jsonl", "path": str(tmp_path / "out.jsonl")},
                    {"type": "sqlite", "path": str(tmp_path / "out.sqlite")},
                ]
            },
            "pseudonymization": {
                "enabled": pseudo,
                "mapping_dir": str(tmp_path / "maps"),
            },
        }
    )


def test_dual_output_clear_and_ai(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _settings(tmp_path, pseudo=True)

    asyncio.run(Scanner(settings, use_cache=False).scan())

    clear_path = tmp_path / "out.jsonl"
    ai_path = tmp_path / "out.ai.jsonl"
    assert clear_path.exists()
    assert ai_path.exists()

    clear_rows = [json.loads(line) for line in clear_path.read_text().splitlines()]
    ai_rows = [json.loads(line) for line in ai_path.read_text().splitlines()]

    # Clear report keeps the original email.
    assert any("bob@evil.com" in json.dumps(r) for r in clear_rows)
    # AI report does not leak the original email.
    assert all("bob@evil.com" not in json.dumps(r) for r in ai_rows)
    # AI report is flagged as pseudonymized.
    assert all(r.get("meta", {}).get("_pseudonymized") for r in ai_rows)


def test_mapping_db_written_and_reverses(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _settings(tmp_path, pseudo=True)

    asyncio.run(Scanner(settings, use_cache=False).scan())

    # Mappings live in the unified output DB, not in per-scan files.
    maps_dir = tmp_path / "maps"
    assert not maps_dir.exists() or not list(maps_dir.glob("*_pseudo.db"))

    store = MappingStore.from_output(tmp_path / "out.sqlite", "pseudo-scan")
    try:
        pairs = store.pairs()
    finally:
        store.close()
    assert pairs  # at least one mapping recorded

    ai_text = (tmp_path / "out.ai.jsonl").read_text()
    decoded = _decode_exact(ai_text, pairs)
    assert "bob@evil.com" in decoded


def test_disabled_emits_single_clear_report(tmp_path: Path):
    _make_db(tmp_path / "target.db")
    settings = _settings(tmp_path, pseudo=False)

    asyncio.run(Scanner(settings, use_cache=False).scan())

    assert (tmp_path / "out.jsonl").exists()
    assert not (tmp_path / "out.ai.jsonl").exists()


def test_decode_fuzzy_tolerates_case_drift(tmp_path: Path):
    pairs = [("user_1@corp_1.tld", "real@customer.com")]
    mutated = "contact USER_1@CORP_1.TLD please"
    # Exact pass leaves the mutated token; fuzzy restores it.
    exact = _decode_exact(mutated, pairs)
    fuzzy = _decode_fuzzy(exact, pairs)
    assert "real@customer.com" in fuzzy
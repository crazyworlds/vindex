"""Regression tests for database, scanner, log, and HTML output fixes."""

from __future__ import annotations

import asyncio
import gzip
import sqlite3
from pathlib import Path

import pytest

from vindex.config import DatabaseConfig, LogsConfig, ScanConfig, VindexSettings
from vindex.core.log_scanner import LogScanner
from vindex.core.scanner import Scanner
from vindex.db.postgresql import _rewrite_placeholders
from vindex.db.sqlite import SQLiteDatabase
from vindex.models import RuleMatch
from vindex.output.html import HTMLHandler
from vindex.rules.sigma_engine import SigmaEngine


def test_sqlite_stream_table_raises_on_missing_table(tmp_path: Path) -> None:
    async def _run() -> None:
        db_path = tmp_path / "test.db"
        sqlite3.connect(db_path).close()

        db = SQLiteDatabase()
        conn = await db.connect(f"sqlite:///{db_path}")
        try:
            with pytest.raises(sqlite3.OperationalError):
                async for _ in db.stream_table(conn, "does_not_exist", 10):
                    pass
        finally:
            await conn.close()

    asyncio.run(_run())


def test_postgres_rewrite_placeholders_preserves_string_literals() -> None:
    sql = "SELECT * FROM t WHERE note = 'what?' AND id = ? AND name = ?"
    assert _rewrite_placeholders(sql, 0) == (
        "SELECT * FROM t WHERE note = 'what?' AND id = $1 AND name = $2"
    )


def test_discover_tables_expands_glob_patterns(tmp_path: Path) -> None:
    async def _run() -> None:
        db_path = tmp_path / "glob.db"
        with sqlite3.connect(db_path) as raw:
            raw.execute("CREATE TABLE wp_posts (id INTEGER PRIMARY KEY, body TEXT)")
            raw.execute("CREATE TABLE wp_users (id INTEGER PRIMARY KEY, name TEXT)")
            raw.execute("CREATE TABLE other_table (id INTEGER PRIMARY KEY, val TEXT)")

        settings = VindexSettings(
            database=DatabaseConfig(type="sqlite", database=str(db_path)),
            scan=ScanConfig(tables=["wp_*"], exclude_tables=["wp_users"], modules=["sql"]),
        )
        scanner = Scanner(settings, use_cache=False)
        await scanner.connect()
        try:
            specs = await scanner.discover_tables()
            assert [s.name for s in specs] == ["wp_posts"]
        finally:
            await scanner.close()

    asyncio.run(_run())


def test_html_handler_batch_trim_keeps_highest_severity(tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    handler = HTMLHandler(str(out), max_findings=2)
    for i, sev in enumerate(["LOW", "INFO", "CRITICAL", "MEDIUM", "HIGH"]):
        handler.write_match(
            RuleMatch(
                rule_id=f"r{i}",
                rule_type="SIGMA_MEMORY",
                rule_name=f"rule-{sev}",
                severity=sev,
                table="wp_options",
                row_pk=i + 1,
            )
        )
    handler.finalize()
    assert [r["rule_name"] for r in handler._db_rows] == ["rule-CRITICAL", "rule-HIGH"]
    html = out.read_text(encoding="utf-8")
    assert "rule-CRITICAL" in html
    assert "rule-HIGH" in html


def test_log_scanner_handles_truncated_gzip(tmp_path: Path) -> None:
    async def _run() -> None:
        gz_path = tmp_path / "truncated.log.gz"
        compressed = gzip.compress(
            b'127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 10\n'
        )
        gz_path.write_bytes(compressed[:-8])

        settings = VindexSettings(
            scan=ScanConfig(modules=["logs"]),
            logs=LogsConfig(paths=[str(gz_path)], format="auto"),
        )
        scanner = LogScanner(settings, SigmaEngine(mode="memory"), [], None)
        results = await scanner.scan()
        assert len(results) == 1
        assert results[0].errors

    asyncio.run(_run())


def test_sqlite_keyset_pagination_and_checkpoint_resume(tmp_path: Path) -> None:
    async def _run() -> None:
        db_path = tmp_path / "keyset.db"
        with sqlite3.connect(db_path) as raw:
            raw.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
            raw.executemany(
                "INSERT INTO items (id, val) VALUES (?, ?)",
                [(i, f"row-{i}") for i in range(1, 8)],
            )

        db = SQLiteDatabase()
        conn = await db.connect(f"sqlite:///{db_path}")
        try:
            batches = []
            async for batch in db.stream_table(
                conn, "items", batch_size=3, pk_column="id"
            ):
                batches.append(([r["id"] for r in batch.rows], batch.offset))
            assert batches == [([1, 2, 3], 0), ([4, 5, 6], 3), ([7], 6)]

            resumed = []
            async for batch in db.stream_table(
                conn,
                "items",
                batch_size=3,
                checkpoint={"last_pk": 3, "last_offset": 3},
                pk_column="id",
            ):
                resumed.append([r["id"] for r in batch.rows])
            assert resumed == [[4, 5, 6], [7]]
        finally:
            await conn.close()

    asyncio.run(_run())


def test_file_scanner_lazy_hash_on_match_without_hash_iocs(tmp_path: Path) -> None:
    from vindex.config import FilesConfig
    from vindex.core.file_scanner import FileScanner
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    async def _run() -> None:
        target = tmp_path / "note.txt"
        target.write_text("contact evil.example.com now", encoding="utf-8")

        settings = VindexSettings(
            scan=ScanConfig(modules=["files"]),
            files=FilesConfig(paths=[str(tmp_path)], hash_matching=True),
        )
        matcher = IOCMatcher(
            [IOCEntry(type=IOCType.DOMAIN, value="evil.example.com", source="test")]
        )
        scanner = FileScanner(settings, [], matcher)
        assert scanner._active_hash_types == set()
        try:
            result = await scanner.scan()
        finally:
            scanner.close()
        assert len(result.matches) == 1
        assert result.matches[0].row_pk  # sha256 computed lazily on hit

    asyncio.run(_run())

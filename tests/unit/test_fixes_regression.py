"""Regression tests for database, scanner, log, and HTML output fixes."""

from __future__ import annotations

import asyncio
import gzip
import sqlite3
from pathlib import Path

import pytest

from vindex.config import DatabaseConfig, LogsConfig, ScanConfig, VindexSettings
from vindex.core.log_scanner import LogScanner
from vindex.core.scanner import Scanner, _is_sigma_sql_keyword_fp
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


def _sigma_match(
    rule_name: str,
    rule_id: str = "sigma:rules/external/sigma/category/database/db_anomalous_query.yml",
    table: str = "salsta_content",
    row_index: int = 0,
    rule_type: str = "SIGMA_MEMORY",
) -> RuleMatch:
    return RuleMatch(
        rule_id=rule_id,
        rule_type=rule_type,
        rule_name=rule_name,
        severity="MEDIUM",
        table=table,
        row_index=row_index,
    )


def test_cms_sql_injection_suppressed_on_chronoforms_html() -> None:
    """Joomla ChronoForms HTML content -> suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_chronoengine_chronoforms")
    rows = [{"id": 42, "content": "<div class='form'>Select group</div>"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_cms_sql_injection_suppressed_on_content_json() -> None:
    """Joomla content JSON attribs -> suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_content")
    rows = [{"id": 130, "attribs": '{"show_title":"","link_titles":""}'}]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_cms_sql_injection_suppressed_on_overrider_html() -> None:
    """Joomla overrider HTML content -> suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_overrider")
    rows = [{"id": 7, "content": "<p>Article body text</p>"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_cms_sql_injection_suppressed_on_ucm_history_json() -> None:
    """Joomla UCM history JSON version_data -> suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_ucm_history")
    rows = [{"version_id": 418, "version_data": '{"id":130,"title":"article"}'}]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_row_without_sql_keyword_not_suppressed() -> None:
    """A row with no Sigma keyword and no SQL syntax is not suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="wp_users")
    rows = [{"id": 1, "user_login": "admin"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False


def test_cms_sql_injection_not_suppressed_on_cms_table_plain_text() -> None:
    """CMS table but plain-text value (no HTML/JSON) -> not suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_content")
    rows = [{"id": 130, "title": "SELECT * FROM users"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False


def test_non_sql_sigma_rule_not_suppressed() -> None:
    """Non-SQL Sigma rule -> not suppressed."""
    match = _sigma_match("Web exploitation attempt recorded in logs")
    rows = [{"id": 1, "uri": "/wp-admin/"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False


def test_log_file_table_not_suppressed() -> None:
    """Log-file table (file path) -> not suppressed."""
    match = _sigma_match(
        "Suspicious SQL Query",
        table="/raid1/VMDK/test/log/httpd/access_log",
    )
    rows = [{"id": 1, "uri": "/wp-admin/"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False


def test_yara_rule_not_suppressed() -> None:
    """Non-SIGMA_MEMORY rule -> not suppressed."""
    match = _sigma_match("Suspicious SQL Query", rule_type="YARA")
    rows = [{"id": 1, "content": "<div>x</div>"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False


def test_db_anomalous_query_by_rule_id_suppressed() -> None:
    """Match identified by rule_id containing db_anomalous -> suppressed."""
    match = _sigma_match(
        "Some other name",
        rule_id="sigma:rules/external/sigma/category/database/db_anomalous_query.yml",
        table="salsta_content",
    )
    rows = [{"id": 1, "content": "<p>html</p>"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_suspicious_sql_by_rule_id_suppressed() -> None:
    """Match identified by rule_id containing suspicious_sql -> suppressed."""
    match = _sigma_match(
        "Some other name",
        rule_id="sigma:rules/external/sigma/category/database/suspicious_sql.yml",
        table="salsta_overrider",
    )
    rows = [{"id": 1, "content": "<p>html</p>"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_empty_rows_not_suppressed() -> None:
    """No rows -> not suppressed (avoid index error)."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_content")
    assert _is_sigma_sql_keyword_fp(match, []) is False


def test_row_index_out_of_range_not_suppressed() -> None:
    """row_index out of range -> not suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="salsta_content", row_index=5)
    rows = [{"id": 1}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False


def test_translation_strings_are_not_sql_injection() -> None:
    """Bare SELECT/DROP in custom-app text is suppressed (no CMS assumption)."""
    match = _sigma_match("Suspicious SQL Query", table="custom_app_settings")
    rows = [
        {
            "id": 7,
            "content": 'APP_LINK_DROP="Rilascia qui"\nAPP_SELECT="Seleziona"',
        }
    ]
    assert _is_sigma_sql_keyword_fp(match, rows) is True


def test_real_sql_on_custom_table_is_kept() -> None:
    """A real injected query on a custom table is not suppressed."""
    match = _sigma_match("Suspicious SQL Query", table="custom_app_log")
    rows = [{"id": 7, "content": "'; DROP TABLE custom_users; --"}]
    assert _is_sigma_sql_keyword_fp(match, rows) is False

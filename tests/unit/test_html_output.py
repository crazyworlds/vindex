"""Unit tests for the HTML output handler."""

from __future__ import annotations

import re

from vindex.models import RuleMatch
from vindex.output.html import HTMLHandler


def _sample() -> RuleMatch:
    return RuleMatch(
        rule_id="sigma:rules/internal/generic/webshell.yml",
        rule_type="SIGMA_MEMORY",
        rule_name="Web Shell Marker",
        severity="CRITICAL",
        tags=["attack.t1505.003"],
        matched_data={"post_content": "<?php system($_GET['c']); ?>"},
        row_pk=42,
        table="wp_posts",
    )


def test_self_contained_and_server_rendered(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    # No external resources: fully offline. The inline SVG carries an xmlns
    # namespace URI (not a fetched resource), so check for actual external
    # references (script/link/img src, CSS url(), @import) instead of any
    # "http" substring.
    assert "<script src" not in html
    assert 'href="http' not in html and "href='http" not in html
    assert 'src="http' not in html and "src='http" not in html
    assert "url(http" not in html
    assert "@import" not in html
    # The finding is rendered server-side (readable without JavaScript).
    assert 'class="finding"' in html
    # Branding: header icon mark + inline base64 favicon.
    assert 'class="brand"' in html
    assert 'rel="icon"' in html and "base64," in html
    assert "Web Shell Marker" in html
    # A reproducible locator query is present.
    assert "SELECT * FROM `wp_posts` WHERE `id` = 42;" in html


def test_no_search_or_useless_dropdowns(tmp_path):
    """Search and the rule-type/table dropdowns were removed."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'id="textFilter"' not in html
    assert 'id="typeFilter"' not in html
    assert 'id="tableFilter"' not in html
    # Open/close-all controls are present.
    assert 'id="openAll"' in html
    assert 'id="closeAll"' in html


def test_panels_closed_by_default(tmp_path):
    """Every collapsible panel is closed initially (no ``open`` attribute)."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # <details> tags exist for locator + evidence, none open by default.
    assert html.count("<details") == 2
    assert "<details open" not in html
    assert "details class=\"block loc\"" in html
    assert "details class=\"block ev\"" in html


def test_evidence_is_the_query_result(tmp_path):
    """Evidence shows the detected row (result of the locator), not rule specs."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="x",
            rule_type="PYTHON",
            rule_name="thing",
            severity="HIGH",
            matched_data={"version": "2.9.61", "fixed_in": "2.9.99.5"},
            row_pk=7,
            table="t",
            meta={
                "pk_columns": ["id"],
                "row_data": {"id": 7, "title": "Admin", "version": "2.9.61"},
            },
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # The evidence panel is labelled as the query result and shows the row.
    assert "result of the query" in html
    assert "Admin" in html
    # The rule's own "fixed_in" spec is NOT presented as evidence.
    assert "fixed_in" not in html


def test_evidence_falls_back_to_matched_content(tmp_path):
    """File/log rules (no row_data) show the matched content as evidence."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="yara:1",
            rule_type="YARA",
            rule_name="webshell",
            severity="HIGH",
            matched_data={"match": "$a"},
            table="/var/www/x.php",
            row_pk="abc123",
            meta={"file": "/var/www/x.php", "sha256": "abc123"},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "matched content" in html
    assert "File: /var/www/x.php" in html
    assert "SHA-256: abc123" in html
    # No bogus SQL query for a file finding.
    assert "SELECT * FROM" not in html


def test_summary_counts(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.write_match(
        RuleMatch(
            rule_id="ioc:1",
            rule_type="IOC",
            rule_name="Bad IP",
            severity="HIGH",
            table="access_log",
            row_pk=7,
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert '<div class="n">2</div><div class="l">Total findings</div>' in html
    assert '<div class="card crit"><div class="n">1</div>' in html
    assert '<div class="card high"><div class="n">1</div>' in html


def test_evidence_is_html_escaped(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="x",
            rule_type="DSL",
            rule_name="evil",
            severity="LOW",
            matched_data={"v": "</script><script>alert(1)</script>"},
            table="t",
            row_pk=1,
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # The raw closing tag must not appear; it is escaped in the evidence cell.
    assert "<script>alert(1)</script>" not in html
    assert "&lt;/script&gt;" in html


def test_locator_uses_composite_and_schema(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="x",
            rule_type="DSL",
            rule_name="composite",
            severity="LOW",
            matched_data={"a": 1},
            table="t",
            row_pk={"id": 5, "sub": "x"},
            meta={"schema": "app", "pk_columns": ["id", "sub"]},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # The query is HTML-escaped in the markup (quotes -> &#x27;) but renders and
    # copies as a valid statement.
    assert "SELECT * FROM `app`.`t` WHERE `id` = 5 AND `sub` = &#x27;x&#x27;;" in html


def test_empty_scan(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.finalize()
    html = p.read_text(encoding="utf-8")
    assert "No findings were produced by this scan." in html
    assert re.search(r'<div class="n">0</div><div class="l">Total findings</div>', html)


def test_html_is_the_default_output(tmp_path, monkeypatch):
    """With no handlers configured, the scanner falls back to an HTML report."""

    import asyncio

    from vindex.config import OutputConfig, VindexSettings
    from vindex.core.scanner import Scanner
    from vindex.output.html import HTMLHandler

    monkeypatch.chdir(tmp_path)
    settings = VindexSettings(output=OutputConfig())
    scanner = Scanner(settings, use_cache=False)

    asyncio.run(scanner.setup_output())

    assert len(scanner.output_handlers) == 1
    assert isinstance(scanner.output_handlers[0], HTMLHandler)


def test_origin_filter_for_db_files_and_logs(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="sigma:db",
            rule_type="SIGMA_MEMORY",
            rule_name="db hit",
            severity="HIGH",
            table="wp_options",
            row_pk=1,
        )
    )
    handler.write_match(
        RuleMatch(
            rule_id="yara:file",
            rule_type="YARA",
            rule_name="file hit",
            severity="HIGH",
            table="/var/www/shell.php",
            row_pk="abc",
            meta={"module": "files", "file": "/var/www/shell.php"},
        )
    )
    handler.write_match(
        RuleMatch(
            rule_id="ioc:log",
            rule_type="IOC",
            rule_name="log hit",
            severity="LOW",
            table="/var/log/access.log",
            row_pk=3,
            meta={"module": "logs", "file": "/var/log/access.log"},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'data-origin="db"' in html
    assert 'data-origin="files"' in html
    assert 'data-origin="logs"' in html
    assert 'class="originbox" value="db"' in html
    assert 'class="originbox" value="files"' in html
    assert 'class="originbox" value="logs"' in html

def test_report_shows_scan_coverage(tmp_path):
    from vindex.models import ScanResult

    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.write_result(
        ScanResult(
            table="wp_posts",
            schema=None,
            rows_scanned=391,
            columns_scanned=24,
        )
    )
    handler.write_result(
        ScanResult(
            table="files",
            schema=None,
            rows_scanned=31259,
            bytes_scanned=12_348_000_000,
            duration=306.3,
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "Items scanned" in html
    assert "31,259" in html  # files
    assert "1" in html and "Tables" in html
    assert "24" in html and "Table columns" in html
    assert "11.5 GB" in html
    assert "Top rules" in html

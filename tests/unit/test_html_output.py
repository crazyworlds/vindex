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
    # "http" substring. The only external hrefs allowed are the inert project
    # links (hero logo + footer); hyperlinks, not fetched resources.
    assert "<script src" not in html
    assert 'src="http' not in html and "src='http" not in html
    assert "url(http" not in html
    assert "@import" not in html
    external_hrefs = re.findall(r'href="(https?://[^"]+)"', html)
    assert set(external_hrefs) == {"https://github.com/crazyworlds/vindex"}
    # The finding is rendered server-side (readable without JavaScript).
    assert 'class="finding"' in html
    # Branding: header icon mark + inline base64 favicon.
    assert 'class="brand"' in html
    assert 'rel="icon"' in html and "base64," in html
    assert "Web Shell Marker" in html
    # A reproducible locator query is present.
    assert "SELECT * FROM `wp_posts` WHERE `id` = 42;" in html


def test_search_and_rule_filter_present(tmp_path):
    """A live text search and a rule-name filter are available; the noisy
    rule-type/table dropdowns stay removed."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'id="textFilter"' in html
    assert 'id="ruleFilter"' in html
    # The old rule-type/table dropdowns are still gone.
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


def test_default_output_is_html_jsonl_and_csv(tmp_path, monkeypatch):
    """With no handlers configured, the scanner emits HTML plus complete
    JSONL and CSV streams (so every finding is always available)."""

    import asyncio

    from vindex.config import OutputConfig, VindexSettings
    from vindex.core.scanner import Scanner
    from vindex.output.csv import CSVHandler
    from vindex.output.html import HTMLHandler
    from vindex.output.jsonl import JSONLHandler

    monkeypatch.chdir(tmp_path)
    settings = VindexSettings(output=OutputConfig())
    scanner = Scanner(settings, use_cache=False)

    asyncio.run(scanner.setup_output())

    types = {type(h) for h in scanner.output_handlers}
    assert HTMLHandler in types
    assert JSONLHandler in types
    assert CSVHandler in types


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


def _log_match(rule: str, client: str, path: str, line_no: int) -> RuleMatch:
    return RuleMatch(
        rule_id=f"sigma:{rule}",
        rule_type="SIGMA_MEMORY",
        rule_name="scanner user agent",
        severity="LOW",
        table="/var/log/access.log",
        row_pk=line_no,
        meta={
            "module": "logs",
            "file": "/var/log/access.log",
            "line": line_no,
            "remote_addr": client,
            "path": path,
        },
        matched_data={"line": f"{client} GET {path}"},
    )


def test_log_findings_are_grouped_per_rule_and_client(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for i, path in enumerate(("/a", "/b", "/c"), start=1):
        handler.write_match(_log_match("scanner", "10.0.0.1", path, i))
    handler.write_match(_log_match("scanner", "10.0.0.2", "/d", 4))
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # One group for the client with three hits; the other stays individual.
    assert html.count('class="finding group"') == 1
    assert 'data-count="3"' in html and 'data-count="1"' in html
    assert "3 findings" in html
    assert "3 distinct targets" in html
    # The grouped lines stay available as samples with their locators.
    assert "/var/log/access.log:1" in html
    assert "Showing the first 3 of 3 lines" not in html


def test_single_log_finding_is_not_grouped(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_log_match("scanner", "10.0.0.1", "/a", 1))
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'class="finding group"' not in html
    assert 'data-count="1"' in html


def test_log_group_without_client_groups_by_file(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for i in (1, 2):
        handler.write_match(
            RuleMatch(
                rule_id="sigma:error",
                rule_type="SIGMA_MEMORY",
                rule_name="error log",
                severity="MEDIUM",
                table="/var/log/error.log",
                row_pk=i,
                meta={"module": "logs", "file": "/var/log/error.log", "line": i},
                matched_data={"line": "redirect limit exceeded"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.count('class="finding group"') == 1
    assert "2 findings" in html


def test_identical_file_content_is_grouped_by_sha256(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for path in ("/var/www/a/shell.php", "/var/www/b/shell.php"):
        handler.write_match(
            RuleMatch(
                rule_id="yara:webshell",
                rule_type="YARA",
                rule_name="webshell",
                severity="HIGH",
                table=path,
                row_pk="deadbeef",
                meta={
                    "module": "files",
                    "file": path,
                    "sha256": "deadbeef",
                },
                matched_data={"file": path, "sha256": "deadbeef"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.count('class="finding group"') == 1
    assert "2 files" in html
    assert "sha256 deadbeef" in html
    # Both paths remain listed in the group.
    assert "/var/www/a/shell.php" in html
    assert "/var/www/b/shell.php" in html


def test_db_findings_group_by_rule_and_table(tmp_path):
    """Database rows from the same rule and table collapse into one summary
    card listing the affected rows instead of one card per primary key."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for pk in (1, 2):
        handler.write_match(
            RuleMatch(
                rule_id="sigma:db",
                rule_type="SIGMA_MEMORY",
                rule_name="db hit",
                severity="HIGH",
                table="wp_options",
                row_pk=pk,
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.count('class="finding group"') == 1
    assert "2 grouped" in html
    assert "2 rows in" in html
    # Both primary keys stay available in the summary table.
    assert "<td class='mono'>1</td>" in html
    assert "<td class='mono'>2</td>" in html


def test_single_db_row_is_not_grouped(tmp_path):
    """A lone database row stays an individual finding with its locator."""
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
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'class="finding group"' not in html
    assert "SELECT * FROM `wp_options` WHERE `id` = 1;" in html


def test_duration_reflects_longest_module_and_file_stage(tmp_path):
    """Global Duration is the longest module (logs); file stage/throughput use
    the file-module duration only."""
    from vindex.models import ScanResult

    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    # Files took 306s; logs took 3600s (the real bottleneck). Modules run
    # concurrently, so the wall-clock Duration must be 3600s, not 306s.
    handler.write_result(
        ScanResult(
            table="files",
            schema=None,
            rows_scanned=1000,
            bytes_scanned=1_048_576,  # 1 MiB
            duration=306.0,
        )
    )
    handler.write_result(
        ScanResult(
            table="logs",
            schema=None,
            rows_scanned=5000,
            duration=3600.0,
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # Global Duration card shows the longest module (3600s).
    assert '<div class="n">3600s</div>' in html or "3600s" in html
    # File stage shows the file-module duration (306s), not 3600s.
    assert "306s" in html
    assert "file stage" in html
    # File throughput = 1 MiB / 306s, not 1 MiB / 3600s.
    assert "0.0 MB/s" in html  # 1/306 rounds to 0.0


def test_html_truncates_findings_with_banner(tmp_path):
    """A capped report keeps the most severe findings and shows a banner."""
    p = tmp_path / "r.html"
    handler = HTMLHandler(str(p), max_findings=2)
    for i in range(5):
        handler.write_match(
            RuleMatch(
                rule_id=f"x{i}",
                rule_type="YARA",
                rule_name=f"rule {i}",
                severity="HIGH",
                table="t",
                row_pk=i,
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "Report truncated" in html
    assert "3 omitted" in html
    # Totals still reflect all findings.
    assert '<div class="n">5</div><div class="l">Total findings</div>' in html


def test_nested_values_are_clipped(tmp_path):
    """Oversized nested values are truncated so the report stays bounded."""
    p = tmp_path / "r.html"
    handler = HTMLHandler(str(p))
    big = "A" * 5000
    handler.write_match(
        RuleMatch(
            rule_id="x",
            rule_type="PYTHON",
            rule_name="big value",
            severity="HIGH",
            table="t",
            row_pk=1,
            matched_data={"blob": big, "nested": {"deep": big}},
            meta={"module": "db", "row_data": {"col": big}},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "A" * 3000 not in html


def test_row_data_not_duplicated_in_meta(tmp_path):
    p = tmp_path / "r.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="x",
            rule_type="PYTHON",
            rule_name="dup",
            severity="HIGH",
            table="t",
            row_pk=1,
            meta={"module": "db", "row_data": {"secret": "UNIQUE_ROW_MARKER"}},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # Stored once (evidence), not also embedded inside the meta block.
    assert html.count("UNIQUE_ROW_MARKER") == 1


def test_file_matched_by_multiple_rules_is_one_asset_card(tmp_path):
    """A file hit by several rules renders as one asset card listing every
    rule and summing the matches (asset-centric dedup)."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for rule_id, rule_name in (
        ("yara:webshell", "WEBSHELL_PHP_OBFUSC"),
        ("yara:malfunctions", "php_malfunctions"),
    ):
        handler.write_match(
            RuleMatch(
                rule_id=rule_id,
                rule_type="YARA",
                rule_name=rule_name,
                severity="HIGH",
                table="/var/www/cache.php",
                row_pk="deadbeef",
                meta={
                    "module": "files",
                    "file": "/var/www/cache.php",
                    "sha256": "deadbeef",
                },
                matched_data={"file": "/var/www/cache.php"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.count('class="finding group asset"') == 1
    assert "2 rules" in html
    assert "WEBSHELL_PHP_OBFUSC" in html
    assert "php_malfunctions" in html
    assert "2 matches" in html


def test_db_row_matched_by_multiple_rules_is_one_asset_card(tmp_path):
    """A database row hit by several rules is one asset card, not one per rule."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for rule_id, rule_name in (("sigma:a", "Rule A"), ("sigma:b", "Rule B")):
        handler.write_match(
            RuleMatch(
                rule_id=rule_id,
                rule_type="SIGMA_MEMORY",
                rule_name=rule_name,
                severity="HIGH",
                table="wp_users",
                row_pk=5,
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.count('class="finding group asset"') == 1
    assert "2 rules" in html
    assert "Rule A" in html and "Rule B" in html


def test_target_and_host_in_header(tmp_path):
    """Scanned target path and hostname appear in the report header."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p), target="/raid1/VMDK/test/", host="client-01")
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "hero-meta" in html
    assert "client-01" in html
    assert "/raid1/VMDK/test/" in html


def test_grouped_log_sample_has_fallback_when_line_missing(tmp_path):
    """Aggregated findings without ``matched_data.line`` still show sample
    text instead of an empty ``<pre class="val"></pre>``."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for i in (1, 2):
        handler.write_match(
            RuleMatch(
                rule_id="sigma:recon",
                rule_type="SIGMA_MEMORY",
                rule_name="recon",
                severity="LOW",
                table="/var/log/access.log",
                row_pk=i,
                meta={
                    "module": "logs",
                    "file": "/var/log/access.log",
                    "line": i,
                    "remote_addr": "192.168.1.54",
                    "path": "/admin",
                },
                matched_data={"log_format": "apache"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert '<pre class="val"></pre>' not in html
    # The fallback renders the matched content (log_format) in the sample box.
    assert "log_format" in html


def test_rule_dropdown_populates_from_rendered_findings(tmp_path):
    """The rule dropdown is filled client-side from the findings' data-rule
    attributes, so it still works when the server-rendered summary list is
    empty/partial (standalone single-file report, no backend)."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="yara:webshell",
            rule_type="YARA",
            rule_name="WEBSHELL_PHP",
            severity="HIGH",
            table="/var/www/x.php",
            row_pk="abc",
            meta={"module": "files", "file": "/var/www/x.php", "sha256": "abc"},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # The inline script repopulates the select from data-rule on load.
    assert "ruleFilter.appendChild" in html
    assert "data-rule" in html
    # No backend dependency: everything is inline (the only external hrefs
    # are the inert project links on the logo and in the footer).
    assert 'src="http' not in html
    assert set(re.findall(r'href="(https?://[^"]+)"', html)) <= {
        "https://github.com/crazyworlds/vindex"
    }


def test_asset_title_separator_is_not_double_escaped(tmp_path):
    """The middle-dot separator renders as a real character, not &amp;middot;."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for rid, name in (("yara:a", "RULE_A"), ("yara:b", "RULE_B")):
        handler.write_match(
            RuleMatch(
                rule_id=rid,
                rule_type="YARA",
                rule_name=name,
                severity="HIGH",
                table="/var/www/cache.php",
                row_pk="deadbeef",
                meta={"module": "files", "file": "/var/www/cache.php", "sha256": "deadbeef"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "&amp;middot;" not in html
    assert "\u00b7" in html


def test_aggregated_log_sample_renders_sample_lines_not_raw_json(tmp_path):
    """Aggregated samples show the captured lines, not a JSON dict dump."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for pk in (1, 2):
        handler.write_match(
            RuleMatch(
                rule_id="sigma:recon",
                rule_type="SIGMA_MEMORY",
                rule_name="recon",
                severity="LOW",
                table="/var/log/access.log",
                row_pk=pk,
                meta={"module": "logs", "file": "/var/log/access.log", "line": pk},
                matched_data={
                    "log_format": "apache",
                    "occurrences": 41,
                    "sample_lines": [
                        '192.168.1.54 - - "GET /admin HTTP/1.1" 404',
                        '192.168.1.54 - - "GET /setup HTTP/1.1" 404',
                    ],
                },
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "GET /admin HTTP/1.1" in html
    assert "{&quot;log_format&quot;" not in html

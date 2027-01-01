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
        table="app_posts",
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
    assert "SELECT * FROM `app_posts` WHERE `id` = 42;" in html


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
            table="app_options",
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
            table="app_posts",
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
                table="app_options",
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
            table="app_options",
            row_pk=1,
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'class="finding group"' not in html
    assert "SELECT * FROM `app_options` WHERE `id` = 1;" in html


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
                table="app_users",
                row_pk=5,
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert html.count('class="finding group asset"') == 1
    assert "2 rules" in html
    assert "Rule A" in html and "Rule B" in html


def test_target_and_host_in_header(tmp_path):
    """Scanned target path, hostname and scan id appear in the report header."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(
        str(p),
        target="/evidence/",
        host="client-01",
        scan_id="9378e410-83c5-478d-82a4-154fbbd1e004",
    )
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "hero-meta" in html
    assert "Scan ID" in html
    assert "9378e410-83c5-478d-82a4-154fbbd1e004" in html
    assert "client-01" in html
    assert "/evidence/" in html


def test_rule_dropdowns_are_alphabetical_and_exclude_has_text_filter(tmp_path):
    """Both rule lists are alphabetical and the exclude-rules drawer offers a
    live text filter to find a rule in large scans."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for index, name in enumerate(("Zeta rule", "alpha rule", "Beta rule"), start=1):
        handler.write_match(
            RuleMatch(
                rule_id=f"yara:{index}",
                rule_type="YARA",
                rule_name=name,
                severity="HIGH",
                table=f"/var/www/{index}.php",
                row_pk=index,
                meta={
                    "module": "files",
                    "file": f"/var/www/{index}.php",
                    "sha256": f"h{index}",
                },
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    rule_select = html.split('<select id="ruleFilter">', 1)[1].split("</select>", 1)[0]
    rule_opts = re.findall(r'<option value="([^"]*)"', rule_select)
    assert rule_opts == ["", "alpha rule", "Beta rule", "Zeta rule"]
    exclude_select = html.split('<select id="excludeRules"', 1)[1].split(
        "</select>", 1
    )[0]
    exclude_opts = re.findall(r'<option value="([^"]*)"', exclude_select)
    assert exclude_opts == ["alpha rule", "Beta rule", "Zeta rule"]
    assert 'id="excludeRuleSearch"' in html
    assert "filterExcludeRules" in html
    assert "sortSelectOptions(ruleFilter, true)" in html
    assert "sortSelectOptions(excludeRules, false)" in html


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


def test_ioc_finding_has_details_and_exclusion_controls(tmp_path):
    """IOC findings expose indicator/source/feed metadata and carry the
    interactive exclusion controls used by the report triage panel."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="ioc:domain:evil.example",
            rule_type="IOC",
            rule_name="evil.example",
            severity="HIGH",
            tags=["c2", "botnet"],
            origin="logs",
            table="/var/log/access.log",
            row_pk=7,
            meta={
                "module": "logs",
                "file": "/var/log/access.log",
                "line": 7,
                "source": "feed:threatfox",
                "ioc_type": "domain",
                "ioc_value": "evil.example",
                "ioc_tags": ["c2", "botnet"],
                "matched_column": "line",
                "ioc_meta": {"port": 443, "status": "online"},
            },
            matched_data={"line": "GET /evil.example HTTP/1.1"},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # Rich IOC info.
    assert "IOC domain" in html
    assert "source feed:threatfox" in html
    assert "IOC details" in html
    assert "Matched field" in html
    assert "Feed \u00b7 port" in html and "443" in html
    assert "IOC findings by type" in html
    assert "IOC findings by source" in html
    assert "Top IOC indicators" in html
    # Interactive exclusion controls (per IOC + global hide + export panel).
    assert 'class="iocbox"' in html
    assert 'data-ioc-key="domain:evil.example"' in html
    assert 'data-ioc-type="domain"' in html
    assert 'data-ioc-value="evil.example"' in html
    assert 'data-ioc-source="feed:threatfox"' in html
    assert "Exclude IOC" in html
    assert 'id="hideIocs"' in html
    assert 'id="iocPanel"' in html
    assert 'id="iocCopy"' in html
    assert 'id="iocRestore"' in html
    assert 'id="excludeRules" multiple' in html
    assert 'id="ruleExcludedCount"' in html
    assert "whitelistCsv" in html
    assert "localStorage" in html


def test_ransomware_and_pseudo_results_are_not_counted_as_db_tables(tmp_path):
    """A files/logs/EVTX scan with the ransomware pass must not show a
    database table; ransomware keeps its own origin and stats."""
    from vindex.models import ScanResult

    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="ransomware:note:abc",
            rule_type="RANSOMWARE",
            rule_name="Ransom note recognized",
            severity="HIGH",
            origin="ransomware",
            table="/evidence",
            row_pk="abc",
            meta={"path": "/evidence/README.txt", "sha256": "abc"},
            matched_data={"path": "/evidence/README.txt"},
        )
    )
    handler.write_result(
        ScanResult(table="ransomware", schema=None, rows_scanned=756_662)
    )
    handler.write_result(
        ScanResult(table="correlation", schema=None, rows_scanned=0)
    )
    handler.write_result(ScanResult(table="db_object", schema=None, rows_scanned=0))
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert '<div class="n">0</div><div class="l">Tables</div>' in html
    assert '<div class="n">0</div><div class="l">Table columns</div>' in html
    assert "Ransomware files inspected" in html
    assert "756,662" in html
    assert 'data-origin="ransomware"' in html
    assert 'class="originbox" value="ransomware"' in html
    assert "Ransomware" in html


def test_scan_target_is_summarized_when_many_paths(tmp_path):
    """The report header target does not dump every path when there are many."""
    from vindex.config import VindexSettings
    from vindex.core.scanner import Scanner

    paths = [f"/evidence/file_{index}.evtx" for index in range(10)]
    settings = VindexSettings.model_validate(
        {
            "scan": {"modules": ["files", "logs", "evtx"]},
            "files": {"paths": ["/data/a", "/data/b", "/data/c", "/data/d"]},
            "logs": {"paths": ["/logs/a.log", "/logs/b.log"]},
            "evtx": {"paths": paths},
        }
    )
    scanner = Scanner(settings, use_cache=False)
    target = scanner._scan_target()
    assert "/evidence/file_0.evtx" in target
    assert "/evidence/file_9.evtx" not in target
    assert "… (+7 more)" in target
    assert "/data/d" not in target
    assert "… (+1 more)" in target


def test_multiple_rules_can_be_selected_for_exclusion(tmp_path):
    """The report offers a multi-select rule exclusion list; asset-card
    reasons carry their own rule name so one rule can be hidden while the
    other reasons on the same asset stay visible."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for rid, name in (("yara:a", "RULE_A"), ("yara:b", "RULE_B")):
        handler.write_match(
            RuleMatch(
                rule_id=rid,
                rule_type="YARA",
                rule_name=name,
                severity="HIGH",
                table="/var/www/x.php",
                row_pk="deadbeef",
                meta={"module": "files", "file": "/var/www/x.php", "sha256": "deadbeef"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'id="excludeRules" multiple' in html
    # Both rule names are available as exclusion options.
    assert '<option value="RULE_A">RULE_A (1)</option>' in html
    assert '<option value="RULE_B">RULE_B (1)</option>' in html
    # Asset-card reason blocks expose their rule name for selective exclusion.
    assert 'data-rule-name="RULE_A"' in html
    assert 'data-rule-name="RULE_B"' in html
    assert "excludedRules" in html
    assert "localStorage" in html


def test_grouped_ioc_card_is_markable_for_exclusion(tmp_path):
    """A grouped IOC card carries the IOC key on the article and the header
    control, so excluding it hides the whole group."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    for line_no in (1, 2):
        handler.write_match(
            RuleMatch(
                rule_id="ioc:ipv4:1.2.3.4",
                rule_type="IOC",
                rule_name="1.2.3.4",
                severity="HIGH",
                origin="logs",
                table="/var/log/access.log",
                row_pk=line_no,
                meta={
                    "module": "logs",
                    "file": "/var/log/access.log",
                    "line": line_no,
                    "remote_addr": "10.0.0.1",
                    "source": "feed:test",
                    "ioc_type": "ipv4",
                    "ioc_value": "1.2.3.4",
                },
                matched_data={"line": f"GET /?ip=1.2.3.4 #{line_no}"},
            )
        )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'class="finding group"' in html
    assert 'data-rule-type="IOC"' in html
    assert 'data-ioc-key="ipv4:1.2.3.4"' in html
    assert 'data-ioc-count="2"' in html
    assert "IOC details" in html


def test_evtx_coverage_stats_and_finding_data(tmp_path):
    """EVTX coverage is reported as EVTX (not a database table) and findings
    carry channel/EventID plus the flattened event fields as evidence."""
    from datetime import UTC, datetime

    from vindex.models import ScanResult

    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="sigma:cmd",
            rule_type="SIGMA_MEMORY",
            rule_name="cmd process creation",
            severity="HIGH",
            table="/evidence/security.evtx",
            row_pk=42,
            origin="evtx",
            timestamp=datetime(2026, 12, 18, 16, 40, 38, tzinfo=UTC),
            meta={
                "module": "evtx",
                "file": "/evidence/security.evtx",
                "record_number": 42,
                "channel": "Security",
                "event_id": "4688",
            },
            matched_data={
                "file": "/evidence/security.evtx",
                "record_number": 42,
                "channel": "Security",
                "event_id": "4688",
                "fields": {"Image": r"C:\Windows\System32\cmd.exe", "User": "alice"},
            },
        )
    )
    handler.write_result(
        ScanResult(
            table="evtx",
            schema=None,
            rows_scanned=1250,
            files_scanned=2,
            bytes_scanned=2 * 1024 * 1024,
            duration=4.0,
        )
    )
    handler.write_result(
        ScanResult(table="exports", schema=None, rows_scanned=900)
    )
    handler.write_result(
        ScanResult(table="external:wazuh.csv", schema=None, rows_scanned=50)
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # EVTX/export/external results are not counted as database tables.
    assert '<div class="n">0</div><div class="l">Tables</div>' in html
    # Dedicated EVTX coverage stats.
    assert "EVTX files" in html and "EVTX events" in html
    assert "1,250" in html and "2.0 MB" in html
    # Export and external coverage stats.
    assert "Export events" in html and "900" in html
    assert "External events" in html and "50" in html
    # Record-level data on the finding.
    assert "channel Security" in html
    assert "EventID 4688" in html
    assert "EVTX record: 42" in html
    # Flattened fields are evidence, not a JSON blob.
    assert "cmd.exe" in html
    assert "&quot;fields&quot;" not in html
    # EVTX breakdown by channel is present.
    assert "EVTX channels" in html


def test_anomaly_and_external_findings_use_specific_locators(tmp_path):
    """Export anomalies and external-event reconciliations no longer invent a
    SQL query for a CSV/timeline file; their metrics are shown as evidence."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="anomaly:beaconing:a->b:443",
            rule_type="ANOMALY",
            rule_name="Regular repeating connection (possible beaconing)",
            severity="HIGH",
            table="fw.csv",
            origin="logs",
            meta={
                "module": "logs",
                "anomaly": "beaconing",
                "subject": "a->b:443",
                "events": 25,
                "mean_interval_s": 60.0,
                "cv": 0.01,
                "provenance": "extract: derived export",
            },
            matched_data={"subject": "a->b:443", "key": "[]"},
        )
    )
    handler.write_match(
        RuleMatch(
            rule_id="external:abc123",
            rule_type="EXTERNAL",
            rule_name="EventID 4688 not in EVTX set",
            severity="MEDIUM",
            table="/tmp/wazuh.csv",
            origin="evtx",
            meta={
                "module": "evtx",
                "source": "/tmp/wazuh.csv",
                "format": "wazuh",
                "host": "host1",
                "channel": "Security",
                "event_id": "4688",
                "count": 3,
                "reason": "present in external export, absent from EVTX set",
            },
            matched_data={"source": "/tmp/wazuh.csv", "host": "host1"},
        )
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert "SELECT * FROM" not in html
    assert "Export extract: fw.csv" in html
    assert "Subject: a-&gt;b:443" in html
    assert "mean_interval_s" in html  # anomaly metrics shown as evidence
    assert "External export: /tmp/wazuh.csv" in html
    assert "Format: wazuh" in html
    assert "Reason: present in external export, absent from EVTX set" in html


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


def test_entity_extraction_ignores_user_agent_version_as_ip():
    from vindex.output.html import _row_entity_refs

    row = {
        "origin": "logs",
        "meta": {"module": "logs", "remote_addr": "10.0.0.1"},
        "matched_data": {
            "line": (
                '192.168.10.26 - - [22/Feb/2026:16:56:33 +0100] '
                '"GET /wp-config.php HTTP/1.1" 200 203 "-" '
                '"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
                'Chrome/119.0.0.0 Safari/537.36 Edg/121.0.0.0" '
                'referer=http://198.51.100.7/'
            )
        },
    }

    refs = _row_entity_refs(row)
    ips = {value for entity_type, value, _field in refs if entity_type == "ip"}

    assert "10.0.0.1" in ips
    assert "198.51.100.7" in ips
    assert "119.0.0.0" not in ips
    assert "121.0.0.0" not in ips


def test_interactive_ui_controls_and_triage_present(tmp_path):
    """The report exposes theme toggle, severity bar, collapsible overview
    sections, sorting/triage filters, CSV export, and print styles."""
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(_sample())
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    assert 'id="themeToggle"' in html
    assert "@media print" in html
    assert 'class="sev-bar"' in html
    assert 'class="sev-seg s-crit"' in html
    assert 'data-collapse="coverageBody"' in html
    assert 'data-collapse="breakdownBody"' in html
    assert 'id="sortFilter"' in html
    assert 'id="triageFilter"' in html
    assert 'id="toggleExcludeDrawer"' in html
    assert 'id="excludeDrawer" hidden' in html
    assert 'id="critHighBtn"' in html
    assert 'id="pinFilters"' in html
    assert 'id="resetFilters"' in html
    assert 'id="exportVisibleCsv"' in html
    assert 'id="scrollTopBtn"' in html
    assert "TRIAGE_STATES" in html
    assert "vindex:triage:" in html
    assert "searchableText" in html
    assert "extractTimestampRange" in html
    assert 'data-ts-start' in html
    assert 'data-ts-end' in html


def test_log_http_chips_distribution_and_event_times(tmp_path):
    from datetime import UTC, datetime

    def row(rule_id, client, status, line, when, path="/admin", size=512):
        return RuleMatch(
            rule_id=rule_id,
            rule_type="SIGMA_MEMORY",
            rule_name="probe",
            severity="HIGH",
            origin="logs",
            table="/var/log/access.log",
            row_pk=line,
            timestamp=when,
            meta={
                "module": "logs",
                "file": "/var/log/access.log",
                "line": line,
                "remote_addr": client,
                "path": path,
                "http_status": status,
                "response_size": size,
            },
            matched_data={"line": f"{client} {path} {status}"},
        )

    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        row("sigma:single", "10.0.0.1", 200, 1, datetime(2026, 2, 18, 8, 28, tzinfo=UTC))
    )
    handler.write_match(
        row("sigma:group", "10.0.0.2", 200, 2, datetime(2026, 2, 18, 8, 28, tzinfo=UTC))
    )
    handler.write_match(
        row("sigma:group", "10.0.0.2", 403, 3, datetime(2026, 2, 22, 1, 13, tzinfo=UTC))
    )
    handler.finalize()

    html = p.read_text(encoding="utf-8")
    # 2xx on /admin is amber; size chip and exact event timestamp on single.
    assert "http-2xx http-sensitive" in html
    assert 'data-response-size="512"' in html
    assert "18/Feb/2026 08:28" in html
    # Grouped card shows status distribution and event interval.
    assert "200: 1" in html and "403: 1" in html
    assert "Events: 18/Feb/2026 08:28" in html
    assert "22/Feb/2026 01:13" in html
    assert "\u2192" in html


def test_string_context_is_highlighted_and_export_flagged_present(tmp_path):
    p = tmp_path / "report.html"
    handler = HTMLHandler(str(p))
    handler.write_match(
        RuleMatch(
            rule_id="yara:ctx",
            rule_type="YARA",
            rule_name="ctx",
            severity="HIGH",
            origin="files",
            table="/var/www/x.php",
            row_pk="h",
            meta={"module": "files", "file": "/var/www/x.php", "sha256": "h"},
            matched_data={
                "string_context": [
                    {
                        "id": "$a",
                        "offset": 4,
                        "length": 6,
                        "match": "'eval'",
                        "context": "x = 'eval'('a')",
                    }
                ]
            },
        )
    )
    handler.finalize()
    html = p.read_text(encoding="utf-8")
    assert "<mark>" in html and "</mark>" in html
    assert 'id="exportFlagged"' in html
    assert "Export Flagged" in html
    assert "vindex-findings-flagged.csv" in html
    assert "data-triage') !== 'flagged'" in html

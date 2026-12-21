"""HTML report generator for scan findings stored in the unified SQLite DB.

Post-scan reports use the same rich :class:`~vindex.output.html.HTMLHandler`
renderer as live scan output: grouped asset cards, evidence/locator panels,
interactive filters, rule exclusion search and scan id. DB findings are
reconstructed into :class:`~vindex.models.RuleMatch` objects before rendering so
the generated report stays consistent with the HTML written during a scan.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.models import RuleMatch, ScanResult
from vindex.output.html import HTMLHandler
from vindex.output.report import normalize_finding


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        when = value
    else:
        try:
            when = (
                datetime.fromisoformat(str(value))
                if value
                else datetime.now(UTC)
            )
        except (TypeError, ValueError):
            when = datetime.now(UTC)
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when


def _finding_to_match(finding: dict[str, Any]) -> RuleMatch:
    """Convert one finding row from SQLite into a RuleMatch for the renderer."""

    row = normalize_finding(finding)
    matched = row.get("matched_data")
    if not isinstance(matched, dict):
        matched = {"value": matched} if matched not in (None, "", [], {}) else {}
    meta = row.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    tags = row.get("tags")
    if not isinstance(tags, list):
        tags = [tags] if tags else []
    return RuleMatch(
        rule_id=str(row.get("rule_id") or ""),
        rule_type=str(row.get("rule_type") or ""),
        rule_name=str(row.get("rule_name") or ""),
        severity=str(row.get("severity") or "INFO").upper(),
        tags=[str(tag) for tag in tags if tag is not None],
        meta=dict(meta),
        matched_data=matched,
        row_pk=row.get("row_pk"),
        table=str(row.get("table") or ""),
        origin=str(row.get("origin") or ""),
        timestamp=_parse_timestamp(row.get("timestamp")),
    )


def _result_to_scan_result(row: dict[str, Any]) -> ScanResult:
    """Rebuild a ScanResult carrying only coverage/error telemetry."""

    errors_count = int(row.get("errors_count") or 0)
    return ScanResult(
        table=str(row.get("table_name") or ""),
        schema=row.get("schema_name"),
        rows_scanned=int(row.get("rows_scanned") or 0),
        columns_scanned=int(row.get("columns_scanned") or 0),
        bytes_scanned=int(row.get("bytes_scanned") or 0),
        files_scanned=int(row.get("files_scanned") or 0),
        duration=float(row.get("duration") or 0.0),
        errors=["error"] * errors_count,
    )


def generate_html_report(
    findings: list[dict[str, Any]],
    scan_id: str,
    target: str,
    output_path: str | Path,
    *,
    title: str | None = None,
    max_findings: int | None = None,
    host: str | None = None,
    scan_results: list[dict[str, Any]] | None = None,
) -> Path:
    """Generate a self-contained HTML report from DB findings.

    Parameters
    ----------
    findings:
        Finding dicts as returned by ``SQLiteOutputDB.get_findings_by_scan``.
    scan_id:
        Scan identifier (shown in the report header).
    target:
        Scan target (shown in the report header).
    output_path:
        Where to write the ``.html`` file.
    title:
        Optional report title.
    max_findings:
        Cap the number of rendered findings/entries (most severe first).
        ``None`` uses the same default as the live HTML handler (2000), ``0``
        keeps everything.
    host:
        Optional host name shown in the report header.
    scan_results:
        Persisted ``scan_results`` telemetry rows (coverage/performance). When
        provided they are replayed through the HTML handler so the report keeps
        the Scan coverage & performance section.

    Returns the output path.
    """

    handler = HTMLHandler(
        str(output_path),
        title=title or "Vindex scan report",
        max_findings=max_findings,
        target=target,
        host=host,
        scan_id=scan_id,
    )
    for result in scan_results or []:
        handler.write_result(_result_to_scan_result(result))
    for finding in findings:
        handler.write_match(_finding_to_match(finding))
    handler.finalize()
    return Path(output_path).expanduser()

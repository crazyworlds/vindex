"""Post-scan report renderers driven by the unified SQLite output DB.

These functions take finding dicts as returned by
:meth:`vindex.output.sqlite_db.SQLiteOutputDB.get_findings_by_scan` and render
them as CSV or JSON, the same canonical formats produced by the live output
handlers. HTML rendering lives in :mod:`vindex.output.html_report`.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Iterable

# Mirrors the columns of the streaming CSV handler so post-scan export and
# live scan output stay consistent.
CSV_FIELDS = [
    "timestamp",
    "severity",
    "origin",
    "rule_type",
    "rule_id",
    "rule_name",
    "table",
    "pk",
    "file",
    "line",
    "status",
    "tags",
    "matched",
    "evidence",
]

# Bound free-text columns so a single row cannot blow up the report.
_TEXT_LIMIT = 1000


def _text(value: Any, limit: int = _TEXT_LIMIT) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            value = str(value)
    return value if len(value) <= limit else value[:limit] + "…"


def _loads(value: Any, default: Any) -> Any:
    """Parse a JSON-encoded column, tolerating already-decoded values."""
    if isinstance(value, (dict, list)):
        return value
    if not value:
        return default
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default


def normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a DB finding with JSON columns decoded."""
    tags = _loads(finding.get("tags"), [])
    meta = _loads(finding.get("meta"), {})
    matched = _loads(finding.get("matched_data"), {})
    return {
        "rule_id": finding.get("rule_id") or "",
        "rule_type": finding.get("rule_type") or "",
        "rule_name": finding.get("rule_name") or "",
        "severity": (finding.get("severity") or "INFO"),
        "tags": tags if isinstance(tags, list) else [tags],
        "meta": meta if isinstance(meta, dict) else {},
        "matched_data": matched if isinstance(matched, dict) else matched,
        "row_pk": finding.get("row_pk"),
        "table": finding.get("table_name") or finding.get("table") or "",
        "origin": finding.get("origin") or "",
        "timestamp": finding.get("timestamp"),
        "source_file": finding.get("source_file") or "",
    }


def _csv_row(finding: dict[str, Any]) -> dict[str, Any]:
    meta = _loads(finding.get("meta"), {})
    if not isinstance(meta, dict):
        meta = {}
    matched = _loads(finding.get("matched_data"), {})
    tags = _loads(finding.get("tags"), [])
    if not isinstance(tags, list):
        tags = [tags]
    line_value = matched.get("line") if isinstance(matched, dict) else None
    evidence = meta.get("row_data")
    return {
        "timestamp": finding.get("timestamp") or "",
        "severity": finding.get("severity") or "",
        "origin": finding.get("origin") or "",
        "rule_type": finding.get("rule_type") or "",
        "rule_id": finding.get("rule_id") or "",
        "rule_name": finding.get("rule_name") or "",
        "table": finding.get("table_name") or finding.get("table") or "",
        "pk": _text(finding.get("row_pk")),
        "file": _text(meta.get("file") or meta.get("path") or finding.get("source_file")),
        "line": _text(meta.get("line")),
        "status": _text(meta.get("status")),
        "tags": "; ".join(str(t) for t in tags),
        "matched": _text(line_value if line_value is not None else matched),
        "evidence": _text(evidence),
    }


def render_findings_csv(findings: Iterable[dict[str, Any]]) -> str:
    """Render findings from the unified DB as a CSV document (header always)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS)
    writer.writeheader()
    count = 0
    for finding in findings:
        writer.writerow(_csv_row(finding))
        count += 1
    return buffer.getvalue()


def build_json_report(
    findings: Iterable[dict[str, Any]],
    *,
    scan: dict[str, Any] | None = None,
    stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the structured JSON report for a scan."""
    rows = [normalize_finding(f) for f in findings]
    summary = dict(stats or {})
    summary.setdefault("total", len(rows))
    return {
        "scan": scan or {},
        "summary": summary,
        "findings": rows,
    }


def render_findings_json(
    findings: Iterable[dict[str, Any]],
    *,
    scan: dict[str, Any] | None = None,
    stats: dict[str, Any] | None = None,
) -> str:
    """Render findings as a pretty-printed JSON report string."""
    return json.dumps(
        build_json_report(findings, scan=scan, stats=stats),
        indent=2,
        ensure_ascii=False,
        default=str,
    )

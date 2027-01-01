"""HTML output handler: a self-contained, filterable DFIR report.

The report is a single ``.html`` file with no external dependencies (no CDN, no
web fonts, no build step), so it opens offline on an air-gapped workstation.

Design goals (informed by DFIR review workflows):

* **Evidence is the result of the locator.** Each finding has a *How to find it*
  panel (the reproducible locator: a ``SELECT ... WHERE pk`` for SQL, or the
  ``path:line`` + SHA-256 for files/logs) and an *Evidence* panel that shows the
  **result of that locator** — the actual detected row/data, not the rule's own
  metadata.
* **Asset-centric, not rule-centric.** A file (or database row) hit by several
  rules is rendered as one card listing every rule that matched it, so the
  noisiest assets rise to the top instead of appearing once per rule.
* **Readable without JavaScript.** Findings, locators and evidence are rendered
  server-side. Severity/origin/rule filtering, live text search and the
  open/close-all controls are progressive enhancement.
* **Compact by default.** Every collapsible panel is closed initially; an
  *Open all / Close all* control expands them in one click.

The whole document is written once on ``finalize`` (matches are accumulated in
memory), like the SARIF handler.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from collections import Counter
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from vindex.branding import ICON_SVG, PROJECT_URL, display_version
from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler

_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_SEV_CLASS = {
    "CRITICAL": "crit",
    "HIGH": "high",
    "MEDIUM": "med",
    "LOW": "low",
    "INFO": "info",
}


class HTMLHandler(AbstractOutputHandler):
    """Accumulates matches and writes a filterable HTML report on finalize.

    Matches are stored as compact report rows (only the fields the report
    renders, previews truncated and shared strings interned) so a large scan
    does not keep thousands of full rule and source-row copies in memory.
    """

    _INTERN_LIMIT = 100_000
    # Cap on rendered findings: the HTML report is a human summary and the
    # full data lives in JSONL/SARIF. Capping keeps the file (and memory) from
    # exploding on scans with tens of thousands of matches. Findings are sorted
    # by severity, so the most severe are always kept. 0 means unlimited.
    _DEFAULT_MAX_FINDINGS = 2000

    def __init__(
        self,
        path: str,
        title: str = "Vindex scan report",
        max_findings: int | None = None,
        target: str | None = None,
        host: str | None = None,
        scan_id: str | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.title = title
        # Target/host/scan id metadata shown in the header so archived reports
        # from different clients/hosts/scans stay self-describing and can be
        # correlated with rows in the unified output DB. ``host`` defaults to
        # the local hostname; ``target`` is the scanned path(s)/database.
        self.target = target
        self.host = host if host is not None else _hostname()
        self.scan_id = scan_id
        self.max_findings = (
            self._DEFAULT_MAX_FINDINGS if max_findings is None else max(0, max_findings)
        )
        # Rows are kept for rendering, but memory is bounded: database findings
        # are individual and capped to `max_findings` (most severe kept), while
        # log/file findings are retained for grouping (they collapse to a few
        # entries). Summary counters below are always exact, independent of
        # what is retained for rendering.
        self._db_rows: list[dict[str, Any]] = []
        self._other_rows: list[dict[str, Any]] = []
        self._total = 0
        self._by_severity: dict[str, int] = {sev: 0 for sev in _SEVERITIES}
        self._by_origin: dict[str, int] = {
            "db": 0,
            "files": 0,
            "logs": 0,
            "evtx": 0,
            "ransomware": 0,
        }
        self._by_type: dict[str, int] = {}
        self._by_rule: dict[str, int] = {}
        self._affected: dict[str, set[str]] = {
            "db": set(),
            "files": set(),
            "logs": set(),
            "evtx": set(),
            "ransomware": set(),
        }
        self._interned: dict[str, str] = {}
        self._coverage_results = 0
        self._coverage: dict[str, Any] = {
            "tables": {},  # table -> (rows, columns)
            "files": 0,
            "file_bytes": 0,
            "logs": 0,
            "log_bytes": 0,
            "log_files": 0,
            "log_duration": 0.0,
            "evtx": 0,
            "evtx_files": 0,
            "evtx_bytes": 0,
            "evtx_duration": 0.0,
            "export_events": 0,
            "export_duration": 0.0,
            "external_events": 0,
            "external_sources": 0,
            "ransomware_files": 0,
            "duration": 0.0,
            "file_duration": 0.0,
            "errors": 0,
        }
        # Extra breakdowns for the new modules: EVTX channels/EventIDs,
        # anomaly kinds (network/auth exports), external-export reconciliation
        # and the time span covered by the findings.
        self._evtx_channels: Counter[str] = Counter()
        self._evtx_event_ids: Counter[str] = Counter()
        self._anomalies: Counter[str] = Counter()
        self._ioc_values: Counter[str] = Counter()
        self._ioc_types: Counter[str] = Counter()
        self._ioc_sources: Counter[str] = Counter()
        self._external: dict[str, int] = {
            "missing": 0,
            "conflicts": 0,
            "out_of_scope": 0,
        }
        self._first_seen: datetime | None = None
        self._last_seen: datetime | None = None

    def _intern(self, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        if len(self._interned) >= self._INTERN_LIMIT:
            return value
        return self._interned.setdefault(value, value)

    def write_match(self, match: RuleMatch) -> None:
        row = self._row(match)
        for key in ("rule_name", "rule_type", "table", "severity", "timestamp"):
            row[key] = self._intern(row.get(key))
        self._count_row(row)
        if row["origin"] == "db" and self.max_findings:
            self._db_rows.append(row)
            if len(self._db_rows) >= self.max_findings * 2:
                self._db_rows.sort(key=self._sev_sort_key)
                del self._db_rows[self.max_findings :]
        else:
            self._other_rows.append(row)

    @staticmethod
    def _sev_sort_key(row: dict[str, Any]) -> tuple[int, str, str]:
        sev = row.get("severity")
        return (
            _SEVERITIES.index(sev) if sev in _SEVERITIES else len(_SEVERITIES),
            str(row.get("table") or ""),
            str(row.get("timestamp") or ""),
        )

    @staticmethod
    def _entry_sort_key(entry: dict[str, Any]) -> tuple[int, str]:
        rows = entry.get("rows")
        if rows:
            sev = _max_severity(rows)
            target = rows[0].get("table") or ""
        else:
            sev = entry.get("severity")
            target = entry.get("table") or ""
        rank = _SEVERITIES.index(sev) if sev in _SEVERITIES else len(_SEVERITIES)
        return (rank, str(target or ""))

    def _count_row(self, row: dict[str, Any]) -> None:
        self._total += 1
        sev = row.get("severity") or "INFO"
        self._by_severity[sev] = self._by_severity.get(sev, 0) + 1
        origin = row.get("origin") or "logs"
        self._by_origin[origin] = self._by_origin.get(origin, 0) + 1
        rule_type = row.get("rule_type") or "UNKNOWN"
        self._by_type[rule_type] = self._by_type.get(rule_type, 0) + 1
        name = row.get("rule_name") or row.get("rule_id") or "unknown"
        self._by_rule[name] = self._by_rule.get(name, 0) + 1
        meta = row.get("meta") or {}
        target = row.get("table") or meta.get("file") or ""
        affected = self._affected.setdefault(origin, set())
        if target and len(affected) < 100_000:
            affected.add(str(target))

        # Rich breakdowns for the new scan modules.
        if origin == "evtx" or meta.get("module") == "evtx":
            channel = meta.get("channel")
            event_id = meta.get("event_id")
            if channel not in (None, ""):
                self._evtx_channels[str(channel)] += 1
            if event_id not in (None, ""):
                self._evtx_event_ids[str(event_id)] += 1
        if meta.get("anomaly") or row.get("rule_type") == "ANOMALY":
            kind = str(meta.get("anomaly") or row.get("rule_name") or "anomaly")
            self._anomalies[kind] += 1
        rule_type = row.get("rule_type") or ""
        if _is_ioc_row(row):
            ioc_type, ioc_value, ioc_meta = _ioc_parts(row)
            if ioc_value:
                self._ioc_values[ioc_value] += 1
            if ioc_type:
                self._ioc_types[ioc_type] += 1
            source = str(ioc_meta.get("source") or "")
            if source:
                self._ioc_sources[source] += 1
        if rule_type == "EXTERNAL":
            self._external["missing"] += int(meta.get("count") or 1)
        elif rule_type == "CORRELATION":
            tags = row.get("tags") or []
            if "conflict" in tags:
                self._external["conflicts"] += 1
            elif "coverage" in tags:
                self._external["out_of_scope"] += int(meta.get("count") or 1)
        when = _parse_time(row.get("timestamp"))
        if when is not None:
            if self._first_seen is None or when < self._first_seen:
                self._first_seen = when
            if self._last_seen is None or when > self._last_seen:
                self._last_seen = when

    def write_result(self, result: ScanResult) -> None:
        """Accumulate coverage counters for the report's evidence section.

        The files module publishes one result per chunk with ``rows_scanned=0``
        and a final one with the real totals, so counters take the maximum
        instead of summing (which would double count).
        """

        self._coverage_results += 1
        cov = self._coverage
        table = result.table or ""
        if table.startswith("scenario:"):
            return
        if table == "files":
            cov["files"] = max(cov["files"], result.rows_scanned)
            cov["file_bytes"] = max(cov["file_bytes"], result.bytes_scanned)
            if result.duration:
                cov["file_duration"] = max(cov["file_duration"], result.duration)
        elif table == "logs":
            cov["logs"] = max(cov["logs"], result.rows_scanned)
            cov["log_bytes"] = max(cov["log_bytes"], result.bytes_scanned)
            cov["log_files"] = max(cov["log_files"], result.files_scanned)
            if result.duration:
                cov["log_duration"] = max(cov["log_duration"], result.duration)
        elif table == "evtx":
            cov["evtx"] = max(cov["evtx"], result.rows_scanned)
            cov["evtx_files"] = max(cov["evtx_files"], result.files_scanned)
            cov["evtx_bytes"] = max(cov["evtx_bytes"], result.bytes_scanned)
            if result.duration:
                cov["evtx_duration"] = max(cov["evtx_duration"], result.duration)
        elif table == "exports":
            cov["export_events"] = max(cov["export_events"], result.rows_scanned)
            if result.duration:
                cov["export_duration"] = max(cov["export_duration"], result.duration)
        elif table.startswith("external:"):
            # One result per external event export, reconciled against EVTX.
            cov["external_sources"] += 1
            cov["external_events"] += result.rows_scanned
        elif table == "ransomware":
            cov["ransomware_files"] = max(
                cov["ransomware_files"], result.rows_scanned
            )
        elif table in ("sql", "correlation", "db_object"):
            # Pseudo-results (module-level SQL errors, cross-module
            # correlation, database schema objects) are not scanned tables:
            # never count them in the DB tables coverage; their findings are
            # counted normally.
            pass
        elif table:
            previous = cov["tables"].get(table)
            if previous is None or result.rows_scanned >= previous[0]:
                cov["tables"][table] = (result.rows_scanned, result.columns_scanned)
        # Modules run concurrently, so the wall-clock duration is the longest
        # module, not the sum. Any module may report a duration (files, logs,
        # each SQL table); take the maximum regardless of the module.
        if result.duration:
            cov["duration"] = max(cov["duration"], result.duration)
        cov["errors"] += len(result.errors)

    def finalize(self) -> None:
        # Group first (logs/files/db collapse into a few entries with correct
        # counts), then cap the number of rendered entries. Database rows are
        # batch-trimmed at write time and finalized to max_findings here.
        if self.max_findings and len(self._db_rows) > self.max_findings:
            self._db_rows.sort(key=self._sev_sort_key)
            del self._db_rows[self.max_findings :]
        entries = _build_entries(self._other_rows, self._db_rows)
        entries.sort(key=self._entry_sort_key)
        total = self._total
        rendered = entries
        if self.max_findings and len(rendered) > self.max_findings:
            rendered = rendered[: self.max_findings]
        rendered_findings = sum(
            len(entry["rows"]) if "rows" in entry else 1 for entry in rendered
        )
        summary = self._summary(self._coverage, rendered)
        summary["rendered"] = rendered_findings
        summary["omitted"] = max(0, total - rendered_findings)
        summary["target"] = self.target
        summary["host"] = self.host
        summary["scan_id"] = self.scan_id or ""
        html = _render(self.title, rendered, summary)
        try:
            self.path.write_text(html, encoding="utf-8")
        except OSError as exc:
            raise OutputError(f"Failed to write HTML report: {exc}") from exc

    @staticmethod
    def _row(match: RuleMatch) -> dict[str, Any]:
        meta = dict(match.meta or {})
        # ``row_data`` is stored once at the top level; drop the copy inside
        # ``meta`` so it is not embedded twice per finding.
        row_data = meta.pop("row_data", None)
        module = str(meta.get("module") or "").lower()
        if match.origin:
            origin = match.origin
        elif module == "files":
            origin = "files"
        elif module == "logs":
            origin = "logs"
        elif module == "evtx":
            origin = "evtx"
        elif match.table:
            origin = "db"
        else:
            origin = "logs"
        return {
            "rule_id": match.rule_id,
            "rule_type": match.rule_type,
            "rule_name": match.rule_name,
            "severity": (match.severity or "INFO").upper(),
            "tags": _clip_value(match.tags),
            "meta": _clip_value(meta),
            "matched_data": _clip_value(match.matched_data),
            # The actual detected row (result of the locator query), when the
            # scanner captured it. Falls back to matched_data for file/log rules.
            "row_data": _clip_value(row_data),
            "row_pk": _clip_value(match.row_pk),
            "table": match.table,
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
            "origin": origin,
        }

    def _summary(
        self,
        coverage: dict[str, Any],
        entries: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        # Counters are accumulated in write_match, so they stay exact even when
        # only a bounded subset of rows is retained for rendering.
        tables = coverage.get("tables") or {}
        columns = sum(entry[1] for entry in tables.values())
        db_rows = sum(entry[0] for entry in tables.values())
        files = int(coverage.get("files") or 0)
        file_bytes = int(coverage.get("file_bytes") or 0)
        logs = int(coverage.get("logs") or 0)
        duration = float(coverage.get("duration") or 0.0)
        file_duration = float(coverage.get("file_duration") or 0.0)
        throughput = (
            file_bytes / file_duration / 1_048_576
            if file_duration and file_bytes
            else 0.0
        )
        log_bytes = int(coverage.get("log_bytes") or 0)
        log_duration = float(coverage.get("log_duration") or 0.0)
        log_throughput = (
            log_bytes / log_duration / 1_048_576 if log_duration and log_bytes else 0.0
        )
        evtx_records = int(coverage.get("evtx") or 0)
        evtx_files = int(coverage.get("evtx_files") or 0)
        evtx_bytes = int(coverage.get("evtx_bytes") or 0)
        evtx_duration = float(coverage.get("evtx_duration") or 0.0)
        evtx_throughput = (
            evtx_bytes / evtx_duration / 1_048_576
            if evtx_duration and evtx_bytes
            else 0.0
        )
        export_events = int(coverage.get("export_events") or 0)
        export_duration = float(coverage.get("export_duration") or 0.0)
        external_events = int(coverage.get("external_events") or 0)
        external_sources = int(coverage.get("external_sources") or 0)
        ransomware_files = int(coverage.get("ransomware_files") or 0)

        return {
            "total": self._total,
            "coverage_available": self._coverage_results > 0,
            "groups": sum(
                1
                for entry in (entries or [])
                if "rows" in entry and len(entry["rows"]) > 1
            ),
            "by_severity": dict(self._by_severity),
            "by_origin": dict(self._by_origin),
            "by_type": dict(sorted(self._by_type.items(), key=lambda kv: -kv[1])),
            "top_rules": sorted(self._by_rule.items(), key=lambda kv: -kv[1])[:10],
            # Full rule list for the rule filter dropdowns (name -> count),
            # alphabetically ordered so large scans stay searchable.
            "rules": sorted(
                self._by_rule.items(),
                key=lambda kv: (str(kv[0]).casefold(), str(kv[0])),
            ),
            "affected": {key: len(value) for key, value in self._affected.items()},
            "tables": len(tables),
            "columns": columns,
            "db_rows": db_rows,
            "files": files,
            "file_bytes": file_bytes,
            "logs": logs,
            "log_files": int(coverage.get("log_files") or 0),
            "log_bytes": log_bytes,
            "log_throughput": log_throughput,
            "log_duration": log_duration,
            "evtx_records": evtx_records,
            "evtx_files": evtx_files,
            "evtx_bytes": evtx_bytes,
            "evtx_throughput": evtx_throughput,
            "evtx_duration": evtx_duration,
            "export_events": export_events,
            "export_duration": export_duration,
            "external_events": external_events,
            "external_sources": external_sources,
            "ransomware_files": ransomware_files,
            "external_missing_events": self._external["missing"],
            "external_conflicts": self._external["conflicts"],
            "external_out_of_scope": self._external["out_of_scope"],
            "evtx_channels": self._evtx_channels.most_common(12),
            "evtx_event_ids": self._evtx_event_ids.most_common(12),
            "anomalies": self._anomalies.most_common(12),
            "ioc_findings": sum(self._ioc_values.values()),
            "ioc_values": self._ioc_values.most_common(12),
            "ioc_types": self._ioc_types.most_common(12),
            "ioc_sources": self._ioc_sources.most_common(12),
            "first_seen": _format_when(self._first_seen),
            "last_seen": _format_when(self._last_seen),
            "duration": duration,
            "file_duration": file_duration,
            "throughput": throughput,
            "errors": int(coverage.get("errors") or 0),
        }


# -- rendering helpers ------------------------------------------------------


def _esc(value: Any) -> str:
    return escape(str(value), quote=True)


_VALUE_LIMIT = 1024
_MAX_KEYS = 60
_MAX_ITEMS = 25


def _clip(value: Any, limit: int) -> Any:
    """Bound a value recursively (dicts/lists included).

    The report is a human summary; JSONL/SARIF keep the full data. Truncating
    oversized strings and capping the number of keys/items keeps each finding
    bounded, which matters on large scans where a single row can carry big
    blobs (plugin source, HTML posts, base64 payloads).
    """

    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "…"
    if isinstance(value, (bytes, bytearray)):
        return (bytes(value[:limit]) + b"...") if len(value) > limit else value
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_KEYS:
                out["…"] = f"+{len(value) - _MAX_KEYS} more key(s)"
                break
            out[str(key)] = _clip(item, limit)
        return out
    if isinstance(value, (list, tuple)):
        clipped = [_clip(item, limit) for item in value[:_MAX_ITEMS]]
        if len(value) > _MAX_ITEMS:
            clipped.append(f"… +{len(value) - _MAX_ITEMS} more")
        return clipped
    return value


def _clip_value(value: Any) -> Any:
    """Bound what the report keeps in memory for a single finding.

    Rows are capped to a handful of preview fields; oversized values (large
    HTML posts, plugin source, base64 blobs) are truncated with an ellipsis.
    """

    return _clip(value, _VALUE_LIMIT)


def _sql_ident(name: str) -> str:
    return "`" + name.replace("`", "``") + "`"


def _sql_literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def _locator(row: dict[str, Any]) -> tuple[str, str, str]:
    """Return (kind, title, body) describing where the finding lives.

    ``kind`` is one of ``sql``, ``file``, ``log`` or ``other`` and drives the
    small hint label shown next to the locator.
    """

    meta = row.get("meta") or {}
    path = meta.get("file") or meta.get("path")

    # Files / logs modules carry a filesystem path in meta.
    if path:
        line = meta.get("line")
        record_number = meta.get("record_number")
        sha = meta.get("sha256")
        if line not in (None, ""):
            location = f"{path}:{line}"
        elif record_number not in (None, ""):
            location = f"{path}#record {record_number}"
        else:
            location = str(path)
        parts = [f"File: {location}"]
        if line not in (None, "") and meta.get("log_format") == "csv":
            parts.append(f"CSV row: {line}")
        elif line not in (None, ""):
            parts.append(f"Re-read line: sed -n '{line}p' {path}")
        if record_number not in (None, ""):
            parts.append(
                f"EVTX record: {record_number} ({meta.get('channel') or 'unknown channel'}, "
                f"EventID {meta.get('event_id') or 'n/a'})"
            )
        if sha:
            parts.append(f"SHA-256: {sha}")
        kind = "evtx" if record_number not in (None, "") else (
            "log" if line not in (None, "") else "file"
        )
        return kind, "How to find it (file / log)", "\n".join(parts)

    # External event reconciliation findings: point at the export row/group
    # instead of inventing a SQL query for what is a CSV/timeline file.
    if meta.get("source") and meta.get("format") and (
        meta.get("host") or meta.get("channel") or meta.get("reason")
    ):
        parts = [
            f"External export: {meta.get('source')}",
            f"Format: {meta.get('format')}",
        ]
        if meta.get("host"):
            parts.append(f"Host: {meta.get('host')}")
        if meta.get("channel"):
            parts.append(f"Channel: {meta.get('channel')}")
        if meta.get("event_id") not in (None, ""):
            parts.append(f"EventID: {meta.get('event_id')}")
        if meta.get("record_id") not in (None, ""):
            parts.append(f"Record ID: {meta.get('record_id')}")
        if meta.get("count") not in (None, ""):
            parts.append(f"Events: {meta.get('count')}")
        if meta.get("first_seen"):
            parts.append(f"First seen: {meta.get('first_seen')}")
        if meta.get("last_seen"):
            parts.append(f"Last seen: {meta.get('last_seen')}")
        if meta.get("sample_record_ids"):
            ids = ", ".join(str(value) for value in meta["sample_record_ids"][:10])
            parts.append(f"Sample record IDs: {ids}")
        if meta.get("reason"):
            parts.append(f"Reason: {meta.get('reason')}")
        return "external", "How to find it (external export)", "\n".join(parts)

    # Anomaly findings over network/auth exports are extracts of log files:
    # the locator names the extract and the subject, not a SQL table.
    if meta.get("anomaly") or row.get("rule_type") == "ANOMALY":
        parts = [f"Export extract: {row.get('table') or 'network/auth export'}"]
        if meta.get("subject"):
            parts.append(f"Subject: {meta.get('subject')}")
        if meta.get("anomaly"):
            parts.append(f"Anomaly: {meta.get('anomaly')}")
        if meta.get("first_seen"):
            parts.append(f"First seen: {meta.get('first_seen')}")
        if meta.get("last_seen"):
            parts.append(f"Last seen: {meta.get('last_seen')}")
        if meta.get("provenance"):
            parts.append(f"Note: {meta.get('provenance')}")
        return "extract", "How to find it (export extract)", "\n".join(parts)

    # SQL module: build a reproducible query from table + primary key.
    table = row.get("table") or ""
    if table.startswith("scenario:"):
        return "other", "Correlation scenario", table[len("scenario:"):]

    schema = meta.get("schema")
    pk_columns = meta.get("pk_columns") or ["id"]
    pk_value = row.get("row_pk")

    where_parts: list[str] = []
    if isinstance(pk_value, dict):
        for col in pk_columns:
            if col in pk_value:
                where_parts.append(f"{_sql_ident(col)} = {_sql_literal(pk_value[col])}")
    elif len(pk_columns) == 1:
        where_parts.append(f"{_sql_ident(pk_columns[0])} = {_sql_literal(pk_value)}")
    elif pk_value is not None:
        # Composite key but only a scalar value is known.
        where_parts.append(f"/* row_pk = {_sql_literal(pk_value)} */")

    qualified = f"{_sql_ident(schema)}.{_sql_ident(table)}" if schema else _sql_ident(table)
    if where_parts:
        query = f"SELECT * FROM {qualified} WHERE " + " AND ".join(where_parts) + ";"
    else:
        query = f"SELECT * FROM {qualified} /* row_pk = {_sql_literal(pk_value)} */;"
    return "sql", "How to find it (SQL)", query


def _mark_string_context(value: Any, marks: list[tuple[str, str]], counter: list[int]) -> Any:
    """Insert unique markers around matched substrings inside context snippets.

    The value is still serialized with ``json.dumps`` so the JSON layout and
    copy/paste behaviour are unchanged; markers are converted to ``<mark>``
    only after HTML escaping.
    """

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        match = value.get("match")
        for key, item in value.items():
            if (
                key == "context"
                and isinstance(item, str)
                and isinstance(match, str)
                and match
                and match in item
            ):
                index = item.find(match)
                counter[0] += 1
                start = f"@@VINDEX_MARK_{counter[0]}_START@@"
                end = f"@@VINDEX_MARK_{counter[0]}_END@@"
                marks.append((start, end))
                out[key] = item[:index] + start + match + end + item[index + len(match):]
            else:
                out[key] = _mark_string_context(item, marks, counter)
        return out
    if isinstance(value, list):
        return [_mark_string_context(item, marks, counter) for item in value]
    return value


def _render_string_context(value: Any) -> str:
    """Render a ``string_context`` value as escaped JSON with <mark> hits."""

    marks: list[tuple[str, str]] = []
    marked = _mark_string_context(value, marks, [0])
    rendered = _esc(json.dumps(marked, ensure_ascii=False, indent=2, default=str))
    for start, end in marks:
        rendered = rendered.replace(start, "<mark>", 1)
        rendered = rendered.replace(end, "</mark>", 1)
    return rendered


def _kv_rows(data: dict[str, Any], empty_msg: str) -> str:
    if not data:
        return f'<tr><td class="ev-empty" colspan="2">{empty_msg}</td></tr>'
    out: list[str] = []
    for key, value in data.items():
        if key == "string_context" and isinstance(value, (dict, list)):
            rendered_html = _render_string_context(value)
        else:
            if isinstance(value, (dict, list)):
                rendered = json.dumps(value, ensure_ascii=False, indent=2, default=str)
            else:
                rendered = str(value)
            rendered_html = _esc(rendered)
        out.append(
            f'<tr><th>{_esc(key)}</th>'
            f'<td><pre class="val">{rendered_html}</pre></td></tr>'
        )
    return "".join(out)


def _evidence_source(row: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Return (data, kind_label) for the Evidence panel.

    The evidence is the *result of the locator*: the detected row for SQL, the
    parsed event fields for EVTX, the anomaly metrics for export extracts, or
    the matched content for file/log rules.
    """

    if row.get("row_data"):
        return row["row_data"], "result of the query"
    data = row.get("matched_data") or {}
    meta = row.get("meta") or {}
    # EVTX records carry the flattened event fields under ``fields``: present
    # them as a flat key/value table next to the record locator.
    if isinstance(data, dict) and isinstance(data.get("fields"), dict):
        merged: dict[str, Any] = {
            key: value for key, value in data.items() if key != "fields"
        }
        for key, value in data["fields"].items():
            merged.setdefault(str(key), value)
        return merged, "event record"
    # Export anomalies/external reconciliations keep the metrics in meta while
    # matched_data only has the subject: show both in the evidence panel.
    if meta.get("anomaly") or row.get("rule_type") == "ANOMALY":
        merged = dict(data) if isinstance(data, dict) else {"value": data}
        for key, value in meta.items():
            if key in ("module", "anomaly", "subject", "provenance", "_pseudonymized"):
                continue
            merged.setdefault(str(key), value)
        return merged, "anomaly metrics"
    if row.get("rule_type") == "EXTERNAL":
        merged = dict(data) if isinstance(data, dict) else {"value": data}
        for key in ("reason", "source", "format", "host", "channel", "event_id",
                    "count", "first_seen", "last_seen", "sample_record_ids"):
            if meta.get(key) not in (None, ""):
                merged.setdefault(key, meta[key])
        return merged, "external reconciliation"
    return data, "matched content"


def _is_ioc_row(row: dict[str, Any]) -> bool:
    """Whether a report row is an IOC indicator match."""

    if str(row.get("rule_type") or "").upper() == "IOC":
        return True
    return str(row.get("rule_id") or "").startswith("ioc:")


def _ioc_parts(row: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    """Return ``(type, value, meta)`` for an IOC row.

    Prefers the rich metadata recorded by the matcher and falls back to the
    ``ioc:<type>:<value>`` rule id / rule name for older or hand-built rows.
    """

    meta = row.get("meta") or {}
    rule_id = str(row.get("rule_id") or "")
    rid_type = ""
    rid_value = ""
    if rule_id.startswith("ioc:"):
        pieces = rule_id.split(":", 2)
        if len(pieces) == 3:
            rid_type, rid_value = pieces[1], pieces[2]
        elif len(pieces) == 2 and rule_id.count(":") == 1:
            rid_value = pieces[1]
    ioc_type = str(meta.get("ioc_type") or rid_type or "")
    ioc_value = str(meta.get("ioc_value") or row.get("rule_name") or rid_value or "")
    return ioc_type, ioc_value, meta


def _ioc_key(row: dict[str, Any]) -> str:
    ioc_type, ioc_value, _meta = _ioc_parts(row)
    return f"{ioc_type}:{ioc_value}"


def _ioc_control(row: dict[str, Any], count: int = 1) -> str:
    """Interactive per-IOC exclusion checkbox (progressive enhancement)."""

    if not _is_ioc_row(row):
        return ""
    ioc_type, ioc_value, meta = _ioc_parts(row)
    tags = ",".join(str(tag) for tag in (row.get("tags") or []))
    source = str(meta.get("source") or "")
    severity = str(row.get("severity") or "")
    return (
        f'<label class="ioc-exclude" title="Exclude this IOC from the report view">'
        f'<input type="checkbox" class="iocbox" '
        f'data-ioc-key="{_esc(_ioc_key(row))}" '
        f'data-ioc-type="{_esc(ioc_type)}" data-ioc-value="{_esc(ioc_value)}" '
        f'data-ioc-source="{_esc(source)}" data-ioc-severity="{_esc(severity)}" '
        f'data-ioc-tags="{_esc(tags)}" data-ioc-count="{int(count)}">'
        f"<span>Exclude IOC</span></label>"
    )


def _ioc_info_html(row: dict[str, Any], count: int = 1) -> str:
    """Details panel with the indicator, feed source, tags and feed metadata."""

    if not _is_ioc_row(row):
        return ""
    ioc_type, ioc_value, meta = _ioc_parts(row)
    info: dict[str, Any] = {"Indicator": ioc_value}
    if ioc_type:
        info["Type"] = ioc_type
    source = str(meta.get("source") or "")
    if source:
        info["Source"] = source
    severity = row.get("severity") or meta.get("ioc_severity")
    if severity not in (None, ""):
        info["Severity"] = str(severity)
    tags = row.get("tags") or meta.get("ioc_tags") or []
    if isinstance(tags, (list, tuple)):
        tags_text = ", ".join(str(tag) for tag in tags)
    else:
        tags_text = str(tags)
    if tags_text:
        info["Tags"] = tags_text
    if count > 1:
        info["Matches"] = f"{_fmt_int(count)} occurrence(s)"
    matched_field = meta.get("matched_column") or meta.get("match_location")
    data = row.get("matched_data") or {}
    if matched_field not in (None, ""):
        info["Matched field"] = str(matched_field)
    elif isinstance(data, dict) and data:
        info["Matched data"] = ", ".join(str(key) for key in data)
    feed_meta = meta.get("ioc_meta")
    if isinstance(feed_meta, dict):
        for key, value in feed_meta.items():
            if value in (None, "", {}, []):
                continue
            if isinstance(value, str):
                rendered = value
            else:
                rendered = json.dumps(value, ensure_ascii=False, default=str)
            info[f"Feed \u00b7 {key}"] = rendered
    label = ioc_type + (f" \u00b7 {source}" if source else "")
    return (
        '<details class="block iocinfo"><summary>IOC details '
        f'<span class="kind">{_esc(label or "ioc")}</span></summary>'
        f'<table class="evtable">{_kv_rows(info, "No IOC metadata recorded.")}</table>'
        "</details>"
    )


def _group_ioc_bits(
    rows: list[dict[str, Any]],
    rule_id: Any,
    rule_type: Any,
    count: int,
) -> tuple[str, str, str]:
    """Return ``(article attrs, header control, details panel)`` for a group."""

    is_ioc = (
        str(rule_type or "").upper() == "IOC"
        or str(rule_id or "").startswith("ioc:")
        or (bool(rows) and all(_is_ioc_row(row) for row in rows))
    )
    if not is_ioc:
        return f' data-rule-type="{_esc(rule_type or "")}"', "", ""
    first = rows[0]
    attrs = f' data-rule-type="IOC" data-ioc-key="{_esc(_ioc_key(first))}"'
    return attrs, _ioc_control(first, count), _ioc_info_html(first, count)


_GROUP_SAMPLES = 5
_GROUP_TARGETS = 10
_DB_SUMMARY_ROWS = 10


def _spread(rows: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Pick at most ``limit`` rows spread over the group, not just the first.

    A scanner probing 400 paths starts with near-identical lines; sampling
    evenly shows the variants (payloads, extensions, encodings) instead.
    """

    if len(rows) <= limit:
        return rows
    step = len(rows) // limit
    return [rows[index * step] for index in range(limit)]


def _max_severity(rows: list[dict[str, Any]]) -> str:
    """Return the most severe severity among ``rows``."""

    best = "INFO"
    best_rank = len(_SEVERITIES)
    for row in rows:
        sev = row.get("severity")
        rank = _SEVERITIES.index(sev) if sev in _SEVERITIES else len(_SEVERITIES)
        if rank < best_rank:
            best_rank = rank
            best = sev or "INFO"
    return best


def _distinct_rules(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the unique rules (in first-seen order) that matched a group."""

    seen: set[str] = set()
    rules: list[dict[str, Any]] = []
    for row in rows:
        rid = str(row.get("rule_id") or "")
        if rid in seen:
            continue
        seen.add(rid)
        rules.append(row)
    return rules


def _pk_repr(pk: Any) -> str:
    if isinstance(pk, dict):
        return json.dumps(pk, sort_keys=True, default=str)
    return str(pk)


def _asset_key(row: dict[str, Any]) -> tuple[str, str] | None:
    """Return the asset identity for a row, or ``None`` to keep it individual.

    The report is *asset-centric*: one card per file (or database row) that
    lists every rule that matched it, so a file hit by several rules is read as
    a single story instead of one card per rule. The asset key is the content
    hash for files (identical content in several paths is one asset) and the
    ``(table, primary key)`` for database rows.
    """

    origin = row.get("origin")
    meta = row.get("meta") or {}
    if origin == "files":
        sha = str(meta.get("sha256") or "")
        if sha:
            return ("sha256", sha)
        path = str(meta.get("file") or row.get("table") or "")
        return ("path", path) if path else None
    if origin == "db":
        pk = row.get("row_pk")
        if pk is None:
            return None
        return ("row", json.dumps([row.get("table") or "", _pk_repr(pk)], default=str))
    return None


def _new_group(row: dict[str, Any], mode: str) -> dict[str, Any]:
    return {
        "origin": row["origin"],
        "rule_id": row.get("rule_id"),
        "rule_name": row.get("rule_name"),
        "rule_type": row.get("rule_type"),
        "severity": row.get("severity"),
        "tags": row.get("tags") or [],
        "mode": mode,
        "rows": [],
    }


def _group_logs(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse repeated log hits per rule and client (or per file)."""

    entries: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        meta = row.get("meta") or {}
        client = str(meta.get("client_ip") or meta.get("remote_addr") or "")
        suffix = f"client:{client}" if client else f"file:{meta.get('file') or ''}"
        key = (str(row.get("rule_id") or ""), suffix)
        entry = groups.get(key)
        if entry is None:
            entry = _new_group(row, "logs")
            groups[key] = entry
            entries.append(entry)
        entry["rows"].append(row)
    return entries


def _group_files(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group file hits asset-centrically (one card per file/content)."""

    entries: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        key = _asset_key(row)
        if key is None:
            entries.append(row)
            continue
        entry = groups.get(key)
        if entry is None:
            entry = _new_group(row, "files")
            entry["asset"] = key
            groups[key] = entry
            entries.append(entry)
        entry["rows"].append(row)
    return entries


def _group_db(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group database hits asset-centrically, then collapse single-rule rows.

    Rows are first grouped per asset (``table`` + primary key) so a row hit by
    several rules becomes one card. Assets left with a single rule are then
    grouped per ``(rule_id, table)``: a rule that fires on hundreds of rows in
    the same table (e.g. *Anomalous user account*) collapses into one summary
    card with a table of the affected rows instead of hundreds of identical
    cards.
    """

    entries: list[dict[str, Any]] = []
    assets: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for row in rows:
        key = _asset_key(row)
        if key is None:
            entries.append(row)
            continue
        entry = assets.get(key)
        if entry is None:
            entry = _new_group(row, "asset")
            entry["asset"] = key
            assets[key] = entry
            order.append(key)
        entry["rows"].append(row)

    # Multi-rule assets stay as one card; single-rule rows are re-grouped.
    single: list[dict[str, Any]] = []
    for key in order:
        entry = assets[key]
        if len({r.get("rule_id") for r in entry["rows"]}) > 1:
            entries.append(entry)
        else:
            single.extend(entry["rows"])

    buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    bucket_order: list[tuple[str, str]] = []
    for row in single:
        bkey = (str(row.get("rule_id") or ""), str(row.get("table") or ""))
        bucket = buckets.get(bkey)
        if bucket is None:
            buckets[bkey] = [row]
            bucket_order.append(bkey)
        else:
            bucket.append(row)
    for bkey in bucket_order:
        bucket = buckets[bkey]
        if len(bucket) > 1:
            entry = _new_group(bucket[0], "db-summary")
            entry["rows"] = bucket
            entries.append(entry)
        else:
            entries.append(bucket[0])
    return entries


def _build_entries(
    other_rows: list[dict[str, Any]], db_rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Turn raw rows into render entries (individual rows and group dicts)."""

    entries: list[dict[str, Any]] = []
    entries.extend(
        _group_logs([r for r in other_rows if r.get("origin") in ("logs", "evtx")])
    )
    entries.extend(_group_files([r for r in other_rows if r.get("origin") == "files"]))
    # Any other origin (defensive) stays individual.
    entries.extend(
        r for r in other_rows if r.get("origin") not in ("logs", "evtx", "files")
    )
    entries.extend(_group_db(db_rows))
    return entries


def _target_table(title: str, counts: Counter[str]) -> str:
    top = counts.most_common(_GROUP_TARGETS)
    total = len(counts)
    rows = "".join(
        f"<tr><td class='mono'>{_esc(name)}</td><td class='n'>{_fmt_int(count)}</td></tr>"
        for name, count in top
    )
    more = (
        f"<p class='note'>+ {_fmt_int(total - len(top))} more</p>"
        if total > len(top)
        else ""
    )
    return (
        f"<div class='occ'><div class='occ-title'>{_esc(title)}</div>"
        f"<table class='bt'>{rows}</table>{more}</div>"
    )


def _sample_html(row: dict[str, Any]) -> str:
    """Render one grouped sample with its locator (EVTX record metadata included)."""

    meta = row.get("meta") or {}
    loc = f"{meta.get('file', '')}:{meta.get('line', meta.get('record_number', ''))}"
    extras: list[str] = []
    if meta.get("channel") not in (None, ""):
        extras.append(str(meta["channel"]))
    if meta.get("event_id") not in (None, ""):
        extras.append(f"EventID {meta['event_id']}")
    extra = (" \u00b7 " + " \u00b7 ".join(extras)) if extras else ""
    return (
        f'<div class="sample"><div class="sloc mono">'
        f'{_esc(loc)}{_esc(extra)}</div>'
        f'<pre class="val">{_esc(_log_line(row))}</pre></div>'
    )


def _log_line(row: dict[str, Any]) -> str:
    """Return the log line text for a sample, with a safe fallback.

    Aggregated findings (repeated failed probes) and some file/log rules do not
    carry ``matched_data.line``; without a fallback the sample box renders
    empty. Fall back to the raw matched content, then to the meta line number.
    """

    data = row.get("matched_data") or {}
    line = data.get("line")
    if line not in (None, ""):
        return str(line)

    # Aggregated findings carry a list of captured lines, not a single `line`.
    # Show those lines verbatim; dumping the whole dict on one line is unreadable.
    samples = data.get("sample_lines")
    if isinstance(samples, list) and samples:
        texts: list[str] = []
        for sample in samples:
            if isinstance(sample, dict):
                for key in ("text", "line", "raw", "message", "msg", "path", "uri"):
                    value = sample.get(key)
                    if value not in (None, ""):
                        texts.append(str(value))
                        break
                else:
                    texts.append(json.dumps(sample, ensure_ascii=False, default=str))
            elif sample not in (None, ""):
                texts.append(str(sample))
        if texts:
            return "\n".join(texts)

    for key in ("text", "message", "msg", "raw"):
        value = data.get(key)
        if value not in (None, ""):
            return str(value)
    if data:
        return json.dumps(data, ensure_ascii=False, indent=2, default=str)
    meta = row.get("meta") or {}
    return str(meta.get("line") or "")


def _rule_reasons(rows: list[dict[str, Any]]) -> str:
    """Render one reason block per distinct rule in an asset group."""

    blocks: list[str] = []
    for rule in _distinct_rules(rows):
        rule_rows = [r for r in rows if r.get("rule_id") == rule.get("rule_id")]
        extra = (
            f' <span class="chip gcount">+{len(rule_rows) - 1} more</span>'
            if len(rule_rows) > 1
            else ""
        )
        rule_name_attr = rule.get("rule_name") or rule.get("rule_id") or ""
        attrs = (
            f' data-rule-type="{_esc(rule.get("rule_type") or "")}"'
            f' data-rule-name="{_esc(rule_name_attr)}"'
            f' data-count="{len(rule_rows)}"'
        )
        if _is_ioc_row(rule):
            attrs += f' data-ioc-key="{_esc(_ioc_key(rule))}"'
        blocks.append(
            f'<div class="reason"{attrs}>{_finding_body(rule, len(rule_rows))}{extra}</div>'
        )
    return "".join(blocks)


def _asset_label(entry: dict[str, Any]) -> str:
    rows = entry["rows"]
    first = rows[0]
    meta = first.get("meta") or {}
    if entry["origin"] == "files":
        sha = meta.get("sha256")
        path = meta.get("file") or first.get("table") or ""
        label = f"File: {path}" if path else "File"
        if sha:
            label += f" \u00b7 SHA-256 {sha}"
        return label
    # database asset: raw text, escaped once by the caller.
    table = first.get("table") or ""
    return f"{table} \u00b7 pk {first.get('row_pk')}"


def _asset_group_html(entry: dict[str, Any]) -> str:
    rows = entry["rows"]
    origin = entry["origin"]
    rules = _distinct_rules(rows)
    count = len(rows)
    sev = _max_severity(rows)
    sev_cls = _SEV_CLASS.get(sev, "info")
    rule_names = "|".join(str(r.get("rule_name") or r.get("rule_id") or "") for r in rules)
    tags = "".join(
        f'<span class="tag">{_esc(t)}</span>'
        for t in dict.fromkeys(t for r in rows for t in (r.get("tags") or []))
    )
    label = _asset_label(entry)
    return f"""
<article class="finding group asset" data-sev="{_esc(sev)}" data-origin="{_esc(origin)}" data-module="{_esc(origin)}" data-count="{count}" data-rule="{_esc(rule_names)}">
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(label)}</span>
    <span class="chip">{_esc(origin)}</span>
    <span class="chip gcount">{_plural(len(rules), "rule")}</span>
    <span class="fmeta mono">{_plural(count, "match", "matches")}</span>
  </div>
  <div class="ftags">{tags}</div>
  <div class="gstat">{len(rules)} distinct rule(s) matched this asset &middot; highest severity {_esc(sev)}</div>
  {_rule_reasons(rows)}
</article>"""


def _db_summary_html(entry: dict[str, Any]) -> str:
    rows = entry["rows"]
    count = len(rows)
    first = rows[0]
    sev = _max_severity(rows)
    sev_cls = _SEV_CLASS.get(sev, "info")
    rule_id = first.get("rule_id")
    rule_name = first.get("rule_name") or rule_id
    table = first.get("table") or ""
    rule_id_line = f'<div class="frule mono">{_esc(rule_id)}</div>' if first.get("rule_name") else ""

    # Column set: row_pk plus up to three of the most common matched_data keys.
    key_order: list[str] = []
    for row in rows:
        for key in (row.get("matched_data") or {}):
            if key not in key_order:
                key_order.append(key)
    columns = key_order[:3]

    shown = _spread(rows, _DB_SUMMARY_ROWS)
    head = "<tr><th class='n'>#</th><th>row_pk</th>"
    head += "".join(f"<th>{_esc(col)}</th>" for col in columns)
    head += "</tr>"
    body_rows: list[str] = []
    for index, row in enumerate(shown, start=1):
        cells = [f"<td class='n'>{index}</td>", f"<td class='mono'>{_esc(row.get('row_pk'))}</td>"]
        data = row.get("matched_data") or {}
        for col in columns:
            value = data.get(col, "")
            text = value if isinstance(value, str) else json.dumps(value, default=str)
            cells.append(f"<td>{_esc(text)}</td>")
        body_rows.append("<tr>" + "".join(cells) + "</tr>")
    more = (
        f"<p class='note'>Showing {_DB_SUMMARY_ROWS} of {_fmt_int(count)} rows; "
        "the JSONL/SARIF output has every finding.</p>"
        if count > _DB_SUMMARY_ROWS
        else ""
    )
    tags = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (first.get("tags") or []))
    ioc_attrs, ioc_control, ioc_details = _group_ioc_bits(
        rows, rule_id, first.get("rule_type"), count
    )
    return f"""
<article class="finding group" data-sev="{_esc(sev)}" data-origin="{_esc(entry['origin'])}" data-module="{_esc(entry['origin'])}" data-count="{count}" data-rule="{_esc(rule_name or rule_id)}"{ioc_attrs}>
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(first.get('rule_type'))}</span>
    <span class="chip gcount">{_fmt_int(count)} grouped</span>
    {ioc_control}
    <span class="fmeta mono">{_esc(table)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  {ioc_details}
  <div class="gstat">{_plural(count, "row")} in <span class="mono">{_esc(table)}</span></div>
  <details class="block occp"><summary>Rows <span class="kind">{_fmt_int(count)} total</span></summary>
    <table class="bt">{head}{''.join(body_rows)}</table>{more}
  </details>
</article>"""


def _row_occurrences(row: dict[str, Any]) -> int:
    meta = row.get("meta") or {}
    try:
        return max(1, int(meta.get("occurrences") or 1))
    except (TypeError, ValueError):
        return 1


def _logs_group_html(entry: dict[str, Any]) -> str:
    rows = entry["rows"]
    first = rows[0]
    meta = first.get("meta") or {}
    count = sum(_row_occurrences(row) for row in rows)
    sev = _max_severity(rows)
    sev_cls = _SEV_CLASS.get(sev, "info")
    rule_id = entry["rule_id"]
    rule_name = entry["rule_name"] or rule_id
    rule_id_line = f'<div class="frule mono">{_esc(rule_id)}</div>' if entry.get("rule_name") else ""

    file_counts: Counter[str] = Counter()
    target_counts: Counter[str] = Counter()
    channel_counts: Counter[str] = Counter()
    event_id_counts: Counter[str] = Counter()
    for row in rows:
        row_meta = row.get("meta") or {}
        weight = _row_occurrences(row)
        if row_meta.get("file"):
            file_counts[str(row_meta["file"])] += weight
        if row_meta.get("path"):
            target_counts[str(row_meta["path"])] += weight
        if row_meta.get("channel") not in (None, ""):
            channel_counts[str(row_meta["channel"])] += weight
        if row_meta.get("event_id") not in (None, ""):
            event_id_counts[str(row_meta["event_id"])] += weight
    first_time, last_time = _event_bounds(rows)

    stats = [_plural(count, "finding")]
    if target_counts:
        stats.append(f"{_fmt_int(len(target_counts))} distinct targets")
    if channel_counts:
        stats.append(_plural(len(channel_counts), "channel"))
    if event_id_counts:
        stats.append(f"{_fmt_int(len(event_id_counts))} event ID(s)")
    stats.append(_plural(len(file_counts), "file"))
    if first_time and last_time:
        if first_time == last_time:
            stats.append(f"Event: {_format_event_when(first_time)}")
        else:
            stats.append(
                f"Events: {_format_event_when(first_time)} \u2192 "
                f"{_format_event_when(last_time)}"
            )

    client = meta.get("client_ip") or meta.get("remote_addr")
    key_label = f"client {client}" if client else str(meta.get("file") or "")
    http_counts, http_sensitive = _status_distribution(rows)
    http_chips = ""
    if http_counts:
        if sum(http_counts.values()) > 1 or len(http_counts) > 1:
            http_chips += _status_distribution_html(http_counts, http_sensitive)
        else:
            only_status = next(iter(http_counts))
            http_chips += _http_status_chip(
                only_status,
                f"HTTP {only_status}",
                sensitive=only_status in http_sensitive,
            )
    size_chip = _response_size_summary_html(rows)
    if size_chip:
        http_chips += (" " if http_chips else "") + size_chip
    occurrence_blocks: list[str] = []
    if target_counts and len(target_counts) < count:
        occurrence_blocks.append(_target_table("Top targets", target_counts))
    if channel_counts:
        occurrence_blocks.append(_target_table("Channels", channel_counts))
    if event_id_counts:
        occurrence_blocks.append(_target_table("Event IDs", event_id_counts))
    occurrences = "".join(occurrence_blocks)
    samples = "".join(
        _sample_html(row) for row in _spread(rows, _GROUP_SAMPLES)
    )
    more = (
        f'<p class="note">Showing the first {_GROUP_SAMPLES} of '
        f'{_fmt_int(count)} lines; the JSONL/SARIF output has every finding.</p>'
        if count > _GROUP_SAMPLES
        else ""
    )
    panel = (
        f'<details class="block occp"><summary>Occurrences '
        f'<span class="kind">{_fmt_int(count)} total</span></summary>'
        f"{occurrences}{samples}{more}</details>"
    )
    tags = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (entry.get("tags") or []))
    ioc_attrs, ioc_control, ioc_details = _group_ioc_bits(
        rows, rule_id, entry.get("rule_type"), count
    )
    return f"""
<article class="finding group" data-sev="{_esc(sev)}" data-origin="{_esc(entry['origin'])}" data-module="{_esc(entry['origin'])}" data-count="{count}" data-rule="{_esc(rule_name or rule_id)}"{ioc_attrs}>
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(entry['rule_type'])}</span>
    {http_chips}
    <span class="chip gcount">{_fmt_int(count)} grouped</span>
    {ioc_control}
    <span class="fmeta mono">{_esc(key_label)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  {ioc_details}
  <div class="gstat">{' &middot; '.join(stats)}</div>
  {panel}
</article>"""


def _files_group_html(entry: dict[str, Any]) -> str:
    rows = entry["rows"]
    first = rows[0]
    meta = first.get("meta") or {}
    count = len(rows)
    sev = _max_severity(rows)
    sev_cls = _SEV_CLASS.get(sev, "info")
    rule_id = entry["rule_id"]
    rule_name = entry["rule_name"] or rule_id
    rule_id_line = f'<div class="frule mono">{_esc(rule_id)}</div>' if entry.get("rule_name") else ""

    file_counts: Counter[str] = Counter()
    for row in rows:
        row_meta = row.get("meta") or {}
        if row_meta.get("file"):
            file_counts[str(row_meta["file"])] += 1

    item = "file" if count == 1 else "files"
    stats = [f"{_fmt_int(count)} {item}"]
    tags = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (entry.get("tags") or []))
    key_label = f"sha256 {meta.get('sha256')}" if meta.get("sha256") else str(meta.get("file") or "")
    panel = (
        f'<details class="block occp"><summary>Locations '
        f'<span class="kind">{_plural(len(file_counts), "path")}</span></summary>'
        f"{_target_table('Files', file_counts)}</details>"
    )
    ioc_attrs, ioc_control, ioc_details = _group_ioc_bits(
        rows, rule_id, entry.get("rule_type"), count
    )
    return f"""
<article class="finding group" data-sev="{_esc(sev)}" data-origin="files" data-module="files" data-count="{count}" data-rule="{_esc(rule_name or rule_id)}"{ioc_attrs}>
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(entry['rule_type'])}</span>
    <span class="chip gcount">{_fmt_int(count)} grouped</span>
    {ioc_control}
    <span class="fmeta mono">{_esc(key_label)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  {ioc_details}
  <div class="gstat">{' &middot; '.join(stats)}</div>
  {panel}
</article>"""


def _group_html(entry: dict[str, Any]) -> str:
    mode = entry.get("mode")
    rows = entry["rows"]
    if mode == "logs":
        return _logs_group_html(entry)
    # A file/DB asset matched by more than one rule is rendered asset-centric.
    if len({r.get("rule_id") for r in rows}) > 1:
        return _asset_group_html(entry)
    if mode == "db-summary":
        return _db_summary_html(entry)
    return _files_group_html(entry)


def _finding_body(row: dict[str, Any], count: int = 1) -> str:
    sev = row["severity"]
    sev_cls = _SEV_CLASS.get(sev, "info")
    kind, loc_title, loc_body = _locator(row)
    tags = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (row.get("tags") or []))
    ts = row.get("timestamp") or ""
    rule_id = row["rule_id"]
    rule_name = row["rule_name"] or rule_id
    rule_id_line = f'<div class="frule mono">{_esc(rule_id)}</div>' if row["rule_name"] else ""
    table = row["table"] or "&mdash;"
    meta = row.get("meta") or {}
    occurrences = _row_occurrences(row)
    is_log_event = (
        str(row.get("origin") or "") in ("logs", "evtx")
        or str(meta.get("module") or "") in ("logs", "evtx")
        or bool(meta.get("log_format"))
    )
    first_event, last_event = (
        _event_bounds([row]) if is_log_event else (None, None)
    )
    grouped_events = (
        occurrences > 1
        or bool(meta.get("aggregated"))
        or (
            first_event is not None
            and last_event is not None
            and first_event != last_event
        )
    )
    ts_html = _esc(ts)
    if is_log_event and first_event is not None:
        if grouped_events and last_event is not None and last_event != first_event:
            ts_html = (
                f"Events: {_format_event_when(first_event)} \u2192 "
                f"{_format_event_when(last_event)}"
            )
        elif grouped_events:
            ts_html = f"Events: {_format_event_when(first_event)}"
        else:
            ts_html = _format_event_when(first_event)
    http_chips = _row_http_chips(row, grouped=grouped_events)
    extra_chips = ""
    ioc_control = ""
    ioc_details = ""
    if _is_ioc_row(row):
        ioc_type, _ioc_value, ioc_meta = _ioc_parts(row)
        if ioc_type:
            extra_chips += f'<span class="chip ioc-chip">IOC {_esc(ioc_type)}</span>'
        else:
            extra_chips += '<span class="chip ioc-chip">IOC</span>'
        source = str(ioc_meta.get("source") or "")
        if source:
            extra_chips += f'<span class="chip">source {_esc(source)}</span>'
        ioc_control = _ioc_control(row, count)
        ioc_details = _ioc_info_html(row, count)
    if row.get("origin") == "evtx" or meta.get("module") == "evtx":
        if meta.get("channel") not in (None, ""):
            extra_chips += f'<span class="chip">channel {_esc(meta["channel"])}</span>'
        if meta.get("event_id") not in (None, ""):
            extra_chips += f'<span class="chip">EventID {_esc(meta["event_id"])}</span>'
        if meta.get("host") not in (None, ""):
            extra_chips += f'<span class="chip">host {_esc(meta["host"])}</span>'

    ev_data, ev_kind = _evidence_source(row)
    evidence_block = (
        f'<details class="block ev">'
        f'<summary>Evidence <span class="kind">{_esc(ev_kind)}</span></summary>'
        f'<table class="evtable">{_kv_rows(ev_data, "No data captured for this finding.")}</table>'
        f'</details>'
    )

    return f"""
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(row['rule_type'])}</span>
    {http_chips}
    {extra_chips}
    {ioc_control}
    <span class="fmeta mono">{_esc(table)} &middot; pk {_esc(row['row_pk'])} &middot; {ts_html}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  {ioc_details}
  <details class="block loc">
    <summary>{_esc(loc_title)} <span class="kind">{_esc(kind)}</span></summary>
    <div class="codewrap"><pre class="code">{_esc(loc_body)}</pre>
      <button class="copy" type="button">Copy</button></div>
  </details>
  {evidence_block}"""


def _finding_html(row: dict[str, Any]) -> str:
    rule_key = row.get("rule_name") or row.get("rule_id") or ""
    ioc_attr = f' data-ioc-key="{_esc(_ioc_key(row))}"' if _is_ioc_row(row) else ""
    return f"""
<article class="finding" data-sev="{_esc(row['severity'])}" data-origin="{_esc(row['origin'])}" data-module="{_esc(row['origin'])}" data-rule-type="{_esc(row.get('rule_type') or '')}" data-count="{_row_occurrences(row)}" data-rule="{_esc(rule_key)}"{ioc_attr}>
  {_finding_body(row)}
</article>"""


def _fmt_int(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return _esc(value)


def _parse_time(value: Any) -> datetime | None:
    """Parse an ISO timestamp into an aware UTC datetime (``None`` if invalid)."""

    if isinstance(value, datetime):
        when = value
    elif isinstance(value, str) and value:
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when.astimezone(UTC)


def _format_when(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


_MONTH_SHORT = (
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)


def _parse_time_any(value: Any) -> datetime | None:
    """Parse a timestamp preserving its original timezone offset when possible."""

    if isinstance(value, datetime):
        when = value
    elif isinstance(value, str) and value:
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when


def _format_event_when(value: datetime | None) -> str:
    """Compact human timestamp used for event times: ``18/Feb/2026 08:28``."""

    if value is None:
        return ""
    return (
        f"{value.day:02d}/{_MONTH_SHORT[value.month - 1]}/{value.year:04d} "
        f"{value.hour:02d}:{value.minute:02d}"
    )


def _event_bounds(rows: list[dict[str, Any]]) -> tuple[datetime | None, datetime | None]:
    first: datetime | None = None
    last: datetime | None = None
    for row in rows:
        meta = row.get("meta") or {}
        candidates = [
            candidate
            for candidate in (
                meta.get("event_first"),
                meta.get("first_seen"),
                meta.get("event_time"),
                meta.get("event_last"),
                meta.get("last_seen"),
            )
            if candidate not in (None, "")
        ]
        if not candidates:
            candidates = [row.get("timestamp")]
        for candidate in candidates:
            when = _parse_time_any(candidate)
            if when is None:
                continue
            if first is None or when < first:
                first = when
            if last is None or when > last:
                last = when
    return first, last


def _row_http_status(row: dict[str, Any]) -> int | None:
    meta = row.get("meta") or {}
    for key in ("http_status", "status"):
        value = meta.get(key)
        if value is None:
            continue
        try:
            status = int(str(value).strip())
        except (TypeError, ValueError):
            continue
        if 100 <= status <= 599:
            return status
    return None


def _row_response_size(row: dict[str, Any]) -> int | None:
    meta = row.get("meta") or {}
    for key in (
        "response_size",
        "body_bytes_sent",
        "sent_bytes",
        "bytes_read",
        "sc-bytes",
    ):
        value = meta.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text.isdigit():
            return int(text)
    return None


def _row_path(row: dict[str, Any]) -> str:
    meta = row.get("meta") or {}
    path = meta.get("path") or meta.get("uri") or meta.get("url")
    if path:
        return str(path)
    data = row.get("matched_data") or {}
    if isinstance(data, dict):
        path = data.get("path") or data.get("uri") or data.get("url")
        if path:
            return str(path)
    return ""


_SENSITIVE_PATH_TOKENS = (
    "admin",
    "wp-login",
    "wp-config",
    "xmlrpc",
    "phpmyadmin",
    "phpinfo",
    "setup",
    "install",
    "config",
    "login",
    "signin",
    "dashboard",
    "backup",
    ".env",
    ".git",
    "webshell",
    "shell.php",
    "/shell",
    "/cmd",
    "/upload",
    "/debug",
    "/console",
    "/cgi-bin",
    "/etc/passwd",
    "/actuator",
    "/server-status",
)


def _is_sensitive_path(path: str) -> bool:
    text = str(path or "").lower()
    return bool(text) and any(token in text for token in _SENSITIVE_PATH_TOKENS)


def _http_status_class(status: int, sensitive: bool = False) -> str:
    if 200 <= status < 300:
        return "http-2xx http-sensitive" if sensitive else "http-2xx"
    if status in (401, 403):
        return "http-auth"
    if status == 404:
        return "http-404"
    if 500 <= status < 600:
        return "http-5xx"
    if 400 <= status < 500:
        return "http-4xx"
    if 300 <= status < 400:
        return "http-3xx"
    return "http-other"


def _http_status_chip(
    status: int, label: str | None = None, *, sensitive: bool = False
) -> str:
    css = _http_status_class(status, sensitive)
    text = label if label is not None else f"HTTP {status}"
    title = f"HTTP {status}"
    if sensitive and 200 <= status < 300:
        title += " on sensitive path"
    return (
        f'<span class="chip http-chip {css}" data-http-status="{status}" '
        f'title="{_esc(title)}">{_esc(text)}</span>'
    )


def _response_size_chip(size: int, label: str | None = None) -> str:
    text = label if label is not None else _fmt_bytes(size)
    return (
        f'<span class="chip http-size" data-response-size="{size}" '
        f'title="Response size: {_fmt_int(size)} bytes">{_esc(text)}</span>'
    )


def _status_distribution(
    rows: list[dict[str, Any]],
) -> tuple[Counter[int], set[int]]:
    counts: Counter[int] = Counter()
    sensitive: set[int] = set()
    for row in rows:
        status = _row_http_status(row)
        if status is None:
            continue
        weight = _row_occurrences(row)
        counts[status] += weight
        if 200 <= status < 300 and _is_sensitive_path(_row_path(row)):
            sensitive.add(status)
    return counts, sensitive


def _status_distribution_html(counts: Counter[int], sensitive: set[int]) -> str:
    if not counts:
        return ""
    ordered = list(counts.items())
    parts = [
        _http_status_chip(
            status,
            f"{status}: {_fmt_int(count)}",
            sensitive=status in sensitive,
        )
        for status, count in ordered
    ]
    return (
        '<span class="http-dist" aria-label="HTTP status distribution">'
        + ' <span class="http-sep">&middot;</span> '.join(parts)
        + "</span>"
    )


def _response_size_summary_html(rows: list[dict[str, Any]]) -> str:
    sizes = [
        size
        for row in rows
        if (size := _row_response_size(row)) is not None
    ]
    if not sizes:
        return ""
    smallest, largest = min(sizes), max(sizes)
    if smallest == largest:
        return _response_size_chip(smallest)
    return _response_size_chip(
        largest,
        f"{_fmt_bytes(smallest)}\u2013{_fmt_bytes(largest)}",
    )


def _row_http_chips(row: dict[str, Any], grouped: bool = False) -> str:
    counts, sensitive = _status_distribution([row])
    bits = ""
    if counts:
        if grouped or sum(counts.values()) > 1 or len(counts) > 1:
            bits += _status_distribution_html(counts, sensitive)
        else:
            status = next(iter(counts))
            bits += _http_status_chip(
                status,
                f"HTTP {status}",
                sensitive=status in sensitive,
            )
    size = _row_response_size(row)
    if size is not None:
        bits += (" " if bits else "") + _response_size_chip(size)
    return bits


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    """Format ``count`` with a correctly pluralized noun (e.g. ``1 file``)."""

    word = singular if count == 1 else (plural or singular + "s")
    return f"{_fmt_int(count)} {word}"


def _fmt_bytes(value: int) -> str:
    size = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _breakdown_table(
    title: str,
    items: list[tuple[str, int, int | None]],
    first_header: str = "Source",
    count_header: str = "Findings",
) -> str:
    has_targets = any(targets is not None for _name, _count, targets in items)
    head = f"<tr><th>{_esc(first_header)}</th><th class='n'>{_esc(count_header)}</th>"
    if has_targets:
        head += "<th class='n'>Affected</th>"
    head += "</tr>"
    body = "".join(
        f"<tr><td>{_esc(name)}</td><td class='n'>{_fmt_int(count)}</td>"
        + (
            f"<td class='n'>{_fmt_int(targets)}</td>"
            if has_targets and targets is not None
            else ("<td class='n'>&mdash;</td>" if has_targets else "")
        )
        + "</tr>"
        for name, count, targets in items
    )
    return f"<h2>{_esc(title)}</h2><table class='bt'>{head}{body}</table>"


def _entry_html(entry: dict[str, Any]) -> str:
    if "rows" in entry:
        return _group_html(entry) if len(entry["rows"]) > 1 else _finding_html(entry["rows"][0])
    return _finding_html(entry)


# -- entity grouping (IP / file / table / user) -----------------------------

_ENTITY_LABELS = {"ip": "IP", "file": "File", "table": "Table", "user": "User"}
_ENTITY_LIMIT = 300
_ENTITY_ITEM_LIMIT = 50

_ENTITY_IP_KEYS = frozenset(
    {
        "ip",
        "ipaddress",
        "ipaddr",
        "ipv4",
        "ipv6",
        "cidr",
        "remoteaddr",
        "remoteip",
        "remoteaddress",
        "clientip",
        "clientaddr",
        "srcip",
        "sourceip",
        "srcaddr",
        "saddr",
        "sourceaddress",
        "attackerip",
        "attackeraddr",
        "dstip",
        "destip",
        "destinationip",
        "dstaddr",
        "daddr",
        "destinationaddress",
        "serverip",
        "peerip",
        "hostip",
        "ipsrc",
        "ipdst",
    }
)
_ENTITY_FILE_KEYS = frozenset(
    {
        "file",
        "filepath",
        "filename",
        "path",
        "targetpath",
        "sourcepath",
        "filepathname",
        "targetfilename",
        "sourcefilename",
        "fullpath",
        "image",
        "parentimage",
    }
)
_ENTITY_USER_KEYS = frozenset(
    {
        "user",
        "username",
        "account",
        "accountname",
        "samaccountname",
        "subjectusername",
        "targetusername",
        "userid",
        "uid",
        "login",
        "loginname",
        "owner",
        "email",
        "mail",
        "principal",
        "principalname",
        "userprincipalname",
        "displayname",
        "fullname",
        "actor",
        "actoruser",
        "processuser",
        "runas",
        "effectiveuser",
        "createdby",
        "modifiedby",
    }
)
# A dotted quad immediately preceded by ``product/`` is a software version
# (Chrome/119.0.0.0, Edg/121.0.0.0), not a network address. URL hosts
# (``http://119.0.0.0``) are preceded by ``//`` and still match.
_ENTITY_IPV4_RE = re.compile(
    r"(?<![\w.])(?<![\w-]/)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])"
)
_ENTITY_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![\w:])")


def _entity_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(key).lower())


def _walk_entity_pairs(obj: Any, depth: int = 0):
    if depth > 5:
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, (dict, list, tuple)):
                yield _entity_key(key), None
                yield from _walk_entity_pairs(value, depth + 1)
            else:
                yield _entity_key(key), value
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from _walk_entity_pairs(item, depth + 1)


def _walk_entity_strings(obj: Any, depth: int = 0):
    if depth > 5:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from _walk_entity_strings(value, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from _walk_entity_strings(item, depth + 1)


def _entity_text(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (str, int)):
        return str(value).strip().strip("\"'").strip()
    return ""


def _entity_ip(value: Any) -> str | None:
    text = _entity_text(value)
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None
        return str(network) if network.num_addresses > 1 else None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.is_unspecified or str(address) == "255.255.255.255":
        return None
    return str(address)


def _entity_file(value: Any, key: str) -> str | None:
    text = _entity_text(value)
    if not text or len(text) > 500:
        return None
    if "\n" in text or "\r" in text or text.lower().startswith(("http://", "https://")):
        return None
    if "/" in text or "\\" in text or "." in text:
        return text
    if key.endswith("filename"):
        return None
    return text if key in ("file", "path", "filepath", "targetpath", "sourcepath") else None


def _entity_user(value: Any) -> str | None:
    text = _entity_text(value)
    if not text or len(text) > 200:
        return None
    if "\n" in text or "\r" in text:
        return None
    return text


def _row_entity_refs(row: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return ``(entity_type, value, matched_field)`` references for a row."""

    refs: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(entity_type: str, value: Any, field: str) -> None:
        text = _entity_text(value)
        if not text or len(text) > 500:
            return
        key = (entity_type, text.lower())
        if key in seen:
            return
        seen.add(key)
        refs.append((entity_type, text, field))

    origin = str(row.get("origin") or "")
    if origin == "db" and row.get("table"):
        add("table", row.get("table"), "table")

    if _is_ioc_row(row):
        ioc_type, ioc_value, _meta = _ioc_parts(row)
        lowered_type = ioc_type.lower()
        if lowered_type in ("ipv4", "ipv6", "cidr"):
            add("ip", _entity_ip(ioc_value) or ioc_value, "ioc_value")
        elif lowered_type == "filename":
            add("file", ioc_value, "ioc_value")
        elif lowered_type == "email":
            add("user", ioc_value, "ioc_value")

    meta = row.get("meta")
    containers = [meta if isinstance(meta, dict) else {}, row.get("matched_data") or {}, row.get("row_data") or {}]
    for container in containers:
        if not isinstance(container, dict):
            continue
        for key, value in _walk_entity_pairs(container):
            if value is None:
                continue
            if key in _ENTITY_IP_KEYS:
                parsed_ip = _entity_ip(value)
                if parsed_ip:
                    add("ip", parsed_ip, key)
            if key in _ENTITY_FILE_KEYS and isinstance(value, str):
                parsed_file = _entity_file(value, key)
                if parsed_file:
                    add("file", parsed_file, key)
            if key in _ENTITY_USER_KEYS:
                parsed_user = _entity_user(value)
                if parsed_user:
                    add("user", parsed_user, key)

    # Network indicators embedded in captured evidence/log lines.
    for container in (row.get("matched_data") or {}, row.get("row_data") or {}):
        if not isinstance(container, dict):
            continue
        for text in _walk_entity_strings(container):
            if not text or len(text) > 4096:
                continue
            for match in _ENTITY_IPV4_RE.finditer(text):
                parsed_ip = _entity_ip(match.group(0))
                if parsed_ip:
                    add("ip", parsed_ip, "matched_data")
            for match in _ENTITY_IPV6_RE.finditer(text):
                parsed_ip = _entity_ip(match.group(0))
                if parsed_ip:
                    add("ip", parsed_ip, "matched_data")
    return refs


def _build_entity_groups(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group report entries by IP, file, table and user entities."""

    groups: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for entry_index, entry in enumerate(entries):
        rows = entry["rows"] if "rows" in entry and isinstance(entry["rows"], list) else [entry]
        for row in rows:
            for entity_type, value, field in _row_entity_refs(row):
                key = (entity_type, value.lower())
                group = groups.get(key)
                if group is None:
                    group = {"type": entity_type, "value": value, "items": {}}
                    groups[key] = group
                    order.append(key)
                rule_key = (
                    entry_index,
                    str(row.get("origin") or ""),
                    str(row.get("rule_id") or row.get("rule_name") or ""),
                )
                item = group["items"].get(rule_key)
                if item is None:
                    item = {"entry_index": entry_index, "rows": [], "field": field}
                    group["items"][rule_key] = item
                item["rows"].append(row)

    result: list[dict[str, Any]] = []
    for key in order:
        group = groups[key]
        items: list[dict[str, Any]] = []
        for item in group["items"].values():
            rows = item["rows"]
            first = rows[0]
            items.append(
                {
                    "entry_index": item["entry_index"],
                    "rows": rows,
                    "first": first,
                    "field": item["field"],
                    "severity": _max_severity(rows),
                    "origin": str(first.get("origin") or ""),
                    "rule": str(first.get("rule_name") or first.get("rule_id") or ""),
                    "rule_id": str(first.get("rule_id") or ""),
                    "rule_type": str(first.get("rule_type") or ""),
                    "count": sum(_row_occurrences(row) for row in rows),
                }
            )
        items.sort(
            key=lambda item: (
                _SEVERITIES.index(item["severity"]) if item["severity"] in _SEVERITIES else len(_SEVERITIES),
                -item["count"],
            )
        )
        group_rows = [row for item in items for row in item["rows"]]
        group["entries"] = items
        group["severity"] = _max_severity(group_rows)
        group["count"] = sum(item["count"] for item in items)
        group["rules"] = list(
            dict.fromkeys(item["rule"] for item in items if item["rule"])
        )
        group["origins"] = list(
            dict.fromkeys(item["origin"] for item in items if item["origin"])
        )
        result.append(group)
    result.sort(
        key=lambda group: (
            _SEVERITIES.index(group["severity"])
            if group["severity"] in _SEVERITIES
            else len(_SEVERITIES),
            -group["count"],
            group["type"],
            group["value"].lower(),
        )
    )
    return result


def _entity_item_html(item: dict[str, Any]) -> str:
    first = item["first"]
    severity = item["severity"]
    sev_cls = _SEV_CLASS.get(severity, "info")
    rule = item["rule"] or "finding"
    ioc_attr = f' data-ioc-key="{_esc(_ioc_key(first))}"' if _is_ioc_row(first) else ""
    meta_bits: list[str] = []
    if item.get("field"):
        meta_bits.append(str(item["field"]))
    if first.get("table"):
        meta_bits.append(str(first["table"]))
    if first.get("timestamp"):
        meta_bits.append(str(first["timestamp"]))
    meta_text = " · ".join(meta_bits)
    return (
        f'<div class="entity-item" data-sev="{_esc(severity)}" '
        f'data-origin="{_esc(item["origin"])}" data-module="{_esc(item["origin"])}" '
        f'data-rule="{_esc(rule)}" data-rule-type="{_esc(item["rule_type"])}" '
        f'data-entry-idx="{item["entry_index"]}" data-count="{item["count"]}"{ioc_attr}>'
        f'<span class="badge b-{sev_cls}">{_esc(severity)}</span>'
        f'<span class="ename">{_esc(rule)}</span>'
        f'<span class="chip">{_esc(item["rule_type"])}</span>'
        f'<span class="chip">{_esc(item["origin"])}</span>'
        f'<span class="fmeta mono">{_esc(meta_text)}</span>'
        "</div>"
    )


def _entity_card_html(group: dict[str, Any]) -> str:
    severity = group["severity"]
    sev_cls = _SEV_CLASS.get(severity, "info")
    entity_type = group["type"]
    label = _ENTITY_LABELS.get(entity_type, entity_type)
    items = group["entries"]
    shown = items[:_ENTITY_ITEM_LIMIT]
    more = (
        f'<p class="note">+ {_fmt_int(len(items) - len(shown))} more rule(s) for this entity.</p>'
        if len(items) > len(shown)
        else ""
    )
    rules_attr = "|".join(group["rules"])
    primary_origin = group["origins"][0] if group["origins"] else ""
    origins_attr = "|".join(group["origins"])
    tags: list[str] = []
    for item in items:
        for row in item["rows"]:
            for tag in row.get("tags") or []:
                text = str(tag)
                if text and text not in tags:
                    tags.append(text)
    tags_html = "".join(
        f'<span class="tag">{_esc(tag)}</span>' for tag in tags[:12]
    )
    items_html = "".join(_entity_item_html(item) for item in shown)
    modules_label = " · ".join(origin.upper() for origin in group["origins"] if origin)
    return f"""
<article class="entity-card" data-entity-type="{_esc(entity_type)}" data-entity-value="{_esc(group['value'])}" data-sev="{_esc(severity)}" data-origin="{_esc(primary_origin)}" data-module="{_esc(primary_origin)}" data-origins="{_esc(origins_attr)}" data-count="{group['count']}" data-rule="{_esc(rules_attr)}">
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(severity)}</span>
    <span class="fname mono">{_esc(group['value'])}</span>
    <span class="chip entity-type">{_esc(label)}</span>
    <span class="chip gcount">{_plural(group['count'], "finding")}</span>
    <span class="chip">{_plural(len(group['rules']), "rule")}</span>
    <span class="fmeta mono">{_esc(modules_label)}</span>
  </div>
  <div class="ftags">{tags_html}</div>
  <div class="entity-items">{items_html}</div>
  {more}
</article>"""


def _render(title: str, entries: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    sev_cards = "".join(
        f'<div class="card {_SEV_CLASS[sev]}"><div class="n">{summary["by_severity"][sev]}</div>'
        f'<div class="l">{sev.capitalize()}</div></div>'
        for sev in _SEVERITIES
    )
    sev_total = sum(summary["by_severity"].values()) or 0
    sev_bar_segments = "".join(
        f'<button type="button" class="sev-seg s-{_SEV_CLASS[sev]}" '
        f'data-sev="{sev}" style="width:{(summary["by_severity"][sev] / sev_total * 100):.2f}%" '
        f'title="{sev}: {_fmt_int(summary["by_severity"][sev])} '
        f'({(summary["by_severity"][sev] / sev_total * 100):.1f}%)"></button>'
        for sev in _SEVERITIES
        if sev_total and summary["by_severity"][sev] > 0
    )
    sev_bar_html = (
        f'<div class="sev-bar" role="group" aria-label="Severity distribution">{sev_bar_segments}</div>'
        if sev_bar_segments
        else ""
    )
    sev_boxes = "".join(
        f'<label><input type="checkbox" class="sevbox" value="{sev}" checked>'
        f'<span class="badge b-{_SEV_CLASS[sev]}">{sev}</span></label>'
        for sev in _SEVERITIES
    )
    origin_boxes = "".join(
        f'<label><input type="checkbox" class="originbox" value="{o}" checked>'
        f'<span class="badge">{o.upper()}</span></label>'
        for o in ("db", "files", "logs", "evtx", "ransomware")
    )
    rule_items = sorted(
        summary.get("rules", []),
        key=lambda item: (str(item[0]).casefold(), str(item[0])),
    )
    rule_options = "".join(
        f'<option value="{_esc(name)}">{_esc(name)} ({_fmt_int(count)})</option>'
        for name, count in rule_items
    )
    exclude_rule_options = "".join(
        f'<option value="{_esc(name)}">{_esc(name)} ({_fmt_int(count)})</option>'
        for name, count in rule_items
    )
    known_modules = ["db", "files", "logs", "evtx", "ransomware"]
    extra_modules = [m for m in summary.get("by_origin", {}) if m and m not in known_modules]
    module_options = "".join(
        f'<option value="{_esc(module)}">{_esc(module.upper())} '
        f'({_fmt_int(summary.get("by_origin", {}).get(module, 0))})</option>'
        for module in [*known_modules, *sorted(extra_modules)]
    )
    findings = "".join(_entry_html(entry) for entry in entries) or (
        '<p class="empty">No findings were produced by this scan.</p>'
    )
    all_entity_groups = _build_entity_groups(entries)
    shown_entity_groups = all_entity_groups[:_ENTITY_LIMIT]
    entities = "".join(_entity_card_html(group) for group in shown_entity_groups)
    if not entities:
        entities = '<p class="empty">No entities (IP, file, table, user) were identified.</p>'
    omitted = int(summary.get("omitted") or 0)
    truncation = (
        '<div class="trunc"><b>Report truncated.</b> Showing the '
        f'{_fmt_int(summary.get("rendered", summary.get("total", 0)))} most severe findings; '
        f'{_fmt_int(omitted)} omitted. The full set is in the JSONL/SARIF '
        "outputs (set output.handlers[].max_findings or 0 to keep them all in "
        "the HTML report).</div>"
        if omitted
        else ""
    )
    title_html = escape(title)
    project_url = escape(PROJECT_URL)
    project_url_display = escape(PROJECT_URL.removeprefix("https://").removeprefix("http://"))
    version = escape(display_version())
    total = summary["total"]
    groups = summary.get("groups", 0)
    group_note = f" &middot; {_fmt_int(groups)} group(s)" if groups else ""
    icon_b64 = base64.b64encode(ICON_SVG.encode("utf-8")).decode("ascii")
    # The badge appears only on pseudonymized (.ai.*) reports: the wrapper sets
    # meta._pseudonymized on every match it transforms, and only the wrapped
    # handler's rows carry it.
    pseudo_badge = (
        '<div class="pseudo-badge" title="Report pseudonimizzato per invio a AI">'
        f'<span class="pseudo-icon">{ICON_SVG}</span>'
        "<span>Pseudonymized for AI submission</span></div>"
        if any(
            (r.get("meta") or {}).get("_pseudonymized")
            for entry in entries
            for r in (entry["rows"] if "rows" in entry else [entry])
        )
        else ""
    )
    # Scanned target/host metadata: essential when archiving reports from
    # many clients/hosts. Rendered only when known.
    host = summary.get("host") or ""
    target = summary.get("target") or ""
    scan_id = summary.get("scan_id") or ""
    meta_bits = []
    if scan_id:
        meta_bits.append(f'<span>Scan ID <b class="mono">{_esc(scan_id)}</b></span>')
    if host:
        meta_bits.append(f"<span>Host <b>{_esc(host)}</b></span>")
    if target:
        meta_bits.append(f"<span>Target <b>{_esc(target)}</b></span>")
    meta_html = (
        f'<div class="hero-meta">{"".join(meta_bits)}</div>' if meta_bits else ""
    )

    origin_cards = "".join(
        f'<div class="ocard o-{key}">'
        f'<div class="on">{_fmt_int(summary["by_origin"].get(key, 0))}</div>'
        f'<div class="ol">{label}</div>'
        f'<div class="oa">{_fmt_int(summary["affected"].get(key, 0))} affected</div></div>'
        for key, label in (
            ("db", "Database"),
            ("files", "Files"),
            ("logs", "Logs"),
            ("evtx", "EVTX"),
            ("ransomware", "Ransomware"),
        )
    )
    type_table = _breakdown_table(
        "Rule type",
        [(name, count, None) for name, count in summary["by_type"].items()],
        first_header="Rule type",
    )
    top_rules = "".join(
        f'<li><span class="mono">{_esc(name)}</span><span class="trn">{count}</span></li>'
        for name, count in summary["top_rules"]
    ) or '<li class="ev-empty">No rules produced findings.</li>'

    # New-module breakdowns: EVTX channels/EventIDs, export anomaly kinds and
    # external-event reconciliation results. Rendered only when present so a
    # database-only report keeps its compact layout.
    evtx_col = ""
    if summary.get("evtx_channels") or summary.get("evtx_event_ids"):
        blocks: list[str] = []
        if summary.get("evtx_channels"):
            blocks.append(
                _breakdown_table(
                    "EVTX channels",
                    [(name, count, None) for name, count in summary["evtx_channels"]],
                    first_header="Channel",
                )
            )
        if summary.get("evtx_event_ids"):
            blocks.append(
                _breakdown_table(
                    "EVTX event IDs",
                    [(name, count, None) for name, count in summary["evtx_event_ids"]],
                    first_header="EventID",
                )
            )
        evtx_col = f'<div class="impact-col">{"".join(blocks)}</div>'
    anomaly_col = ""
    if summary.get("anomalies"):
        anomaly_col = (
            '<div class="impact-col">'
            + _breakdown_table(
                "Anomalies (export extract)",
                [(name, count, None) for name, count in summary["anomalies"]],
                first_header="Anomaly",
            )
            + "</div>"
        )
    external_col = ""
    external_total = (
        summary.get("external_missing_events", 0)
        + summary.get("external_conflicts", 0)
        + summary.get("external_out_of_scope", 0)
    )
    if external_total or summary.get("external_sources"):
        external_col = (
            '<div class="impact-col">'
            + _breakdown_table(
                "External reconciliation",
                [
                    ("Missing from EVTX", summary.get("external_missing_events", 0), None),
                    ("Conflicts with EVTX", summary.get("external_conflicts", 0), None),
                    (
                        "Outside scanned host/channel",
                        summary.get("external_out_of_scope", 0),
                        None,
                    ),
                    ("Export events read", summary.get("external_events", 0), None),
                ],
                first_header="Check",
                count_header="Events",
            )
            + "</div>"
        )

    ioc_col = ""
    if summary.get("ioc_findings"):
        ioc_blocks: list[str] = []
        if summary.get("ioc_types"):
            ioc_blocks.append(
                _breakdown_table(
                    "IOC findings by type",
                    [(name, count, None) for name, count in summary["ioc_types"]],
                    first_header="Type",
                )
            )
        if summary.get("ioc_sources"):
            ioc_blocks.append(
                _breakdown_table(
                    "IOC findings by source",
                    [(name, count, None) for name, count in summary["ioc_sources"]],
                    first_header="Source",
                )
            )
        if summary.get("ioc_values"):
            ioc_blocks.append(
                _breakdown_table(
                    "Top IOC indicators",
                    [(name, count, None) for name, count in summary["ioc_values"]],
                    first_header="Indicator",
                )
            )
        if ioc_blocks:
            ioc_col = f'<div class="impact-col">{"".join(ioc_blocks)}</div>'

    # Coverage & performance grouped by source. Keeping the metrics in
    # per-source panels makes the overview readable instead of a flat wall of
    # numbers and avoids repeating the same counts in the hero, cards and a
    # separate "at a glance" grid.
    items = (
        summary["files"]
        + summary["tables"]
        + summary["logs"]
        + summary.get("evtx_records", 0)
    )

    def _cov_card(value: Any, label: str) -> str:
        return (
            f'<div class="card cov"><div class="n">{_fmt_int(value)}</div>'
            f'<div class="l">{_esc(label)}</div></div>'
        )

    def _cov_group(title: str, cards: list[str]) -> str:
        return (
            '<div class="cov-group">'
            f"<h2>{_esc(title)}</h2>"
            f'<div class="cov-cards">{"".join(cards)}</div>'
            "</div>"
        )

    coverage_available = bool(summary.get("coverage_available", True))
    coverage_groups = [
        _cov_group(
            "Overview",
            [
                _cov_card(items, "Items scanned"),
                _cov_card(
                    f'{summary["duration"]:.0f}s'
                    if summary["duration"]
                    else "&mdash;",
                    "Duration",
                ),
            ],
        ),
        _cov_group(
            "Database",
            [
                _cov_card(summary["db_rows"], "Database rows"),
                _cov_card(summary["tables"], "Tables"),
                _cov_card(summary["columns"], "Table columns"),
            ],
        ),
        _cov_group(
            "Files",
            [
                _cov_card(summary["files"], "Files"),
                _cov_card(_fmt_bytes(summary["file_bytes"]), "File data scanned"),
                _cov_card(f'{summary["throughput"]:.1f} MB/s', "File throughput"),
                _cov_card(f'{summary["file_duration"]:.0f}s', "file stage"),
            ],
        ),
        _cov_group(
            "Logs",
            [
                _cov_card(summary["logs"], "Log lines"),
                _cov_card(summary["log_files"], "Log files"),
                _cov_card(_fmt_bytes(summary["log_bytes"]), "Log data scanned"),
                _cov_card(
                    f'{summary["log_throughput"]:.1f} MB/s', "Log throughput"
                ),
            ],
        ),
        _cov_group(
            "EVTX",
            [
                _cov_card(summary.get("evtx_records", 0), "EVTX events"),
                _cov_card(summary.get("evtx_files", 0), "EVTX files"),
                _cov_card(
                    _fmt_bytes(summary.get("evtx_bytes", 0)), "EVTX data scanned"
                ),
                _cov_card(
                    f'{summary.get("evtx_throughput", 0.0):.1f} MB/s',
                    "EVTX throughput",
                ),
            ],
        ),
    ]
    if not coverage_available:
        # Reports generated from findings alone (e.g. legacy DB scans created
        # before scan_results persistence) must not show misleading zero cards.
        coverage_groups = []
    extra_cards: list[str] = []
    if summary.get("ransomware_files"):
        extra_cards.append(
            _cov_card(summary["ransomware_files"], "Ransomware files inspected")
        )
    if summary.get("ioc_findings"):
        extra_cards.append(_cov_card(summary["ioc_findings"], "IOC findings"))
    if summary.get("export_events"):
        extra_cards.append(_cov_card(summary["export_events"], "Export events"))
    if summary.get("external_sources") or summary.get("external_events"):
        extra_cards.append(_cov_card(summary["external_events"], "External events"))
        extra_cards.append(
            _cov_card(summary["external_sources"], "External sources")
        )
    if external_total:
        extra_cards.append(
            _cov_card(summary.get("external_missing_events", 0), "Missing from EVTX")
        )
        extra_cards.append(
            _cov_card(summary.get("external_conflicts", 0), "External conflicts")
        )
        if summary.get("external_out_of_scope"):
            extra_cards.append(
                _cov_card(
                    summary["external_out_of_scope"],
                    "Outside scanned hosts/channels",
                )
            )
    if extra_cards:
        coverage_groups.append(_cov_group("Additional sources", extra_cards))
    coverage_html = "".join(coverage_groups)
    coverage_note_html = (
        ""
        if coverage_available
        else (
            '<p class="note">Detailed scan coverage and performance telemetry was not '
            "recorded for this scan (created by an older Vindex version).</p>"
        )
    )

    first_seen = summary.get("first_seen") or ""
    last_seen = summary.get("last_seen") or ""
    time_span_html = ""
    if first_seen or last_seen:
        if first_seen and last_seen and first_seen != last_seen:
            span_value = (
                f'<span class="mono">{_esc(first_seen)}</span>'
                '<span class="timespan-arrow">\u2192</span>'
                f'<span class="mono">{_esc(last_seen)}</span>'
            )
        else:
            span_value = f'<span class="mono">{_esc(first_seen or last_seen)}</span>'
        time_span_html = (
            '<div class="timespan">'
            '<span class="timespan-label">Finding time span</span>'
            f'<span class="timespan-values">{span_value}</span>'
            "</div>"
        )

    note_parts = [
        "Findings are grouped asset-centrically: repeated log/EVTX hits per "
        "rule and source, identical file content by SHA-256, database rows per "
        "rule and table, and any asset matched by several rules into one card.",
        "Database, files, logs and EVTX run concurrently; "
        f'{_fmt_int(summary["errors"])} scan error(s).',
    ]
    if summary.get("export_events"):
        note_parts.append(
            "Network/auth exports are extracts of logs: their anomalies and IOCs "
            "are informational context (tagged extract)."
        )
    if summary.get("external_sources"):
        note_parts.append(
            "External event exports were reconciled against the EVTX records: "
            f'{_fmt_int(summary.get("external_missing_events", 0))} missing, '
            f'{_fmt_int(summary.get("external_conflicts", 0))} conflicting and '
            f'{_fmt_int(summary.get("external_out_of_scope", 0))} outside the '
            "scanned hosts/channels."
        )
    notes_html = (
        '<ul class="report-notes">'
        + "".join(f"<li>{_esc(part)}</li>" for part in note_parts)
        + "</ul>"
    )

    ioc_panel_html = (
        '<div class="ioc-panel" id="iocPanel">'
        '<b>Triage exclusions</b>'
        '<span><span id="iocExcludedCount">0</span> IOC(s) excluded</span>'
        '<span><span id="ruleExcludedCount">0</span> rule(s) excluded</span>'
        '<button type="button" id="exportFlagged" title="Download flagged findings as CSV">Export Flagged</button>'
        '<button type="button" id="iocCopy">Copy whitelist CSV</button>'
        '<button type="button" id="iocRestore">Restore all</button>'
        '<span class="note">Exclusions are kept in this browser only; copy the '
        "whitelist CSV to add excluded IOCs to <code>iocs.whitelist_files</code> "
        "for future scans.</span>"
        "</div>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title_html}</title>
<link rel="icon" href="data:image/svg+xml;base64,{icon_b64}">
<style>
  :root {{
    --bg:#0f1419; --panel:#161c24; --panel-2:#1d2530; --border:#2a3340;
    --text:#e6edf3; --muted:#8b98a5; --accent:#4493f8;
    --code-fg:#9fe0a0;
    --critical:#b62324; --high:#d1242f; --medium:#d4a72c; --low:#2f81f7; --info:#6e7681;
    --shadow:0 8px 24px rgba(0,0,0,.25);
    color-scheme:dark;
  }}
  :root[data-theme="light"] {{
    --bg:#f6f8fa; --panel:#ffffff; --panel-2:#f0f3f6; --border:#d0d7de;
    --text:#1f2328; --muted:#59636e; --accent:#0969da;
    --code-fg:#116329;
    --critical:#cf222e; --high:#e16f24; --medium:#bf8700; --low:#0969da; --info:#6e7781;
    --shadow:0 6px 20px rgba(31,35,40,.08);
    color-scheme:light;
  }}
  *{{box-sizing:border-box;}}
  body{{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    background:var(--bg);color:var(--text);font-size:14px;line-height:1.45;}}
  header.hero{{position:relative;padding:32px 24px 26px;text-align:center;border-bottom:1px solid var(--border);
    background:radial-gradient(1200px 220px at 50% -40%,rgba(68,147,248,.28),transparent 70%),
      linear-gradient(180deg,var(--panel-2) 0%,var(--panel) 100%);}}
  .theme-toggle{{position:absolute;top:16px;right:20px;background:var(--panel-2);color:var(--text);
    border:1px solid var(--border);border-radius:999px;padding:5px 12px;font-size:12px;cursor:pointer;
    display:inline-flex;align-items:center;gap:6px;transition:border-color .15s,color .15s;}}
  .theme-toggle:hover{{border-color:var(--accent);color:var(--accent);}}
  header.hero a.brand{{display:block;text-decoration:none;transition:transform .15s ease;}}
  header.hero a.brand:hover{{transform:translateY(-2px);}}
  header.hero .brand{{width:64px;height:64px;margin:0 auto 10px;line-height:0;
    filter:drop-shadow(0 6px 18px rgba(68,147,248,.35));}}
  header.hero .brand svg{{width:100%;height:100%;display:block;}}
  header.hero .hero-title{{font-size:24px;font-weight:700;letter-spacing:.01em;}}
  header.hero .hero-sub{{color:var(--muted);font-size:13px;margin-top:4px;}}
  header.hero .hero-meta{{display:flex;justify-content:center;gap:18px;flex-wrap:wrap;margin-top:10px;
    color:var(--muted);font-size:12px;}}
  header.hero .hero-meta span{{max-width:100%;min-width:0;}}
  header.hero .hero-meta b{{color:var(--text);font-weight:600;margin-left:4px;overflow-wrap:anywhere;
    display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;
    vertical-align:top;}}
  .pseudo-badge{{display:inline-flex;align-items:center;gap:6px;margin-top:14px;padding:4px 12px;
    background:var(--panel-2);border:1px solid var(--border);border-radius:999px;font-size:11px;color:var(--muted);}}
  .pseudo-icon{{width:16px;height:16px;flex:0 0 auto;opacity:0.7;line-height:0;}}
  .pseudo-icon svg{{width:100%;height:100%;display:block;}}
  main{{padding:20px 28px 80px;max-width:1400px;margin:0 auto;}}
  .report-section{{margin-bottom:22px;}}
  .section-head{{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 10px;}}
  .section-head .section-title{{margin:0;}}
  .collapse-btn{{background:var(--panel-2);color:var(--muted);border:1px solid var(--border);border-radius:6px;
    padding:3px 10px;font-size:11px;cursor:pointer;transition:border-color .15s,color .15s;}}
  .collapse-btn:hover{{border-color:var(--accent);color:var(--text);}}
  .collapsible-body[hidden]{{display:none;}}
  .section-title{{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);
    font-weight:600;margin:0 0 10px;}}
  .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:0;}}
  .card{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;
    transition:transform .12s,border-color .15s,box-shadow .15s;}}
  .card.is-clickable{{cursor:pointer;}}
  .card.is-clickable:hover{{transform:translateY(-1px);border-color:var(--accent);}}
  .card.is-active{{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset;}}
  .sev-bar{{display:flex;height:8px;border-radius:999px;overflow:hidden;margin-top:10px;
    background:var(--panel);border:1px solid var(--border);gap:1px;}}
  .sev-seg{{border:none;padding:0;margin:0;height:100%;cursor:pointer;transition:opacity .15s,filter .15s;}}
  .sev-seg:hover{{filter:brightness(1.2);}}
  .s-crit{{background:var(--critical);}} .s-high{{background:var(--high);}}
  .s-med{{background:var(--medium);}} .s-low{{background:var(--low);}} .s-info{{background:var(--info);}}
  .card .n{{font-size:26px;font-weight:700;line-height:1;}}
  .card .l{{color:var(--muted);font-size:12px;margin-top:6px;text-transform:uppercase;letter-spacing:.04em;}}
  .card.crit .n{{color:var(--critical);}} .card.high .n{{color:var(--high);}}
  .card.med .n{{color:var(--medium);}} .card.low .n{{color:var(--low);}} .card.info .n{{color:var(--info);}}
  .card.cov .n{{font-size:17px;color:var(--text);line-height:1.15;overflow-wrap:anywhere;}}
  .card.cov .l{{font-size:10px;margin-top:4px;letter-spacing:.03em;}}
  .impact-top{{margin:0 0 14px;}}
  .impact{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;
    align-items:start;margin:0;}}
  .impact-col{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 16px;
    min-width:0;margin:0;}}
  .origins{{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;}}
  .ocard{{background:var(--bg);border:1px solid var(--border);border-top:3px solid var(--border);
    border-radius:6px;padding:10px;text-align:center;min-width:0;cursor:pointer;
    transition:transform .12s,border-color .15s,box-shadow .15s;}}
  .ocard:hover{{transform:translateY(-1px);border-color:var(--accent);}}
  .ocard.is-active{{box-shadow:0 0 0 1px var(--accent) inset;border-color:var(--accent);}}
  .ocard .on{{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums;}}
  .ocard .ol{{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-top:2px;}}
  .ocard .oa{{font-size:11px;color:var(--muted);margin-top:4px;}}
  .ocard.o-db{{border-top-color:var(--accent);}}
  .ocard.o-files{{border-top-color:var(--medium);}}
  .ocard.o-logs{{border-top-color:var(--info);}}
  .ocard.o-evtx{{border-top-color:var(--high);}}
  .ocard.o-ransomware{{border-top-color:var(--critical);}}
  .ocard.o-db .on{{color:var(--accent);}} .ocard.o-files .on{{color:var(--medium);}}
  .ocard.o-logs .on{{color:var(--info);}}
  .ocard.o-evtx .on{{color:var(--high);}}
  .ocard.o-ransomware .on{{color:var(--critical);}}
  .coverage{{background:linear-gradient(135deg,rgba(68,147,248,.10),rgba(34,211,238,.05));
    border:1px solid var(--border);border-radius:10px;padding:16px 18px;}}
  .coverage .section-title{{margin-bottom:12px;}}
  .coverage-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;}}
  .cov-group{{background:rgba(15,20,25,.55);border:1px solid var(--border);border-radius:8px;
    padding:10px 12px;min-width:0;}}
  .cov-group h2{{font-size:11px;margin:0 0 8px;color:var(--muted);text-transform:uppercase;
    letter-spacing:.05em;font-weight:600;}}
  .cov-cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(95px,1fr));gap:8px;}}
  .cov-cards .card.cov{{background:var(--panel);padding:8px 10px;border-radius:6px;min-width:0;}}
  .timespan{{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px;padding:8px 12px;
    background:var(--panel);border:1px solid var(--border);border-radius:6px;font-size:12px;}}
  .timespan-label{{color:var(--muted);text-transform:uppercase;font-size:11px;letter-spacing:.04em;
    font-weight:600;}}
  .timespan-values{{display:flex;gap:8px;align-items:center;flex-wrap:wrap;color:var(--text);}}
  .timespan-values .mono{{white-space:nowrap;font-size:12px;}}
  .timespan-arrow{{color:var(--muted);}}
  .report-notes{{margin:12px 0 0;padding-left:18px;color:var(--muted);font-size:12px;
    display:grid;gap:4px;}}
  .impact-col h2{{font-size:12px;margin:0 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-weight:600;}}
  .impact-col h2:not(:first-child){{margin-top:16px;}}
  .impact table.bt{{width:100%;border-collapse:collapse;font-size:13px;}}
  .impact table.bt th{{text-align:left;color:var(--muted);font-weight:600;padding:4px 0;font-size:11px;
    text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--border);}}
  .impact table.bt td{{padding:5px 0;border-bottom:1px solid var(--border);}}
  .impact table.bt tr:last-child td{{border-bottom:none;}}
  .impact table.bt td.n{{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}}
  .toprules{{margin:0;padding-left:20px;font-size:13px;}}
  .toprules li{{margin:4px 0;display:flex;gap:12px;justify-content:space-between;align-items:flex-start;min-width:0;
    cursor:pointer;border-radius:4px;padding:2px 4px;margin-left:-4px;}}
  .toprules li:hover{{background:var(--panel-2);color:var(--accent);}}
  .toprules .mono{{overflow-wrap:anywhere;word-break:break-word;min-width:0;flex:1;line-height:1.3;}}
  .toprules .trn{{color:var(--muted);font-variant-numeric:tabular-nums;flex:0 0 auto;}}
  .note{{margin-top:10px;color:var(--muted);font-size:12px;}}
  .filters{{position:sticky;top:0;z-index:5;background:var(--panel);border:1px solid var(--border);
    border-radius:10px;padding:12px 16px;margin-bottom:14px;box-shadow:var(--shadow);}}
  .filters.is-unpinned{{position:static;box-shadow:none;}}
  .filters-head{{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px;}}
  .filters-head-right{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;}}
  .filters-title{{margin:0;}}
  .filter-grid{{display:grid;grid-template-columns:minmax(220px,1.5fr) minmax(180px,1fr) minmax(140px,.8fr) minmax(140px,.8fr) minmax(140px,.8fr);
    gap:10px 12px;align-items:end;}}
  .filters .group{{display:flex;flex-direction:column;gap:4px;min-width:0;}}
  .filters label{{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em;}}
  .filters input[type=search],.filters select{{background:var(--bg);color:var(--text);border:1px solid var(--border);
    border-radius:6px;padding:6px 10px;font-size:13px;min-width:0;width:100%;}}
  .exclude-drawer{{margin-top:10px;padding-top:10px;border-top:1px solid var(--border);}}
  .exclude-drawer[hidden]{{display:none;}}
  .filters select[multiple]{{height:170px;padding:6px;overflow-y:auto;font-size:13px;line-height:1.45;}}
  .filters select[multiple] option{{padding:4px 8px;border-radius:4px;}}
  .filter-hint{{color:var(--muted);font-size:11px;line-height:1.35;margin-top:4px;display:block;}}
  .filters input[type=search]:focus,.filters select:focus{{outline:none;border-color:var(--accent);}}
  .filter-row{{display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center;margin-top:10px;
    padding-top:10px;border-top:1px solid var(--border);}}
  .filter-row .group{{flex:0 0 auto;flex-direction:row;align-items:center;gap:8px;}}
  .sev-toggles{{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}}
  .sev-toggles label{{display:flex;align-items:center;gap:5px;color:var(--text);text-transform:none;letter-spacing:0;font-size:12.5px;cursor:pointer;}}
  .btns{{display:flex;gap:6px;flex-wrap:wrap;}}
  .btns button{{background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:6px;
    padding:5px 10px;font-size:12px;cursor:pointer;transition:border-color .15s,color .15s,background .15s;}}
  .btns button:hover{{border-color:var(--accent);color:var(--accent);}}
  .btns button.is-active{{background:rgba(68,147,248,.16);border-color:var(--accent);color:var(--accent);}}
  .count{{color:var(--muted);font-size:12px;white-space:nowrap;font-variant-numeric:tabular-nums;}}
  @media (max-width:980px){{
    .filter-grid{{grid-template-columns:1fr 1fr;}}
  }}
  @media (max-width:640px){{
    .filter-grid{{grid-template-columns:1fr;}}
    .filters select[multiple]{{height:150px;}}
  }}
  .ioc-exclude{{display:inline-flex;align-items:center;gap:5px;font-size:11px;color:var(--muted);
    background:var(--panel-2);border:1px solid var(--border);border-radius:6px;padding:2px 8px;cursor:pointer;}}
  .ioc-exclude input{{margin:0;accent-color:var(--accent);}}
  .ioc-exclude:hover{{border-color:var(--accent);color:var(--accent);}}
  .ioc-chip{{border-color:rgba(212,167,44,.5);color:var(--medium);}}
  .ioc-panel{{display:flex;gap:12px;align-items:center;flex-wrap:wrap;background:var(--panel);
    border:1px solid var(--border);border-radius:8px;padding:10px 14px;margin:0 0 14px;
    font-size:12px;color:var(--muted);}}
  .ioc-panel b{{color:var(--text);}}
  .ioc-panel button{{background:var(--panel-2);color:var(--text);border:1px solid var(--border);
    border-radius:6px;padding:5px 10px;font-size:12px;cursor:pointer;}}
  .ioc-panel button:hover:not(:disabled){{border-color:var(--accent);color:var(--accent);}}
  .ioc-panel button:disabled{{opacity:.45;cursor:not-allowed;}}
  .ioc-panel .note{{margin:0;}}
  .finding{{background:var(--panel);border:1px solid var(--border);border-left-width:4px;border-radius:8px;
    padding:14px 16px;margin-bottom:14px;transition:border-color .15s,opacity .15s;}}
  .finding:hover{{border-color:color-mix(in srgb,var(--accent) 45%,var(--border));}}
  .finding[data-triage="reviewed"],.finding[data-triage="fp"]{{opacity:.62;}}
  .finding[data-triage="flagged"]{{box-shadow:0 0 0 1px rgba(212,167,44,.45) inset;}}
  .triage-btn{{background:var(--panel-2);color:var(--muted);border:1px solid var(--border);border-radius:999px;
    padding:2px 9px;font-size:11px;cursor:pointer;display:inline-flex;align-items:center;gap:4px;
    transition:border-color .15s,color .15s,background .15s;}}
  .triage-btn:hover{{border-color:var(--accent);color:var(--text);}}
  .triage-btn[data-state="flagged"]{{border-color:var(--medium);color:var(--medium);background:rgba(212,167,44,.12);}}
  .triage-btn[data-state="reviewed"]{{border-color:#2ea043;color:#3fb950;background:rgba(46,160,67,.12);}}
  .triage-btn[data-state="fp"]{{border-color:var(--info);color:var(--muted);text-decoration:line-through;}}
  .finding[data-sev=CRITICAL]{{border-left-color:var(--critical);}}
  .finding[data-sev=HIGH]{{border-left-color:var(--high);}}
  .finding[data-sev=MEDIUM]{{border-left-color:var(--medium);}}
  .finding[data-sev=LOW]{{border-left-color:var(--low);}}
  .finding[data-sev=INFO]{{border-left-color:var(--info);}}
  .entity-card{{background:var(--panel);border:1px solid var(--border);border-left:4px solid var(--border);
    border-radius:8px;padding:14px 16px;margin-bottom:14px;}}
  .entity-card[data-sev=CRITICAL]{{border-left-color:var(--critical);}}
  .entity-card[data-sev=HIGH]{{border-left-color:var(--high);}}
  .entity-card[data-sev=MEDIUM]{{border-left-color:var(--medium);}}
  .entity-card[data-sev=LOW]{{border-left-color:var(--low);}}
  .entity-card[data-sev=INFO]{{border-left-color:var(--info);}}
  .entity-card .fname{{overflow-wrap:anywhere;word-break:break-word;}}
  .entity-type{{border-color:rgba(68,147,248,.5);color:var(--accent);}}
  .entity-items{{display:flex;flex-direction:column;gap:6px;margin-top:10px;}}
  .entity-item{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;background:var(--bg);
    border:1px solid var(--border);border-radius:6px;padding:8px 10px;}}
  .entity-item .ename{{font-weight:600;font-size:13px;overflow-wrap:anywhere;}}
  .entity-item .fmeta{{margin-left:auto;overflow-wrap:anywhere;}}
  .view-switch{{display:flex;gap:6px;align-items:center;}}
  .fhead{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;}}
  .fname{{font-weight:600;font-size:15px;}}
  .chip{{background:var(--panel-2);border:1px solid var(--border);border-radius:4px;padding:1px 7px;font-size:11px;color:var(--muted);}}
  .http-chip,.http-size{{font-variant-numeric:tabular-nums;white-space:nowrap;}}
  .http-chip.http-2xx{{background:rgba(46,160,67,.14);border-color:rgba(46,160,67,.45);color:#3fb950;}}
  .http-chip.http-2xx.http-sensitive{{background:rgba(212,167,44,.16);border-color:rgba(212,167,44,.5);color:var(--medium);}}
  .http-chip.http-auth{{background:rgba(68,147,248,.12);border-color:rgba(139,152,165,.55);color:#8fb8e8;}}
  .http-chip.http-404{{background:rgba(110,118,129,.16);border-color:rgba(110,118,129,.5);color:var(--muted);}}
  .http-chip.http-5xx{{background:rgba(209,36,47,.14);border-color:rgba(209,36,47,.5);color:#ff7b72;}}
  .http-chip.http-3xx,.http-chip.http-4xx{{background:rgba(68,147,248,.08);border-color:rgba(68,147,248,.3);color:var(--accent);}}
  .http-dist{{display:inline-flex;align-items:center;gap:5px;flex-wrap:wrap;}}
  .http-sep{{color:var(--muted);font-size:11px;}}
  pre.val mark,pre.code mark,.sample mark{{background:rgba(212,167,44,.30);color:inherit;padding:0 1px;border-radius:2px;}}
  .fmeta{{color:var(--muted);font-size:12px;margin-left:auto;}}
  .finding.group{{background:linear-gradient(180deg,rgba(68,147,248,.04),var(--panel) 40%);}}
  .gcount{{background:rgba(68,147,248,.14);border-color:rgba(68,147,248,.4);color:var(--accent);}}
  .gstat{{color:var(--muted);font-size:12px;margin-top:6px;}}
  .reason{{border:1px solid var(--border);border-radius:6px;padding:10px 12px;margin:0 0 10px;background:var(--bg);}}
  .reason:last-child{{margin-bottom:0;}}
  .block.occp table.bt{{width:calc(100% - 24px);margin:0 12px 8px;border-collapse:collapse;font-size:12.5px;}}
  .block.occp table.bt td,.block.occp table.bt th{{padding:4px 6px;border-bottom:1px solid var(--border);
    overflow-wrap:anywhere;word-break:break-word;text-align:left;vertical-align:top;}}
  .block.occp table.bt th{{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.04em;}}
  .block.occp table.bt tr:last-child td{{border-bottom:none;}}
  .block.occp table.bt td.n{{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;width:1%;}}
  .occ-title{{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);
    margin:0 12px 6px;}}
  .sample{{margin:0 12px 10px;}}
  .sloc{{color:var(--muted);font-size:11.5px;margin-bottom:3px;overflow-wrap:anywhere;}}
  .sample pre.val{{background:var(--panel);border:1px solid var(--border);border-radius:6px;
    padding:8px 10px;color:var(--code-fg);max-height:160px;}}
  .frule{{color:var(--muted);font-size:12px;margin:4px 0;}}
  .ftags{{margin:6px 0;}}
  .tag{{display:inline-block;background:var(--panel-2);border:1px solid var(--border);border-radius:4px;
    padding:1px 6px;margin:1px 4px 1px 0;font-size:11px;color:var(--muted);cursor:pointer;
    transition:border-color .15s,color .15s;}}
  .tag:hover{{border-color:var(--accent);color:var(--accent);}}
  .badge{{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;color:#fff;}}
  .b-crit{{background:var(--critical);}} .b-high{{background:var(--high);}}
  .b-med{{background:var(--medium);color:#1a1a1a;}} .b-low{{background:var(--low);}} .b-info{{background:var(--info);}}
  .block{{margin-top:10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);}}
  .block>summary{{cursor:pointer;padding:8px 12px;font-size:12px;font-weight:600;color:var(--text);
    text-transform:uppercase;letter-spacing:.05em;list-style:none;display:flex;align-items:center;gap:8px;}}
  .block>summary::-webkit-details-marker{{display:none;}}
  .block>summary::before{{content:"▸";color:var(--muted);font-size:11px;transition:transform .12s;}}
  .block[open]>summary::before{{transform:rotate(90deg);}}
  .block>summary .kind{{text-transform:none;letter-spacing:0;background:var(--panel-2);border:1px solid var(--border);
    border-radius:4px;padding:0 6px;font-size:10px;color:var(--muted);font-weight:400;}}
  .block .evtable{{border:none;border-radius:0;}}
  .codewrap{{position:relative;margin:0 12px 12px;}}
  pre.code{{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px;
    margin:0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    font-size:12.5px;color:var(--code-fg);}}
  .copy{{position:absolute;top:8px;right:8px;background:var(--panel-2);color:var(--text);
    border:1px solid var(--border);border-radius:5px;padding:3px 9px;font-size:11px;cursor:pointer;}}
  .copy:hover{{border-color:var(--accent);color:var(--accent);}}
  table.evtable{{width:100%;border-collapse:collapse;background:var(--bg);border:1px solid var(--border);border-radius:6px;overflow:hidden;}}
  .block table.evtable{{margin:0 12px 12px;width:calc(100% - 24px);}}
  .evtable th{{text-align:left;vertical-align:top;background:var(--panel-2);color:var(--muted);font-weight:600;
    padding:8px 12px;border-bottom:1px solid var(--border);white-space:nowrap;font-size:12px;width:1%;}}
  .evtable td{{padding:8px 12px;border-bottom:1px solid var(--border);}}
  .evtable tr:last-child th,.evtable tr:last-child td{{border-bottom:none;}}
  .evtable .ev-empty{{color:var(--muted);font-style:italic;}}
  pre.val{{margin:0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    font-size:12.5px;max-height:260px;overflow:auto;}}
  .mono{{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;}}
  .empty{{color:var(--muted);text-align:center;padding:40px;}}
  .trunc{{margin:14px 0;padding:10px 14px;border:1px solid #d9a441;border-radius:8px;background:#3a2f12;color:#f2d79b;font-size:13px;}}
  footer.report-footer{{padding:18px 24px 28px;text-align:center;color:var(--muted);font-size:12px;border-top:1px solid var(--border);}}
  footer.report-footer a{{color:var(--accent);text-decoration:none;}}
  footer.report-footer a:hover{{text-decoration:underline;}}
  .scroll-top{{position:fixed;right:22px;bottom:22px;z-index:20;background:var(--panel);color:var(--text);
    border:1px solid var(--border);border-radius:999px;padding:8px 14px;font-size:12px;cursor:pointer;
    box-shadow:var(--shadow);opacity:0;pointer-events:none;transition:opacity .18s,border-color .15s;}}
  .scroll-top.is-visible{{opacity:1;pointer-events:auto;}}
  .scroll-top:hover{{border-color:var(--accent);color:var(--accent);}}
  @media print {{
    :root{{--bg:#ffffff;--panel:#ffffff;--panel-2:#f6f8fa;--border:#d0d7de;--text:#1f2328;--muted:#57606a;--code-fg:#116329;}}
    body{{background:#fff;color:#1f2328;}}
    .filters,.ioc-panel,.triage-btn,.copy,.theme-toggle,.collapse-btn,.scroll-top{{display:none !important;}}
    .finding{{break-inside:avoid;box-shadow:none;opacity:1 !important;}}
    main{{padding:12px;max-width:none;}}
  }}
</style>
</head>
<body>
<header class="hero">
  <button type="button" class="theme-toggle" id="themeToggle" aria-label="Toggle color theme" title="Switch light/dark theme">Light theme</button>
  <a class="brand" href="{project_url}" rel="noopener noreferrer" title="Vindex — {project_url_display}" aria-label="Vindex project homepage">{ICON_SVG}</a>
  <div class="hero-title">{title_html}</div>
  <div class="hero-sub">{total} finding(s){group_note} &middot; generated {escape(_now())}</div>
  {meta_html}
  {pseudo_badge}
</header>
<main>
  <section class="report-section">
    <h2 class="section-title">Findings summary</h2>
    <section class="cards">
      <div class="card"><div class="n">{total}</div><div class="l">Total findings</div></div>
      <div class="card"><div class="n">{_fmt_int(groups)}</div><div class="l">Grouped entries</div></div>
      {sev_cards}
    </section>
    {sev_bar_html}
  </section>

  <section class="report-section coverage">
    <div class="section-head">
      <h2 class="section-title">Scan coverage &amp; performance</h2>
      <button type="button" class="collapse-btn" data-collapse="coverageBody" aria-expanded="true">Collapse</button>
    </div>
    <div class="collapsible-body" id="coverageBody">
      {coverage_note_html}
      <div class="coverage-grid">
        {coverage_html}
      </div>
      {time_span_html}
      {notes_html}
    </div>
  </section>

  <section class="report-section">
    <div class="section-head">
      <h2 class="section-title">Breakdown</h2>
      <button type="button" class="collapse-btn" data-collapse="breakdownBody" aria-expanded="true">Collapse</button>
    </div>
    <div class="collapsible-body" id="breakdownBody">
      <div class="impact-top">
        <div class="impact-col">
          <h2>Findings by origin</h2>
          <div class="origins">{origin_cards}</div>
        </div>
      </div>
      <div class="impact">
        <div class="impact-col">
          {type_table}
          <h2>Top rules</h2>
          <ol class="toprules">{top_rules}</ol>
        </div>
        {evtx_col}
        {anomaly_col}
        {external_col}
        {ioc_col}
      </div>
    </div>
  </section>

  <section class="filters" id="filtersBar" aria-label="Filter findings">
    <div class="filters-head">
      <h2 class="section-title filters-title">Filter findings</h2>
      <div class="filters-head-right">
        <span class="count" id="count">{total} findings shown</span>
        <div class="btns">
          <button type="button" id="critHighBtn" title="Show only Critical &amp; High findings">Crit + High</button>
          <button type="button" id="toggleExcludeDrawer" aria-expanded="false">Exclude rules (<span id="excludeDrawerBadge">0</span>)</button>
          <button type="button" id="openAll">Open all</button>
          <button type="button" id="closeAll">Close all</button>
          <button type="button" id="exportVisibleCsv" title="Download currently visible findings as CSV">Export CSV</button>
          <button type="button" id="exportEntitiesCsv" title="Download currently visible entities and findings as CSV">Export entities CSV</button>
          <span class="view-switch" role="group" aria-label="Report view">
            <button type="button" id="viewFindings" class="is-active" title="Show findings grouped by rule/asset">Findings view</button>
            <button type="button" id="viewEntities" title="Show findings grouped by entity (IP, file, table, user)">Entity view</button>
          </span>
          <button type="button" id="pinFilters" class="is-active" title="Pin or unpin filter bar while scrolling">Pinned</button>
          <button type="button" id="resetFilters" title="Reset all active filters">Reset</button>
        </div>
      </div>
    </div>
    <div class="filter-grid">
      <div class="group">
        <label for="textFilter">Search</label>
        <input type="search" id="textFilter" placeholder="IP, file path, table, rule… (press /)" autocomplete="off">
      </div>
      <div class="group">
        <label for="ruleFilter">Rule</label>
        <select id="ruleFilter">
          <option value="">All rules</option>
          {rule_options}
        </select>
      </div>
      <div class="group">
        <label for="sortFilter">Sort by</label>
        <select id="sortFilter">
          <option value="default">Default (severity)</option>
          <option value="count-desc">Matches (high &rarr; low)</option>
          <option value="rule-asc">Rule (A &rarr; Z)</option>
          <option value="ts-desc">Timestamp (newest)</option>
          <option value="ts-asc">Timestamp (oldest)</option>
        </select>
      </div>
      <div class="group">
        <label for="triageFilter">Triage status</label>
        <select id="triageFilter">
          <option value="all">All statuses</option>
          <option value="unreviewed">Unreviewed only</option>
          <option value="flagged">Flagged only</option>
          <option value="reviewed">Reviewed only</option>
          <option value="fp">False positives only</option>
          <option value="hide-done">Hide reviewed &amp; FP</option>
        </select>
      </div>
      <div class="group">
        <label for="moduleFilter">Module</label>
        <select id="moduleFilter">
          <option value="">All modules</option>
          {module_options}
        </select>
      </div>
    </div>
    <div class="exclude-drawer" id="excludeDrawer" hidden>
      <div class="group">
        <label for="excludeRuleSearch">Find rule</label>
        <input type="search" id="excludeRuleSearch" placeholder="Filter excluded rules…" autocomplete="off">
        <label for="excludeRules">Exclude rules</label>
        <select id="excludeRules" multiple size="10" title="Click a rule to toggle exclusion (Ctrl/Cmd-click is also supported)">
          {exclude_rule_options}
        </select>
        <span class="filter-hint">Click rules to hide them from the report (click again to restore); Ctrl/Cmd-click is also supported.</span>
      </div>
    </div>
    <div class="filter-row">
      <div class="group">
        <label>Severity</label>
        <div class="sev-toggles">{sev_boxes}</div>
      </div>
      <div class="group">
        <label>Origin</label>
        <div class="sev-toggles">{origin_boxes}</div>
      </div>
      <div class="group">
        <label>IOC</label>
        <div class="sev-toggles">
          <label><input type="checkbox" id="hideIocs"> Hide IOC findings</label>
        </div>
      </div>
    </div>
  </section>
  {ioc_panel_html}
  {truncation}
  <section id="findings" class="report-section">
    <h2 class="section-title">Findings</h2>
{findings}
  </section>
  <p class="empty" id="empty" hidden>No findings match the current filters.</p>
  <section id="entities" class="report-section entity-view" hidden>
    <div class="section-head">
      <h2 class="section-title">Entities</h2>
      <span class="count" id="entityCount">{_fmt_int(len(all_entity_groups))} entities</span>
    </div>
    <p class="note">Findings grouped by entity (IP, file, table, user). Severity, module, rule, triage and search filters apply to both views.</p>
{entities}
    <p class="empty" id="entityEmpty" hidden>No entities match the current filters.</p>
  </section>
</main>
<footer class="report-footer">
  Generated by <a href="{project_url}" rel="noopener noreferrer">Vindex</a> v{version}
  &middot; <a href="{project_url}" rel="noopener noreferrer">{project_url_display}</a>
</footer>
<button type="button" class="scroll-top" id="scrollTopBtn" aria-label="Back to top">&uarr; Top</button>
<script>
(function(){{
  "use strict";
  var arts = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var boxes = Array.prototype.slice.call(document.querySelectorAll('.sevbox'));
  var originBoxes = Array.prototype.slice.call(document.querySelectorAll('.originbox'));
  var hideIocs = document.getElementById('hideIocs');
  var textFilter = document.getElementById('textFilter');
  var ruleFilter = document.getElementById('ruleFilter');
  var sortFilter = document.getElementById('sortFilter');
  var triageFilter = document.getElementById('triageFilter');
  var excludeRules = document.getElementById('excludeRules');
  var excludeRuleSearch = document.getElementById('excludeRuleSearch');
  var excludeDrawer = document.getElementById('excludeDrawer');
  var toggleExcludeDrawer = document.getElementById('toggleExcludeDrawer');
  var excludeDrawerBadge = document.getElementById('excludeDrawerBadge');
  var filtersBar = document.getElementById('filtersBar');
  var pinFilters = document.getElementById('pinFilters');
  var critHighBtn = document.getElementById('critHighBtn');
  var resetFilters = document.getElementById('resetFilters');
  var exportVisibleCsv = document.getElementById('exportVisibleCsv');
  var exportEntitiesCsv = document.getElementById('exportEntitiesCsv');
  var exportFlagged = document.getElementById('exportFlagged');
  var moduleFilter = document.getElementById('moduleFilter');
  var viewFindingsBtn = document.getElementById('viewFindings');
  var viewEntitiesBtn = document.getElementById('viewEntities');
  var entitiesSec = document.getElementById('entities');
  var entityCards = Array.prototype.slice.call(document.querySelectorAll('.entity-card'));
  var entityCount = document.getElementById('entityCount');
  var entityEmpty = document.getElementById('entityEmpty');
  var themeToggle = document.getElementById('themeToggle');
  var scrollTopBtn = document.getElementById('scrollTopBtn');
  var findingsSec = document.getElementById('findings');
  var count = document.getElementById('count');
  var empty = document.getElementById('empty');
  var iocBoxes = Array.prototype.slice.call(document.querySelectorAll('.iocbox'));
  var iocCopy = document.getElementById('iocCopy');
  var iocRestore = document.getElementById('iocRestore');
  var excluded = {{}};
  var excludedRules = {{}};
  var triageMap = {{}};
  var reportPath = (window.location && window.location.pathname) ? window.location.pathname : 'report';
  var storageKey = 'vindex:ioc-exclusions:' + reportPath;
  var ruleStorageKey = 'vindex:rule-exclusions:' + reportPath;
  var triageStorageKey = 'vindex:triage:' + reportPath;
  var themeStorageKey = 'vindex:theme';
  try {{
    var raw = window.localStorage.getItem(storageKey);
    if (raw) excluded = JSON.parse(raw) || {{}};
    var rawRules = window.localStorage.getItem(ruleStorageKey);
    if (rawRules) excludedRules = JSON.parse(rawRules) || {{}};
    var rawTriage = window.localStorage.getItem(triageStorageKey);
    if (rawTriage) triageMap = JSON.parse(rawTriage) || {{}};
  }} catch (e) {{ excluded = {{}}; excludedRules = {{}}; triageMap = {{}}; }}

  function applyTheme(theme){{
    if (theme === 'light') {{
      document.documentElement.setAttribute('data-theme', 'light');
      if (themeToggle) themeToggle.textContent = 'Dark theme';
    }} else {{
      document.documentElement.removeAttribute('data-theme');
      if (themeToggle) themeToggle.textContent = 'Light theme';
    }}
  }}
  try {{
    applyTheme(window.localStorage.getItem(themeStorageKey) || 'dark');
  }} catch (e) {{ applyTheme('dark'); }}
  if (themeToggle) themeToggle.addEventListener('click', function(){{
    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    var next = isLight ? 'dark' : 'light';
    applyTheme(next);
    try {{ window.localStorage.setItem(themeStorageKey, next); }} catch (e) {{}}
  }});

  Array.prototype.forEach.call(document.querySelectorAll('.collapse-btn'), function(btn){{
    btn.addEventListener('click', function(){{
      var target = document.getElementById(btn.getAttribute('data-collapse') || '');
      if (!target) return;
      var willHide = !target.hidden;
      target.hidden = willHide;
      btn.setAttribute('aria-expanded', willHide ? 'false' : 'true');
      btn.textContent = willHide ? 'Expand' : 'Collapse';
    }});
  }});

  if (toggleExcludeDrawer && excludeDrawer) {{
    toggleExcludeDrawer.addEventListener('click', function(){{
      var willShow = excludeDrawer.hidden;
      excludeDrawer.hidden = !willShow;
      toggleExcludeDrawer.setAttribute('aria-expanded', willShow ? 'true' : 'false');
      toggleExcludeDrawer.classList.toggle('is-active', willShow);
    }});
  }}
  if (pinFilters && filtersBar) {{
    pinFilters.addEventListener('click', function(){{
      var unpinned = filtersBar.classList.toggle('is-unpinned');
      pinFilters.classList.toggle('is-active', !unpinned);
      pinFilters.textContent = unpinned ? 'Unpinned' : 'Pinned';
    }});
  }}

  function iocKey(box){{ return box.getAttribute('data-ioc-key') || ''; }}
  function presentIocKeys(){{
    var present = {{}};
    iocBoxes.forEach(function(b){{ present[iocKey(b)] = true; }});
    return present;
  }}
  var presentKeys = presentIocKeys();
  Object.keys(excluded).forEach(function(key){{
    if (!presentKeys[key]) delete excluded[key];
  }});
  function ruleValues(){{
    var values = {{}};
    if (excludeRules) {{
      Array.prototype.forEach.call(excludeRules.options, function(o){{ values[o.value] = true; }});
    }}
    arts.forEach(function(a){{
      if (a.getAttribute('data-rule')) {{
        (a.getAttribute('data-rule') || '').split('|').forEach(function(name){{
          if (name) values[name] = true;
        }});
      }}
      Array.prototype.forEach.call(a.querySelectorAll('.reason'), function(r){{
        var rName = r.getAttribute('data-rule-name');
        if (rName) values[rName] = true;
      }});
    }});
    return values;
  }}
  var availableRules = ruleValues();
  Object.keys(excludedRules).forEach(function(name){{
    if (!availableRules[name]) delete excludedRules[name];
  }});
  function syncIocBoxes(){{
    iocBoxes.forEach(function(b){{ b.checked = !!excluded[iocKey(b)]; }});
  }}
  function syncRuleSelect(){{
    if (!excludeRules) return;
    Array.prototype.forEach.call(excludeRules.options, function(o){{
      o.selected = !!excludedRules[o.value];
    }});
  }}
  function filterExcludeRules(){{
    if (!excludeRuleSearch || !excludeRules) return;
    var query = (excludeRuleSearch.value || '').trim().toLowerCase();
    Array.prototype.forEach.call(excludeRules.options, function(opt){{
      var label = (opt.value || opt.textContent || '').toLowerCase();
      var matches = !query || label.indexOf(query) !== -1;
      opt.hidden = !matches;
      opt.style.display = matches ? '' : 'none';
    }});
  }}
  function sortSelectOptions(select, keepPlaceholder){{
    if (!select) return;
    var options = Array.prototype.slice.call(select.options);
    var placeholder = null;
    if (keepPlaceholder && options.length && options[0].value === '') {{
      placeholder = options.shift();
    }}
    options.sort(function(a, b){{
      return String(a.value || a.textContent || '').localeCompare(
        String(b.value || b.textContent || ''), undefined,
        {{sensitivity: 'base', numeric: true}}
      );
    }});
    options.forEach(function(opt){{ select.appendChild(opt); }});
    if (placeholder && select.firstChild !== placeholder) {{
      select.insertBefore(placeholder, select.firstChild);
    }}
  }}
  function saveExcluded(){{
    try {{
      window.localStorage.setItem(storageKey, JSON.stringify(excluded));
      window.localStorage.setItem(ruleStorageKey, JSON.stringify(excludedRules));
    }} catch (e) {{}}
  }}
  function refreshExcludedUi(){{
    var iocTotal = Object.keys(excluded).length;
    var ruleTotal = Object.keys(excludedRules).length;
    var countEl = document.getElementById('iocExcludedCount');
    var ruleCountEl = document.getElementById('ruleExcludedCount');
    if (countEl) countEl.textContent = String(iocTotal);
    if (ruleCountEl) ruleCountEl.textContent = String(ruleTotal);
    if (excludeDrawerBadge) excludeDrawerBadge.textContent = String(ruleTotal);
    if (iocCopy) iocCopy.disabled = iocTotal === 0;
    if (iocRestore) iocRestore.disabled = (iocTotal + ruleTotal) === 0;
  }}
  function csvField(value){{
    var s = String(value === undefined || value === null ? '' : value);
    var first = s.charAt(0);
    if (first === '=' || first === '+' || first === '-' || first === '@' ||
        first === '\\t' || first === '\\r') {{
      s = "'" + s;
    }}
    if (s.indexOf('"') !== -1 || s.indexOf(',') !== -1 ||
        s.indexOf('\\n') !== -1 || s.indexOf('\\r') !== -1) {{
      return '"' + s.replace(/"/g, '""') + '"';
    }}
    return s;
  }}
  function whitelistCsv(){{
    var lines = ['type,value,source,tags,severity,meta_json'];
    Object.keys(excluded).sort().forEach(function(key){{
      var row = excluded[key] || {{}};
      var tags = row.tags ? String(row.tags).split(',').filter(function(t){{ return t; }}) : [];
      if (tags.indexOf('whitelist') === -1) tags.unshift('whitelist');
      lines.push([
        csvField(row.type || ''),
        csvField(row.value || ''),
        csvField(row.source || 'report-exclusion'),
        csvField(tags.join(',')),
        'INFO',
        '"{{}}"'
      ].join(','));
    }});
    return lines.join('\\n') + '\\n';
  }}
  function copyText(text, done){{
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(done, function(){{}});
    }} else {{
      var area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try {{ document.execCommand('copy'); done(); }} catch (e) {{}}
      document.body.removeChild(area);
    }}
  }}
  var TRIAGE_STATES = ['unreviewed', 'flagged', 'reviewed', 'fp'];
  var TRIAGE_LABELS = {{
    unreviewed: 'Unreviewed',
    flagged: 'Flagged',
    reviewed: 'Reviewed',
    fp: 'False positive'
  }};
  function findingId(a, idx){{
    var fmeta = a.querySelector('.fmeta');
    return idx + '|' + (a.getAttribute('data-origin') || '') + '|' +
      (a.getAttribute('data-rule') || '') + '|' + (fmeta ? fmeta.textContent.trim() : '');
  }}
  function extractTimestampRange(a){{
    var parts = [];
    Array.prototype.forEach.call(a.querySelectorAll('.fmeta, .gstat'), function(el){{
      if (el.textContent) parts.push(el.textContent);
    }});
    var src = parts.join(' ');
    var times = [];
    var m;
    var re = /\\d{{4}}-\\d{{2}}-\\d{{2}}[T ]\\d{{2}}:\\d{{2}}:\\d{{2}}(?:\\.\\d+)?(?:\\s*UTC|[Zz]|[+-]\\d{{2}}:?\\d{{2}})?/g;
    while ((m = re.exec(src)) !== null) {{
      var raw = m[0].replace(/\\s*UTC$/i, 'Z').replace(' ', 'T');
      raw = raw.replace(/(\\.\\d{{3}})\\d+/, '$1');
      var ms = Date.parse(raw);
      if (!isNaN(ms)) times.push(ms);
    }}
    var months = {{jan:0,feb:1,mar:2,apr:3,may:4,jun:5,jul:6,aug:7,sep:8,oct:9,nov:10,dec:11}};
    var evtRe = /\\b(\\d{{2}})\\/([A-Za-z]{{3}})\\/(\\d{{4}}) (\\d{{2}}):(\\d{{2}})(?::(\\d{{2}}))?\\b/g;
    while ((m = evtRe.exec(src)) !== null) {{
      var mon = months[(m[2] || '').toLowerCase()];
      if (mon === undefined) continue;
      var evtMs = Date.UTC(parseInt(m[3], 10), mon, parseInt(m[1], 10),
        parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6] || '0', 10));
      if (!isNaN(evtMs)) times.push(evtMs);
    }}
    if (!times.length) return ['', ''];
    return [String(Math.min.apply(null, times)), String(Math.max.apply(null, times))];
  }}
  function searchableText(a){{
    if (typeof a._vindexSearchText === 'string') return a._vindexSearchText;
    var clone = a.cloneNode(true);
    Array.prototype.forEach.call(clone.querySelectorAll('.triage-btn, .copy'), function(n){{
      if (n.parentNode) n.parentNode.removeChild(n);
    }});
    a._vindexSearchText = (clone.textContent || '').toLowerCase();
    return a._vindexSearchText;
  }}
  function saveTriage(){{
    try {{ window.localStorage.setItem(triageStorageKey, JSON.stringify(triageMap)); }} catch (e) {{}}
  }}
  arts.forEach(function(a, idx){{
    a.setAttribute('data-orig-idx', String(idx));
    var tsRange = extractTimestampRange(a);
    a.setAttribute('data-ts-start', tsRange[0]);
    a.setAttribute('data-ts-end', tsRange[1]);
    var fid = findingId(a, idx);
    a.setAttribute('data-fid', fid);
    var state = triageMap[fid] || 'unreviewed';
    a.setAttribute('data-triage', state);
    var fhead = a.querySelector('.fhead');
    if (fhead) {{
      var tbtn = document.createElement('button');
      tbtn.type = 'button';
      tbtn.className = 'triage-btn';
      tbtn.setAttribute('data-state', state);
      tbtn.title = 'Click to cycle triage status (Unreviewed / Flagged / Reviewed / False positive)';
      tbtn.textContent = TRIAGE_LABELS[state] || 'Unreviewed';
      tbtn.addEventListener('click', function(){{
        var cur = a.getAttribute('data-triage') || 'unreviewed';
        var next = TRIAGE_STATES[(TRIAGE_STATES.indexOf(cur) + 1) % TRIAGE_STATES.length];
        a.setAttribute('data-triage', next);
        tbtn.setAttribute('data-state', next);
        tbtn.textContent = TRIAGE_LABELS[next] || 'Unreviewed';
        if (next === 'unreviewed') delete triageMap[fid]; else triageMap[fid] = next;
        saveTriage();
        apply();
      }});
      var fmeta = fhead.querySelector('.fmeta');
      if (fmeta) fhead.insertBefore(tbtn, fmeta); else fhead.appendChild(tbtn);
    }}
  }});

  function syncQuickCardStates(){{
    var sev = {{}};
    var checkedSevs = [];
    boxes.forEach(function(b){{
      sev[b.value] = b.checked;
      if (b.checked) checkedSevs.push(b.value);
    }});
    var sevClassMap = {{CRITICAL:'crit',HIGH:'high',MEDIUM:'med',LOW:'low',INFO:'info'}};
    Object.keys(sevClassMap).forEach(function(s){{
      var el = document.querySelector('.cards .card.' + sevClassMap[s]);
      if (el) el.classList.toggle('is-active', checkedSevs.length === 1 && checkedSevs[0] === s);
    }});
    if (critHighBtn) {{
      var onlyCritHigh = checkedSevs.length === 2 && sev.CRITICAL && sev.HIGH;
      critHighBtn.classList.toggle('is-active', onlyCritHigh);
    }}
    var checkedOrigins = [];
    originBoxes.forEach(function(b){{ if (b.checked) checkedOrigins.push(b.value); }});
    originBoxes.forEach(function(b){{
      var ocard = document.querySelector('.ocard.o-' + b.value);
      if (ocard) ocard.classList.toggle('is-active', checkedOrigins.length === 1 && checkedOrigins[0] === b.value);
    }});
  }}

  function sortFindings(){{
    if (!findingsSec || !sortFilter) return;
    var mode = sortFilter.value || 'default';
    var sorted = arts.slice().sort(function(a, b){{
      if (mode === 'count-desc') {{
        var ca = parseInt(a.getAttribute('data-count') || '1', 10);
        var cb = parseInt(b.getAttribute('data-count') || '1', 10);
        if (cb !== ca) return cb - ca;
      }} else if (mode === 'rule-asc') {{
        var ra = (a.getAttribute('data-rule') || '').toLowerCase();
        var rb = (b.getAttribute('data-rule') || '').toLowerCase();
        if (ra !== rb) return ra.localeCompare(rb);
      }} else if (mode === 'ts-desc' || mode === 'ts-asc') {{
        var tsAttr = mode === 'ts-desc' ? 'data-ts-end' : 'data-ts-start';
        var ta = a.getAttribute(tsAttr) || '';
        var tb = b.getAttribute(tsAttr) || '';
        if (!ta || !tb) {{
          if (ta && !tb) return -1;
          if (!ta && tb) return 1;
        }} else if (ta !== tb) {{
          var na = parseInt(ta, 10);
          var nb = parseInt(tb, 10);
          return mode === 'ts-desc' ? nb - na : na - nb;
        }}
      }}
      return parseInt(a.getAttribute('data-orig-idx') || '0', 10) -
        parseInt(b.getAttribute('data-orig-idx') || '0', 10);
    }});
    sorted.forEach(function(el){{ findingsSec.appendChild(el); }});
  }}

  function apply(){{
    var n = 0, findings = 0;
    var sev = {{}};
    var origins = {{}};
    var text = (textFilter && textFilter.value ? textFilter.value : '').toLowerCase().trim();
    var rule = (ruleFilter && ruleFilter.value) ? ruleFilter.value : '';
    var module = (moduleFilter && moduleFilter.value) ? moduleFilter.value : '';
    var triageMode = (triageFilter && triageFilter.value) ? triageFilter.value : 'all';
    var hideIocNow = !!(hideIocs && hideIocs.checked);
    boxes.forEach(function(b){{ sev[b.value] = b.checked; }});
    originBoxes.forEach(function(b){{ origins[b.value] = b.checked; }});
    arts.forEach(function(a){{
      var ok = (sev[a.getAttribute('data-sev')] !== false) &&
        (origins[a.getAttribute('data-origin')] !== false);
      if (ok && module) ok = (a.getAttribute('data-origin') === module);
      if (ok && triageMode !== 'all') {{
        var st = a.getAttribute('data-triage') || 'unreviewed';
        if (triageMode === 'hide-done') ok = (st !== 'reviewed' && st !== 'fp');
        else ok = (st === triageMode);
      }}
      if (ok && rule) {{
        var rules = (a.getAttribute('data-rule') || '').split('|');
        ok = rules.indexOf(rule) !== -1;
      }}
      if (ok && text) {{
        ok = searchableText(a).indexOf(text) !== -1;
      }}
      var artType = a.getAttribute('data-rule-type') || '';
      var artKey = a.getAttribute('data-ioc-key') || '';
      if (artKey && excluded[artKey]) ok = false;
      if (hideIocNow && artType === 'IOC') ok = false;
      var reasons = Array.prototype.slice.call(a.querySelectorAll('.reason'));
      if (reasons.length === 0 && ok) {{
        var artRules = (a.getAttribute('data-rule') || '').split('|');
        for (var ri = 0; ri < artRules.length; ri++) {{
          if (artRules[ri] && excludedRules[artRules[ri]]) {{
            ok = false;
            break;
          }}
        }}
      }}
      var visibleReasons = 0;
      var reasonFindings = 0;
      reasons.forEach(function(r){{
        var rType = r.getAttribute('data-rule-type') || '';
        var rKey = r.getAttribute('data-ioc-key') || '';
        var rName = r.getAttribute('data-rule-name') || '';
        var hidden = (rKey && excluded[rKey]) ||
          (rName && excludedRules[rName]) ||
          (hideIocNow && rType === 'IOC');
        r.style.display = hidden ? 'none' : '';
        if (!hidden) {{
          visibleReasons++;
          reasonFindings += parseInt(r.getAttribute('data-count') || '1', 10);
        }}
      }});
      if (reasons.length > 0 && visibleReasons === 0) ok = false;
      a.style.display = ok ? '' : 'none';
      if (ok) {{
        n++;
        if (reasons.length > 0) {{
          findings += reasonFindings;
        }} else {{
          findings += parseInt(a.getAttribute('data-count') || '1', 10);
        }}
      }}
    }});
    var visibleEntities = 0;
    entityCards.forEach(function(card){{
      var cardText = (card.textContent || '').toLowerCase();
      var cardValue = (card.getAttribute('data-entity-value') || '').toLowerCase();
      var items = Array.prototype.slice.call(card.querySelectorAll('.entity-item'));
      var visibleItems = 0;
      items.forEach(function(item){{
        var ok = (sev[item.getAttribute('data-sev')] !== false) &&
          (origins[item.getAttribute('data-origin')] !== false);
        if (ok && module) ok = (item.getAttribute('data-origin') === module);
        if (ok && triageMode !== 'all') {{
          var entryIdx = parseInt(item.getAttribute('data-entry-idx') || '-1', 10);
          var linked = entryIdx >= 0 ? arts[entryIdx] : null;
          var st = linked ? (linked.getAttribute('data-triage') || 'unreviewed') : 'unreviewed';
          if (triageMode === 'hide-done') ok = (st !== 'reviewed' && st !== 'fp');
          else ok = (st === triageMode);
        }}
        if (ok && rule) {{
          var irules = (item.getAttribute('data-rule') || '').split('|');
          ok = irules.indexOf(rule) !== -1;
        }}
        if (ok && text) {{
          ok = cardText.indexOf(text) !== -1 || cardValue.indexOf(text) !== -1;
        }}
        var itype = item.getAttribute('data-rule-type') || '';
        var ikey = item.getAttribute('data-ioc-key') || '';
        if (ikey && excluded[ikey]) ok = false;
        if (hideIocNow && itype === 'IOC') ok = false;
        if (ok) {{
          var itemRules = (item.getAttribute('data-rule') || '').split('|');
          for (var ii = 0; ii < itemRules.length; ii++) {{
            if (itemRules[ii] && excludedRules[itemRules[ii]]) {{
              ok = false;
              break;
            }}
          }}
        }}
        item.style.display = ok ? '' : 'none';
        if (ok) visibleItems++;
      }});
      var cardOk = visibleItems > 0;
      card.style.display = cardOk ? '' : 'none';
      if (cardOk) visibleEntities++;
    }});
    if (entityCount) {{
      entityCount.textContent = visibleEntities + ' / ' + entityCards.length + ' entities';
    }}
    if (entityEmpty) entityEmpty.hidden = visibleEntities !== 0;
    count.textContent = n + ' / ' + arts.length + ' entries · '
      + findings.toLocaleString() + ' findings';
    empty.hidden = n !== 0;
    syncQuickCardStates();
  }}
  boxes.forEach(function(b){{ b.addEventListener('change', apply); }});
  originBoxes.forEach(function(b){{ b.addEventListener('change', apply); }});
  if (moduleFilter) moduleFilter.addEventListener('change', apply);
  if (sortFilter) sortFilter.addEventListener('change', function(){{ sortFindings(); apply(); }});
  if (triageFilter) triageFilter.addEventListener('change', apply);

  function setView(mode){{
    var showEntities = mode === 'entities';
    if (findingsSec) findingsSec.hidden = showEntities;
    if (entitiesSec) entitiesSec.hidden = !showEntities;
    if (viewFindingsBtn) viewFindingsBtn.classList.toggle('is-active', !showEntities);
    if (viewEntitiesBtn) viewEntitiesBtn.classList.toggle('is-active', showEntities);
    try {{ window.localStorage.setItem('vindex:view:' + reportPath, mode); }} catch (e) {{}}
  }}
  if (viewFindingsBtn) viewFindingsBtn.addEventListener('click', function(){{ setView('findings'); }});
  if (viewEntitiesBtn) viewEntitiesBtn.addEventListener('click', function(){{ setView('entities'); }});
  try {{
    var savedView = window.localStorage.getItem('vindex:view:' + reportPath);
    if (savedView === 'entities') setView('entities');
  }} catch (e) {{}}

  function toggleSingleSeverity(sev){{
    var checkedSevs = boxes.filter(function(b){{ return b.checked; }}).map(function(b){{ return b.value; }});
    var restoreAll = checkedSevs.length === 1 && checkedSevs[0] === sev;
    boxes.forEach(function(b){{ b.checked = restoreAll ? true : (b.value === sev); }});
    apply();
    if (!restoreAll && findingsSec) findingsSec.scrollIntoView({{behavior:'smooth',block:'start'}});
  }}
  var sevCardPairs = [['.cards .card.crit','CRITICAL'],['.cards .card.high','HIGH'],['.cards .card.med','MEDIUM'],['.cards .card.low','LOW'],['.cards .card.info','INFO']];
  sevCardPairs.forEach(function(pair){{
    var el = document.querySelector(pair[0]);
    if (!el) return;
    el.classList.add('is-clickable');
    el.title = 'Click to filter by ' + pair[1] + ' (click again to show all)';
    el.addEventListener('click', function(){{ toggleSingleSeverity(pair[1]); }});
  }});
  Array.prototype.forEach.call(document.querySelectorAll('.sev-seg'), function(seg){{
    seg.addEventListener('click', function(){{
      var s = seg.getAttribute('data-sev');
      if (s) toggleSingleSeverity(s);
    }});
  }});
  originBoxes.forEach(function(b){{
    var ocard = document.querySelector('.ocard.o-' + b.value);
    if (!ocard) return;
    ocard.title = 'Click to filter by ' + b.value.toUpperCase() + ' (click again to show all)';
    ocard.addEventListener('click', function(){{
      var checked = originBoxes.filter(function(x){{ return x.checked; }}).map(function(x){{ return x.value; }});
      var restoreAll = checked.length === 1 && checked[0] === b.value;
      originBoxes.forEach(function(x){{ x.checked = restoreAll ? true : (x.value === b.value); }});
      apply();
      if (!restoreAll && findingsSec) findingsSec.scrollIntoView({{behavior:'smooth',block:'start'}});
    }});
  }});
  Array.prototype.forEach.call(document.querySelectorAll('.toprules li'), function(li){{
    var nameEl = li.querySelector('.mono');
    if (!nameEl || !ruleFilter) return;
    li.title = 'Click to filter by this rule';
    li.addEventListener('click', function(){{
      var rName = nameEl.textContent || '';
      if (rName) {{
        ruleFilter.value = (ruleFilter.value === rName) ? '' : rName;
        apply();
        if (findingsSec) findingsSec.scrollIntoView({{behavior:'smooth',block:'start'}});
      }}
    }});
  }});
  Array.prototype.forEach.call(document.querySelectorAll('.tag'), function(tag){{
    tag.title = 'Click to filter by tag';
    tag.addEventListener('click', function(){{
      if (!textFilter) return;
      var t = tag.textContent || '';
      textFilter.value = (textFilter.value === t) ? '' : t;
      apply();
    }});
  }});
  if (critHighBtn) critHighBtn.addEventListener('click', function(){{
    var checked = boxes.filter(function(b){{ return b.checked; }}).map(function(b){{ return b.value; }});
    var isCritHigh = checked.length === 2 && checked.indexOf('CRITICAL') !== -1 && checked.indexOf('HIGH') !== -1;
    boxes.forEach(function(b){{
      b.checked = isCritHigh ? true : (b.value === 'CRITICAL' || b.value === 'HIGH');
    }});
    apply();
  }});
  if (resetFilters) resetFilters.addEventListener('click', function(){{
    if (textFilter) textFilter.value = '';
    if (excludeRuleSearch) excludeRuleSearch.value = '';
    if (ruleFilter) ruleFilter.value = '';
    if (moduleFilter) moduleFilter.value = '';
    if (sortFilter) {{ sortFilter.value = 'default'; sortFindings(); }}
    if (triageFilter) triageFilter.value = 'all';
    if (hideIocs) hideIocs.checked = false;
    boxes.forEach(function(b){{ b.checked = true; }});
    originBoxes.forEach(function(b){{ b.checked = true; }});
    filterExcludeRules();
    apply();
  }});
  if (exportVisibleCsv) exportVisibleCsv.addEventListener('click', function(){{
    if (entitiesSec && !entitiesSec.hidden && exportEntitiesCsv) {{
      exportEntitiesCsv.click();
      return;
    }}
    var lines = ['severity,origin,rule,count,triage,meta'];
    var ordered = findingsSec
      ? Array.prototype.slice.call(findingsSec.querySelectorAll('.finding'))
      : arts;
    ordered.forEach(function(a){{
      if (a.style.display === 'none') return;
      var fmeta = a.querySelector('.fmeta');
      lines.push([
        csvField(a.getAttribute('data-sev') || ''),
        csvField(a.getAttribute('data-origin') || ''),
        csvField(a.getAttribute('data-rule') || ''),
        csvField(a.getAttribute('data-count') || '1'),
        csvField(a.getAttribute('data-triage') || 'unreviewed'),
        csvField(fmeta ? fmeta.textContent.trim() : '')
      ].join(','));
    }});
    var blob = new Blob([lines.join('\\n') + '\\n'], {{type:'text/csv;charset=utf-8'}});
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = 'vindex-findings-filtered.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function(){{ URL.revokeObjectURL(url); }}, 1000);
  }});
  if (exportFlagged) exportFlagged.addEventListener('click', function(){{
    var lines = ['severity,origin,rule_type,rule,count,triage,http_status,response_size,event_first,event_last,meta,snippet'];
    function msIso(value){{
      if (!value) return '';
      var n = parseInt(value, 10);
      if (isNaN(n)) return '';
      try {{ return new Date(n).toISOString(); }} catch (e) {{ return ''; }}
    }}
    function extractSnippet(a){{
      var texts = [];
      Array.prototype.forEach.call(a.querySelectorAll('.sample pre.val, .codewrap pre.code'), function(pre){{
        if (pre && pre.textContent) texts.push(pre.textContent.trim());
      }});
      if (!texts.length) {{
        var pre = a.querySelector('pre.val, pre.code');
        if (pre && pre.textContent) texts.push(pre.textContent.trim());
      }}
      return texts.slice(0, 3).join(' | ').replace(/\\s+/g, ' ').slice(0, 600);
    }}
    arts.forEach(function(a){{
      if (a.getAttribute('data-triage') !== 'flagged') return;
      var fmeta = a.querySelector('.fmeta');
      var statusChips = Array.prototype.slice.call(a.querySelectorAll('.http-chip'))
        .map(function(c){{ return (c.textContent || '').trim(); }})
        .filter(function(v){{ return v; }});
      var sizeChips = Array.prototype.slice.call(a.querySelectorAll('.http-size'))
        .map(function(c){{ return (c.textContent || '').trim(); }})
        .filter(function(v){{ return v; }});
      lines.push([
        csvField(a.getAttribute('data-sev') || ''),
        csvField(a.getAttribute('data-origin') || ''),
        csvField(a.getAttribute('data-rule-type') || ''),
        csvField(a.getAttribute('data-rule') || ''),
        csvField(a.getAttribute('data-count') || '1'),
        csvField(a.getAttribute('data-triage') || 'flagged'),
        csvField(statusChips.join('; ')),
        csvField(sizeChips.join('; ')),
        csvField(msIso(a.getAttribute('data-ts-start'))),
        csvField(msIso(a.getAttribute('data-ts-end'))),
        csvField(fmeta ? fmeta.textContent.trim() : ''),
        csvField(extractSnippet(a))
      ].join(','));
    }});
    var blob = new Blob([lines.join('\\n') + '\\n'], {{type:'text/csv;charset=utf-8'}});
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = 'vindex-findings-flagged.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function(){{ URL.revokeObjectURL(url); }}, 1000);
  }});
  if (exportEntitiesCsv) exportEntitiesCsv.addEventListener('click', function(){{
    var lines = ['entity_type,entity,severity,module,rule,count,triage,meta'];
    entityCards.forEach(function(card){{
      if (card.style.display === 'none') return;
      var etype = card.getAttribute('data-entity-type') || '';
      var evalue = card.getAttribute('data-entity-value') || '';
      Array.prototype.slice.call(card.querySelectorAll('.entity-item')).forEach(function(item){{
        if (item.style.display === 'none') return;
        var entryIdx = parseInt(item.getAttribute('data-entry-idx') || '-1', 10);
        var linked = entryIdx >= 0 ? arts[entryIdx] : null;
        var fmeta = item.querySelector('.fmeta');
        lines.push([
          csvField(etype),
          csvField(evalue),
          csvField(item.getAttribute('data-sev') || ''),
          csvField(item.getAttribute('data-origin') || ''),
          csvField(item.getAttribute('data-rule') || ''),
          csvField(item.getAttribute('data-count') || '1'),
          csvField(linked ? (linked.getAttribute('data-triage') || 'unreviewed') : 'unreviewed'),
          csvField(fmeta ? fmeta.textContent.trim() : '')
        ].join(','));
      }});
    }});
    var blob = new Blob([lines.join('\\n') + '\\n'], {{type:'text/csv;charset=utf-8'}});
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = 'vindex-entities-filtered.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function(){{ URL.revokeObjectURL(url); }}, 1000);
  }});
  iocBoxes.forEach(function(b){{
    b.addEventListener('change', function(){{
      var key = iocKey(b);
      if (b.checked) {{
        excluded[key] = {{
          type: b.getAttribute('data-ioc-type') || '',
          value: b.getAttribute('data-ioc-value') || '',
          source: b.getAttribute('data-ioc-source') || '',
          severity: b.getAttribute('data-ioc-severity') || '',
          tags: b.getAttribute('data-ioc-tags') || ''
        }};
      }} else {{
        delete excluded[key];
      }}
      syncIocBoxes();
      saveExcluded();
      refreshExcludedUi();
      apply();
    }});
  }});
  if (hideIocs) hideIocs.addEventListener('change', apply);
  function ruleSelectionChanged(){{
    if (!excludeRules) return;
    excludedRules = {{}};
    Array.prototype.forEach.call(excludeRules.options, function(o){{
      if (o.selected) excludedRules[o.value] = true;
    }});
    saveExcluded();
    refreshExcludedUi();
    apply();
  }}
  if (excludeRules) {{
    excludeRules.addEventListener('change', ruleSelectionChanged);
    // Toggle an option with a plain click so multiple rules can be excluded
    // without having to hold Ctrl/Cmd for every selection.
    excludeRules.addEventListener('mousedown', function(ev){{
      var opt = ev.target;
      if (opt && opt.tagName === 'OPTION') {{
        ev.preventDefault();
        opt.selected = !opt.selected;
        ruleSelectionChanged();
        if (typeof excludeRules.focus === 'function') excludeRules.focus();
      }}
    }});
  }}
  if (iocRestore) iocRestore.addEventListener('click', function(){{
    excluded = {{}};
    excludedRules = {{}};
    syncIocBoxes();
    syncRuleSelect();
    saveExcluded();
    refreshExcludedUi();
    apply();
  }});
  if (iocCopy) iocCopy.addEventListener('click', function(){{
    var original = iocCopy.textContent;
    copyText(whitelistCsv(), function(){{
      iocCopy.textContent = 'Copied';
      setTimeout(function(){{ iocCopy.textContent = original; }}, 1200);
    }});
  }});
  if (textFilter) textFilter.addEventListener('input', apply);
  if (ruleFilter) {{
    // Populate from the rendered findings so the dropdown always matches what
    // is on screen, even if the server-rendered summary list is empty/partial.
    var seen = {{}};
    arts.forEach(function(a){{
      (a.getAttribute('data-rule') || '').split('|').forEach(function(name){{
        if (name) seen[name] = (seen[name] || 0) + 1;
      }});
    }});
    var existing = {{}};
    Array.prototype.forEach.call(ruleFilter.options, function(o){{
      if (o.value) existing[o.value] = true;
    }});
    var existingExclude = {{}};
    if (excludeRules) {{
      Array.prototype.forEach.call(excludeRules.options, function(o){{
        if (o.value) existingExclude[o.value] = true;
      }});
    }}
    Object.keys(seen).sort(function(x, y){{ return x.localeCompare(y); }}).forEach(function(name){{
      if (!existing[name]) {{
        var opt = document.createElement('option');
        opt.value = name;
        opt.textContent = name + ' (' + seen[name] + ')';
        ruleFilter.appendChild(opt);
      }}
      if (excludeRules && !existingExclude[name]) {{
        var exOpt = document.createElement('option');
        exOpt.value = name;
        exOpt.textContent = name + ' (' + seen[name] + ')';
        excludeRules.appendChild(exOpt);
      }}
    }});
    sortSelectOptions(ruleFilter, true);
    sortSelectOptions(excludeRules, false);
    filterExcludeRules();
    ruleFilter.addEventListener('change', apply);
  }}
  if (excludeRuleSearch) {{
    excludeRuleSearch.addEventListener('input', filterExcludeRules);
  }}
  function setAll(open){{
    Array.prototype.forEach.call(document.querySelectorAll('.finding, .entity-card'), function(a){{
      if (open && a.style.display === 'none') return;
      Array.prototype.forEach.call(a.querySelectorAll('details'), function(d){{ d.open = open; }});
    }});
  }}
  var openAll = document.getElementById('openAll');
  var closeAll = document.getElementById('closeAll');
  if (openAll) openAll.addEventListener('click', function(){{ setAll(true); }});
  if (closeAll) closeAll.addEventListener('click', function(){{ setAll(false); }});
  Array.prototype.forEach.call(document.querySelectorAll('.sample pre.val'), function(pre){{
    var wrap = document.createElement('div');
    wrap.className = 'codewrap';
    wrap.style.margin = '0';
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy';
    btn.textContent = 'Copy';
    wrap.appendChild(btn);
  }});
  Array.prototype.forEach.call(document.querySelectorAll('.copy'), function(btn){{
    btn.addEventListener('click', function(){{
      var code = btn.parentNode.querySelector('code, pre.code, pre.val');
      if (!code) return;
      var done = function(){{ btn.textContent = 'Copied'; setTimeout(function(){{ btn.textContent = 'Copy'; }}, 1200); }};
      copyText(code.textContent, done);
    }});
  }});
  document.addEventListener('keydown', function(ev){{
    var tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toUpperCase() : '';
    if (ev.key === '/' && tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') {{
      if (textFilter) {{
        ev.preventDefault();
        textFilter.focus();
        textFilter.select();
      }}
    }} else if (ev.key === 'Escape') {{
      if (textFilter && document.activeElement === textFilter && textFilter.value) {{
        textFilter.value = '';
        apply();
      }} else if (excludeDrawer && !excludeDrawer.hidden) {{
        excludeDrawer.hidden = true;
        if (toggleExcludeDrawer) {{
          toggleExcludeDrawer.setAttribute('aria-expanded', 'false');
          toggleExcludeDrawer.classList.remove('is-active');
        }}
      }}
    }}
  }});
  if (scrollTopBtn) {{
    window.addEventListener('scroll', function(){{
      scrollTopBtn.classList.toggle('is-visible', window.scrollY > 400);
    }}, {{passive:true}});
    scrollTopBtn.addEventListener('click', function(){{
      window.scrollTo({{top:0,behavior:'smooth'}});
    }});
  }}
  syncIocBoxes();
  syncRuleSelect();
  refreshExcludedUi();
  apply();
}})();
</script>
</body>
</html>
"""


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _hostname() -> str:
    import socket

    try:
        return socket.gethostname()
    except OSError:  # pragma: no cover - gethostname rarely fails
        return ""


__all__ = ["HTMLHandler"]
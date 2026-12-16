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
import json
from collections import Counter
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
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.title = title
        # Target/host metadata shown in the header so archived reports from
        # different clients/hosts stay self-describing. ``host`` defaults to
        # the local hostname; ``target`` is the scanned path(s)/database.
        self.target = target
        self.host = host if host is not None else _hostname()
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
        self._by_origin: dict[str, int] = {"db": 0, "files": 0, "logs": 0}
        self._by_type: dict[str, int] = {}
        self._by_rule: dict[str, int] = {}
        self._affected: dict[str, set[str]] = {"db": set(), "files": set(), "logs": set()}
        self._interned: dict[str, str] = {}
        self._coverage: dict[str, Any] = {
            "tables": {},  # table -> (rows, columns)
            "files": 0,
            "file_bytes": 0,
            "logs": 0,
            "log_bytes": 0,
            "log_files": 0,
            "log_duration": 0.0,
            "duration": 0.0,
            "file_duration": 0.0,
            "errors": 0,
        }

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
        target = row.get("table") or (row.get("meta") or {}).get("file") or ""
        if target and len(self._affected[origin]) < 100_000:
            self._affected[origin].add(str(target))

    def write_result(self, result: ScanResult) -> None:
        """Accumulate coverage counters for the report's evidence section.

        The files module publishes one result per chunk with ``rows_scanned=0``
        and a final one with the real totals, so counters take the maximum
        instead of summing (which would double count).
        """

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
        if module == "files":
            origin = "files"
        elif module == "logs":
            origin = "logs"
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

        return {
            "total": self._total,
            "groups": sum(
                1
                for entry in (entries or [])
                if "rows" in entry and len(entry["rows"]) > 1
            ),
            "by_severity": dict(self._by_severity),
            "by_origin": dict(self._by_origin),
            "by_type": dict(sorted(self._by_type.items(), key=lambda kv: -kv[1])),
            "top_rules": sorted(self._by_rule.items(), key=lambda kv: -kv[1])[:10],
            # Full rule list for the rule filter dropdown (name -> count).
            "rules": sorted(self._by_rule.items(), key=lambda kv: (-kv[1], kv[0])),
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
        sha = meta.get("sha256")
        location = f"{path}:{line}" if line not in (None, "") else str(path)
        parts = [f"File: {location}"]
        if line not in (None, ""):
            parts.append(f"Re-read line: sed -n '{line}p' {path}")
        if sha:
            parts.append(f"SHA-256: {sha}")
        kind = "log" if line not in (None, "") else "file"
        return kind, "How to find it (file / log)", "\n".join(parts)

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


def _kv_rows(data: dict[str, Any], empty_msg: str) -> str:
    if not data:
        return f'<tr><td class="ev-empty" colspan="2">{empty_msg}</td></tr>'
    out: list[str] = []
    for key, value in data.items():
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        else:
            rendered = str(value)
        out.append(
            f'<tr><th>{_esc(key)}</th>'
            f'<td><pre class="val">{_esc(rendered)}</pre></td></tr>'
        )
    return "".join(out)


def _evidence_source(row: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Return (data, kind_label) for the Evidence panel.

    The evidence is the *result of the locator*: the detected row for SQL, or
    the matched content for file/log rules.
    """

    if row.get("row_data"):
        return row["row_data"], "result of the query"
    return row.get("matched_data") or {}, "matched content"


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
        client = str(meta.get("remote_addr") or "")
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
    entries.extend(_group_logs([r for r in other_rows if r.get("origin") == "logs"]))
    entries.extend(_group_files([r for r in other_rows if r.get("origin") == "files"]))
    # Any other origin (defensive) stays individual.
    entries.extend(r for r in other_rows if r.get("origin") not in ("logs", "files"))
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
        blocks.append(
            f'<div class="reason">{_finding_body(rule)}{extra}</div>'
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
<article class="finding group asset" data-sev="{_esc(sev)}" data-origin="{_esc(origin)}" data-count="{count}" data-rule="{_esc(rule_names)}">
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
    return f"""
<article class="finding group" data-sev="{_esc(sev)}" data-origin="{_esc(entry['origin'])}" data-count="{count}" data-rule="{_esc(rule_name or rule_id)}">
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(first.get('rule_type'))}</span>
    <span class="chip gcount">{_fmt_int(count)} grouped</span>
    <span class="fmeta mono">{_esc(table)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  <div class="gstat">{_plural(count, "row")} in <span class="mono">{_esc(table)}</span></div>
  <details class="block occp"><summary>Rows <span class="kind">{_fmt_int(count)} total</span></summary>
    <table class="bt">{head}{''.join(body_rows)}</table>{more}
  </details>
</article>"""


def _logs_group_html(entry: dict[str, Any]) -> str:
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
    target_counts: Counter[str] = Counter()
    for row in rows:
        row_meta = row.get("meta") or {}
        if row_meta.get("file"):
            file_counts[str(row_meta["file"])] += 1
        if row_meta.get("path"):
            target_counts[str(row_meta["path"])] += 1

    stats = [_plural(count, "finding")]
    if target_counts:
        stats.append(f"{_fmt_int(len(target_counts))} distinct targets")
    stats.append(_plural(len(file_counts), "file"))

    client = meta.get("remote_addr")
    key_label = f"client {client}" if client else str(meta.get("file") or "")
    occurrences = (
        _target_table("Top targets", target_counts)
        if target_counts and len(target_counts) < count
        else ""
    )
    samples = "".join(
        f'<div class="sample"><div class="sloc mono">'
        f'{_esc((row.get("meta") or {}).get("file", ""))}:'
        f'{_esc((row.get("meta") or {}).get("line", ""))}</div>'
        f'<pre class="val">{_esc(_log_line(row))}</pre></div>'
        for row in _spread(rows, _GROUP_SAMPLES)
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
    return f"""
<article class="finding group" data-sev="{_esc(sev)}" data-origin="logs" data-count="{count}" data-rule="{_esc(rule_name or rule_id)}">
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(entry['rule_type'])}</span>
    <span class="chip gcount">{_fmt_int(count)} grouped</span>
    <span class="fmeta mono">{_esc(key_label)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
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
    return f"""
<article class="finding group" data-sev="{_esc(sev)}" data-origin="files" data-count="{count}" data-rule="{_esc(rule_name or rule_id)}">
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(entry['rule_type'])}</span>
    <span class="chip gcount">{_fmt_int(count)} grouped</span>
    <span class="fmeta mono">{_esc(key_label)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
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


def _finding_body(row: dict[str, Any]) -> str:
    sev = row["severity"]
    sev_cls = _SEV_CLASS.get(sev, "info")
    kind, loc_title, loc_body = _locator(row)
    tags = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (row.get("tags") or []))
    ts = row.get("timestamp") or ""
    rule_id = row["rule_id"]
    rule_name = row["rule_name"] or rule_id
    rule_id_line = f'<div class="frule mono">{_esc(rule_id)}</div>' if row["rule_name"] else ""
    table = row["table"] or "&mdash;"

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
    <span class="fmeta mono">{_esc(table)} &middot; pk {_esc(row['row_pk'])} &middot; {_esc(ts)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  <details class="block loc">
    <summary>{_esc(loc_title)} <span class="kind">{_esc(kind)}</span></summary>
    <div class="codewrap"><pre class="code">{_esc(loc_body)}</pre>
      <button class="copy" type="button">Copy</button></div>
  </details>
  {evidence_block}"""


def _finding_html(row: dict[str, Any]) -> str:
    rule_key = row.get("rule_name") or row.get("rule_id") or ""
    return f"""
<article class="finding" data-sev="{_esc(row['severity'])}" data-origin="{_esc(row['origin'])}" data-count="1" data-rule="{_esc(rule_key)}">
  {_finding_body(row)}
</article>"""


def _fmt_int(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return _esc(value)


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
) -> str:
    has_targets = any(targets is not None for _name, _count, targets in items)
    head = f"<tr><th>{_esc(first_header)}</th><th class='n'>Findings</th>"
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


def _render(title: str, entries: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    sev_cards = "".join(
        f'<div class="card {_SEV_CLASS[sev]}"><div class="n">{summary["by_severity"][sev]}</div>'
        f'<div class="l">{sev.capitalize()}</div></div>'
        for sev in _SEVERITIES
    )
    sev_boxes = "".join(
        f'<label><input type="checkbox" class="sevbox" value="{sev}" checked>'
        f'<span class="badge b-{_SEV_CLASS[sev]}">{sev}</span></label>'
        for sev in _SEVERITIES
    )
    origin_boxes = "".join(
        f'<label><input type="checkbox" class="originbox" value="{o}" checked>'
        f'<span class="badge">{o.upper()}</span></label>'
        for o in ("db", "files", "logs")
    )
    rule_options = "".join(
        f'<option value="{_esc(name)}">{_esc(name)} ({_fmt_int(count)})</option>'
        for name, count in summary.get("rules", [])
    )
    findings = "".join(_entry_html(entry) for entry in entries) or (
        '<p class="empty">No findings were produced by this scan.</p>'
    )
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
    meta_bits = []
    if host:
        meta_bits.append(f"<span>Host <b>{_esc(host)}</b></span>")
    if target:
        meta_bits.append(f"<span>Target <b>{_esc(target)}</b></span>")
    meta_html = (
        f'<div class="hero-meta">{"".join(meta_bits)}</div>' if meta_bits else ""
    )

    items = summary["files"] + summary["tables"] + summary["logs"]
    coverage_cards = "".join(
        f'<div class="card cov"><div class="n">{_fmt_int(value)}</div>'
        f'<div class="l">{label}</div></div>'
        for value, label in (
            (items, "Items scanned"),
            (summary["files"], "Files"),
            (summary["tables"], "Tables"),
            (summary["columns"], "Table columns"),
            (summary["log_files"], "Log files"),
            (_fmt_bytes(summary["file_bytes"]), "File data scanned"),
            (_fmt_bytes(summary["log_bytes"]), "Log data scanned"),
            (f'{summary["duration"]:.0f}s' if summary["duration"] else "&mdash;", "Duration"),
        )
    )
    origin_cards = "".join(
        f'<div class="ocard o-{key}">'
        f'<div class="on">{_fmt_int(summary["by_origin"].get(key, 0))}</div>'
        f'<div class="ol">{label}</div>'
        f'<div class="oa">{_fmt_int(summary["affected"].get(key, 0))} affected</div></div>'
        for key, label in (("db", "Database"), ("files", "Files"), ("logs", "Logs"))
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
    --critical:#b62324; --high:#d1242f; --medium:#d4a72c; --low:#2f81f7; --info:#6e7681;
  }}
  *{{box-sizing:border-box;}}
  body{{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    background:var(--bg);color:var(--text);font-size:14px;line-height:1.45;}}
  header.hero{{padding:36px 24px 30px;text-align:center;border-bottom:1px solid var(--border);
    background:radial-gradient(1200px 220px at 50% -40%,rgba(68,147,248,.35),transparent 70%),
      linear-gradient(180deg,#141b24 0%,var(--panel) 100%);}}
  header.hero a.brand{{display:block;text-decoration:none;transition:transform .15s ease;}}
  header.hero a.brand:hover{{transform:translateY(-2px);}}
  header.hero .brand{{width:64px;height:64px;margin:0 auto 10px;line-height:0;
    filter:drop-shadow(0 6px 18px rgba(68,147,248,.35));}}
  header.hero .brand svg{{width:100%;height:100%;display:block;}}
  header.hero .hero-title{{font-size:24px;font-weight:700;letter-spacing:.01em;}}
  header.hero .hero-sub{{color:var(--muted);font-size:13px;margin-top:4px;}}
  header.hero .hero-meta{{display:flex;justify-content:center;gap:18px;flex-wrap:wrap;margin-top:10px;
    color:var(--muted);font-size:12px;}}
  header.hero .hero-meta b{{color:var(--text);font-weight:600;margin-left:4px;overflow-wrap:anywhere;}}
  .pseudo-badge{{display:inline-flex;align-items:center;gap:6px;margin-top:14px;padding:4px 12px;
    background:var(--panel-2);border:1px solid var(--border);border-radius:999px;font-size:11px;color:var(--muted);}}
  .pseudo-icon{{width:16px;height:16px;flex:0 0 auto;opacity:0.7;line-height:0;}}
  .pseudo-icon svg{{width:100%;height:100%;display:block;}}
  header.hero .hero-stats{{display:flex;justify-content:center;gap:26px;flex-wrap:wrap;margin-top:16px;
    color:var(--muted);font-size:13px;}}
  header.hero .hero-stats b{{color:var(--text);font-size:16px;margin-right:5px;font-variant-numeric:tabular-nums;}}
  main{{padding:20px 24px 80px;max-width:1200px;margin:0 auto;}}
  .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin-bottom:18px;}}
  .card{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;}}
  .card .n{{font-size:26px;font-weight:700;line-height:1;}}
  .card .l{{color:var(--muted);font-size:12px;margin-top:6px;text-transform:uppercase;letter-spacing:.04em;}}
  .card.crit .n{{color:var(--critical);}} .card.high .n{{color:var(--high);}}
  .card.med .n{{color:var(--medium);}} .card.low .n{{color:var(--low);}} .card.info .n{{color:var(--info);}}
  .card.cov .n{{font-size:22px;color:var(--text);}}
  .impact{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin:0 0 18px;}}
  .impact-col{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 16px;
    min-width:0;overflow:hidden;}}
  .origins{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;}}
  .ocard{{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;text-align:center;min-width:0;}}
  .ocard .on{{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums;}}
  .ocard .ol{{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-top:2px;}}
  .ocard .oa{{font-size:11px;color:var(--muted);margin-top:4px;}}
  .ocard.o-db .on{{color:var(--accent);}} .ocard.o-files .on{{color:var(--medium);}}
  .ocard.o-logs .on{{color:var(--info);}}
  .glance{{background:linear-gradient(135deg,rgba(68,147,248,.10),rgba(34,211,238,.05));
    border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin:0 0 18px;}}
  .glance-title{{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);
    font-weight:600;margin-bottom:10px;}}
  .glance-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;}}
  .glance-grid div{{display:flex;flex-direction:column;gap:2px;min-width:0;}}
  .glance-grid b{{font-size:18px;font-variant-numeric:tabular-nums;color:var(--text);overflow-wrap:anywhere;}}
  .glance-grid span{{font-size:12px;color:var(--muted);}}
  .glance-note{{margin-top:12px;font-size:12px;color:var(--muted);}}
  .impact-col h2{{font-size:12px;margin:0 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-weight:600;}}
  .impact table.bt{{width:100%;border-collapse:collapse;font-size:13px;}}
  .impact table.bt th{{text-align:left;color:var(--muted);font-weight:600;padding:4px 0;font-size:11px;
    text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--border);}}
  .impact table.bt td{{padding:5px 0;border-bottom:1px solid var(--border);}}
  .impact table.bt tr:last-child td{{border-bottom:none;}}
  .impact table.bt td.n{{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}}
  .toprules{{margin:0;padding-left:20px;font-size:13px;}}
  .toprules li{{margin:4px 0;display:flex;gap:12px;justify-content:space-between;align-items:flex-start;min-width:0;}}
  .toprules .mono{{overflow-wrap:anywhere;word-break:break-word;min-width:0;flex:1;line-height:1.3;}}
  .toprules .trn{{color:var(--muted);font-variant-numeric:tabular-nums;flex:0 0 auto;}}
  .note{{margin-top:10px;color:var(--muted);font-size:12px;}}
  .filters{{position:sticky;top:0;z-index:5;background:var(--panel);border:1px solid var(--border);
    border-radius:8px;padding:14px 16px;margin-bottom:18px;display:flex;gap:16px;flex-wrap:wrap;align-items:flex-end;}}
  .filters .group{{display:flex;flex-direction:column;gap:6px;}}
  .filters .group.grow{{flex:1 1 220px;min-width:180px;}}
  .filters label{{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em;}}
  .filters input[type=search],.filters select{{background:var(--bg);color:var(--text);border:1px solid var(--border);
    border-radius:6px;padding:7px 10px;font-size:13px;min-width:0;width:100%;}}
  .filters input[type=search]:focus,.filters select:focus{{outline:none;border-color:var(--accent);}}
  .sev-toggles{{display:flex;gap:10px;flex-wrap:wrap;}}
  .sev-toggles label{{display:flex;align-items:center;gap:6px;color:var(--text);text-transform:none;letter-spacing:0;font-size:13px;cursor:pointer;}}
  .btns{{display:flex;gap:8px;}}
  .btns button{{background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:6px;
    padding:7px 12px;font-size:13px;cursor:pointer;}}
  .btns button:hover{{border-color:var(--accent);color:var(--accent);}}
  .count{{color:var(--muted);margin-left:auto;font-size:13px;}}
  .finding{{background:var(--panel);border:1px solid var(--border);border-left-width:4px;border-radius:8px;
    padding:14px 16px;margin-bottom:14px;}}
  .finding[data-sev=CRITICAL]{{border-left-color:var(--critical);}}
  .finding[data-sev=HIGH]{{border-left-color:var(--high);}}
  .finding[data-sev=MEDIUM]{{border-left-color:var(--medium);}}
  .finding[data-sev=LOW]{{border-left-color:var(--low);}}
  .finding[data-sev=INFO]{{border-left-color:var(--info);}}
  .fhead{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;}}
  .fname{{font-weight:600;font-size:15px;}}
  .chip{{background:var(--panel-2);border:1px solid var(--border);border-radius:4px;padding:1px 7px;font-size:11px;color:var(--muted);}}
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
    padding:8px 10px;color:#9fe0a0;max-height:160px;}}
  .frule{{color:var(--muted);font-size:12px;margin:4px 0;}}
  .ftags{{margin:6px 0;}}
  .tag{{display:inline-block;background:var(--panel-2);border:1px solid var(--border);border-radius:4px;
    padding:1px 6px;margin:1px 4px 1px 0;font-size:11px;color:var(--muted);}}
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
    font-size:12.5px;color:#9fe0a0;}}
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
</style>
</head>
<body>
<header class="hero">
  <a class="brand" href="{project_url}" rel="noopener noreferrer" title="Vindex — {project_url_display}" aria-label="Vindex project homepage">{ICON_SVG}</a>
  <div class="hero-title">{title_html}</div>
  <div class="hero-sub">{total} finding(s){group_note} &middot; generated {escape(_now())}</div>
  {meta_html}
  {pseudo_badge}
  <div class="hero-stats">
    <span><b>{total}</b> findings</span>
    <span><b>{_fmt_int(summary["files"])}</b> files</span>
    <span><b>{_fmt_int(summary["tables"])}</b> tables</span>
    <span><b>{_fmt_bytes(summary["file_bytes"])}</b> scanned</span>
  </div>
</header>
<main>
  <section class="cards">
    <div class="card"><div class="n">{total}</div><div class="l">Total findings</div></div>
    <div class="card"><div class="n">{_fmt_int(groups)}</div><div class="l">Grouped entries</div></div>
    {sev_cards}
  </section>

  <section class="cards">
    {coverage_cards}
  </section>

  <section class="glance">
    <div class="glance-title">Scan at a glance</div>
    <div class="glance-grid">
      <div><b>{_fmt_int(summary["db_rows"])}</b><span>database rows</span></div>
      <div><b>{_fmt_int(summary["tables"])}</b><span>tables</span></div>
      <div><b>{_fmt_int(summary["columns"])}</b><span>columns inspected</span></div>
      <div><b>{_fmt_bytes(summary["file_bytes"])}</b><span>files scanned</span></div>
      <div><b>{summary["throughput"]:.1f} MB/s</b><span>file throughput</span></div>
      <div><b>{summary["file_duration"]:.0f}s</b><span>file stage</span></div>
      <div><b>{_fmt_int(summary["logs"])}</b><span>log lines</span></div>
      <div><b>{_fmt_int(summary["log_files"])}</b><span>log files</span></div>
      <div><b>{_fmt_bytes(summary["log_bytes"])}</b><span>log data</span></div>
      <div><b>{summary["log_throughput"]:.1f} MB/s</b><span>log throughput</span></div>
    </div>
    <div class="glance-note">
      Findings are grouped asset-centrically: repeated log hits per rule and
      client, identical file content by SHA-256, database rows per rule and
      table, and any asset matched by several rules into one card.
      Database, files and logs run concurrently; {_fmt_int(summary["errors"])} scan error(s).
    </div>
  </section>

  <section class="impact">
    <div class="impact-col">
      <h2>Findings by origin</h2>
      <div class="origins">{origin_cards}</div>
    </div>
    <div class="impact-col">{type_table}</div>
    <div class="impact-col">
      <h2>Top rules</h2>
      <ol class="toprules">{top_rules}</ol>
    </div>
  </section>

  <section class="filters">
    <div class="group grow">
      <label for="textFilter">Search</label>
      <input type="search" id="textFilter" placeholder="IP, file path, table, rule…" autocomplete="off">
    </div>
    <div class="group">
      <label for="ruleFilter">Rule</label>
      <select id="ruleFilter">
        <option value="">All rules</option>
        {rule_options}
      </select>
    </div>
    <div class="group">
      <label>Severity</label>
      <div class="sev-toggles">{sev_boxes}</div>
    </div>
    <div class="group">
      <label>Origin</label>
      <div class="sev-toggles">{origin_boxes}</div>
    </div>
    <div class="group">
      <label>Panels</label>
      <div class="btns">
        <button type="button" id="openAll">Open all</button>
        <button type="button" id="closeAll">Close all</button>
      </div>
    </div>
    <span class="count" id="count">{total} / {total} shown</span>
  </section>
  {truncation}
  <section id="findings">
{findings}
  </section>
  <p class="empty" id="empty" hidden>No findings match the current filters.</p>
</main>
<footer class="report-footer">
  Generated by <a href="{project_url}" rel="noopener noreferrer">Vindex</a> v{version}
  &middot; <a href="{project_url}" rel="noopener noreferrer">{project_url_display}</a>
</footer>
<script>
(function(){{
  "use strict";
  var arts = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var boxes = Array.prototype.slice.call(document.querySelectorAll('.sevbox'));
  var originBoxes = Array.prototype.slice.call(document.querySelectorAll('.originbox'));
  var textFilter = document.getElementById('textFilter');
  var ruleFilter = document.getElementById('ruleFilter');
  var count = document.getElementById('count');
  var empty = document.getElementById('empty');
  function apply(){{
    var n = 0, findings = 0;
    var sev = {{}};
    var origins = {{}};
    var text = (textFilter && textFilter.value ? textFilter.value : '').toLowerCase();
    var rule = (ruleFilter && ruleFilter.value) ? ruleFilter.value : '';
    boxes.forEach(function(b){{ sev[b.value] = b.checked; }});
    originBoxes.forEach(function(b){{ origins[b.value] = b.checked; }});
    arts.forEach(function(a){{
      var ok = (sev[a.getAttribute('data-sev')] !== false) && (origins[a.getAttribute('data-origin')] !== false);
      if (ok && rule) {{
        var rules = (a.getAttribute('data-rule') || '').split('|');
        ok = rules.indexOf(rule) !== -1;
      }}
      if (ok && text) {{
        ok = (a.textContent || '').toLowerCase().indexOf(text) !== -1;
      }}
      a.style.display = ok ? '' : 'none';
      if (ok) {{
        n++;
        findings += parseInt(a.getAttribute('data-count') || '1', 10);
      }}
    }});
    count.textContent = n + ' / ' + arts.length + ' entries · '
      + findings.toLocaleString() + ' findings';
    empty.hidden = n !== 0;
  }}
  boxes.forEach(function(b){{ b.addEventListener('change', apply); }});
  originBoxes.forEach(function(b){{ b.addEventListener('change', apply); }});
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
    Object.keys(seen).sort(function(x, y){{ return x.localeCompare(y); }}).forEach(function(name){{
      if (existing[name]) return;
      var opt = document.createElement('option');
      opt.value = name;
      opt.textContent = name + ' (' + seen[name] + ')';
      ruleFilter.appendChild(opt);
    }});
    ruleFilter.addEventListener('change', apply);
  }}
  function setAll(open){{
    Array.prototype.forEach.call(document.querySelectorAll('.finding details'), function(d){{ d.open = open; }});
  }}
  var openAll = document.getElementById('openAll');
  var closeAll = document.getElementById('closeAll');
  if (openAll) openAll.addEventListener('click', function(){{ setAll(true); }});
  if (closeAll) closeAll.addEventListener('click', function(){{ setAll(false); }});
  Array.prototype.forEach.call(document.querySelectorAll('.copy'), function(btn){{
    btn.addEventListener('click', function(){{
      var code = btn.parentNode.querySelector('code, pre.code');
      if (!code) return;
      var done = function(){{ btn.textContent = 'Copied'; setTimeout(function(){{ btn.textContent = 'Copy'; }}, 1200); }};
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(code.textContent).then(done, function(){{}});
      }} else {{
        var r = document.createRange(); r.selectNodeContents(code);
        var s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
        try {{ document.execCommand('copy'); done(); }} catch (e) {{}}
      }}
    }});
  }});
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
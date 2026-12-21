"""CSV output handler: one row per match, streamed to disk.

The CSV stream is the easy, complete record of every finding (open it in a
spreadsheet or a SIEM import). Unlike the HTML report it is never capped, and
it is written match-by-match so memory stays flat on large scans.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler

_FIELDS = [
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

# Bound the free-text columns so a single row cannot blow up the file.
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


def _origin(match: RuleMatch, meta: dict[str, Any]) -> str:
    if match.origin:
        return match.origin
    module = str(meta.get("module") or "").lower()
    if module == "files":
        return "files"
    if module == "logs":
        return "logs"
    if module == "evtx":
        return "evtx"
    return "db" if match.table and not str(match.table).startswith("scenario:") else "logs"


class CSVHandler(AbstractOutputHandler):
    """Streams one CSV row per match to a file."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = None
        self._writer: csv.writer | None = None
        self._count = 0

    def _open(self) -> None:
        if self._file is None:
            self._file = self.path.open("w", encoding="utf-8", newline="")
            self._writer = csv.writer(self._file)
            self._writer.writerow(_FIELDS)

    def write_match(self, match: RuleMatch) -> None:
        self._open()
        meta = match.meta or {}
        matched = match.matched_data or {}
        line = matched.get("line") if isinstance(matched, dict) else None
        evidence = meta.get("row_data")
        row = [
            match.timestamp.isoformat() if match.timestamp else "",
            match.severity,
            _origin(match, meta),
            match.rule_type,
            match.rule_id,
            match.rule_name,
            match.table or "",
            _text(match.row_pk),
            _text(meta.get("file") or meta.get("path")),
            _text(meta.get("line")),
            _text(meta.get("status")),
            "; ".join(str(tag) for tag in (match.tags or [])),
            _text(line if line is not None else matched),
            _text(evidence),
        ]
        assert self._writer is not None
        try:
            self._writer.writerow(row)
            self._count += 1
        except OSError as exc:
            raise OutputError(f"Failed to write CSV match: {exc}") from exc

    def write_match_async(self, match: RuleMatch) -> None:
        # Streaming, no per-row flush: the file is flushed on finalize.
        self.write_match(match)

    def write_result(self, result: ScanResult) -> None:
        # CSV is match-centric; results are summarized elsewhere.
        pass

    def finalize(self) -> None:
        # Always create the file (header only when there were no matches) so the
        # stream is present as an artifact even for clean scans.
        if self._file is None:
            self._open()
        if self._file is not None:
            try:
                self._file.flush()
            except OSError:
                pass
            self._file.close()
            self._file = None
            self._writer = None

    @property
    def count(self) -> int:
        return self._count

"""SQLite output handler: writes matches directly to the unified output DB.

Implements :class:`~vindex.output.base.AbstractOutputHandler`. Matches are
buffered in memory and flushed to the ``findings`` table in batches (every
``FLUSH_EVERY`` matches) so a scan with tens of thousands of findings does not
issue one transaction per row. The scan row is created on construction and
finalized (status/counters) on :meth:`finalize`.

The handler owns one ``sqlite3`` connection to the unified database. The
checkpoint store is repointed to the same database file by the scanner so both
share a single SQLite file partitioned by ``scan_id``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler
from vindex.output.sqlite_db import SQLiteOutputDB

FLUSH_EVERY = 500


class SQLiteOutputHandler(AbstractOutputHandler):
    """Buffer matches and write them to the unified SQLite output database."""

    def __init__(
        self,
        db_path: str,
        scan_id: str,
        target: str = "",
        target_type: str = "",
        *,
        engine_version: str = "",
        rules_version: str = "",
        app_version: str = "",
    ) -> None:
        self.db_path = Path(db_path).expanduser()
        self.scan_id = scan_id
        try:
            self.db = SQLiteOutputDB(self.db_path)
            self.db.create_scan(
                scan_id,
                target or "",
                target_type or "mixed",
                engine_version=engine_version or None,
                rules_version=rules_version or None,
                app_version=app_version or None,
            )
        except Exception as exc:  # pragma: no cover - infrastructure failure
            raise OutputError(f"Failed to open SQLite output DB: {exc}") from exc
        self._buffer: list[dict[str, Any]] = []
        self._results: list[dict[str, Any]] = []
        self._count = 0
        self._total_matches = 0

    def _finding_row(self, match: RuleMatch) -> dict[str, Any]:
        return {
            "rule_id": match.rule_id,
            "rule_type": match.rule_type,
            "rule_name": match.rule_name,
            "severity": match.severity,
            "tags": match.tags,
            "meta": match.meta,
            "matched_data": match.matched_data,
            "row_pk": match.row_pk,
            "table_name": match.table,
            "origin": match.origin,
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
            "source_file": "",
        }

    def _flush(self) -> None:
        if not self._buffer:
            return
        self.db.insert_findings(self.scan_id, self._buffer)
        self._buffer.clear()

    def write_match(self, match: RuleMatch) -> None:
        """Buffer a single match (no per-match flush)."""

        self._buffer.append(self._finding_row(match))
        self._count += 1
        if len(self._buffer) >= FLUSH_EVERY:
            self._flush()

    def write_match_async(self, match: RuleMatch) -> None:
        """Async hook used by the scanner; identical to write_match here."""

        self.write_match(match)

    def write_result(self, result: ScanResult) -> None:
        """Accumulate match counters and telemetry for the finalize summary."""

        self._total_matches += len(result.matches or [])
        # Persist coverage/performance telemetry so post-scan reports rendered
        # from the DB keep the same Scan coverage section as live HTML output.
        # Chunk-level file results with zero metrics carry no telemetry.
        has_metrics = any(
            (
                result.rows_scanned,
                result.columns_scanned,
                result.bytes_scanned,
                result.files_scanned,
                result.duration,
                result.errors,
            )
        )
        if has_metrics or result.table.startswith("external:") or result.table in (
            "exports",
            "ransomware",
        ):
            self._results.append(
                {
                    "table": result.table or "",
                    "schema": result.schema,
                    "rows_scanned": result.rows_scanned,
                    "columns_scanned": result.columns_scanned,
                    "bytes_scanned": result.bytes_scanned,
                    "files_scanned": result.files_scanned,
                    "duration": result.duration,
                    "errors_count": len(result.errors),
                }
            )

    def finalize(self) -> None:
        """Flush buffered findings, finalize the scan row and close the DB."""

        try:
            self._flush()
            if self._results:
                self.db.insert_scan_results(self.scan_id, self._results)
            self.db.finalize_scan(
                self.scan_id,
                status="completed",
                total_matches=self._count or self._total_matches,
            )
        except Exception as exc:  # pragma: no cover - best effort on teardown
            raise OutputError(f"Failed to finalize SQLite output: {exc}") from exc
        finally:
            self.db.close()

    @property
    def count(self) -> int:
        return self._count

    @property
    def path(self) -> Path:
        """Path of the underlying SQLite database file."""
        return self.db_path

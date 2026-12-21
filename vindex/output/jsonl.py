"""JSONL output handler: one JSON line per match."""

from __future__ import annotations

import json
from pathlib import Path

from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler


class JSONLHandler(AbstractOutputHandler):
    """Streams one JSON object per match to a file."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = None
        self._count = 0

    def _open(self) -> None:
        if self._file is None:
            self._file = self.path.open("a", encoding="utf-8")

    def write_match(self, match: RuleMatch) -> None:
        self._open()
        payload = {
            "rule_id": match.rule_id,
            "rule_type": match.rule_type,
            "rule_name": match.rule_name,
            "severity": match.severity,
            "tags": match.tags,
            "meta": match.meta,
            "matched_data": match.matched_data,
            "row_pk": match.row_pk,
            "table": match.table,
            "origin": match.origin,
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
        }
        try:
            self._file.write(json.dumps(payload, default=str) + "\n")
            self._count += 1
        except OSError as exc:
            raise OutputError(f"Failed to write JSONL match: {exc}") from exc

    def write_match_async(self, match: RuleMatch) -> None:
        """Async hook used by the scanner: no per-match flush.

        Flushing every line costs an I/O syscall per finding, which matters on
        scans with tens of thousands of matches. The file is flushed when the
        stream is finalized.
        """

        if self._file is None:
            self._open()
        payload = {
            "rule_id": match.rule_id,
            "rule_type": match.rule_type,
            "rule_name": match.rule_name,
            "severity": match.severity,
            "tags": match.tags,
            "meta": match.meta,
            "matched_data": match.matched_data,
            "row_pk": match.row_pk,
            "table": match.table,
            "origin": match.origin,
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
        }
        assert self._file is not None
        self._file.write(json.dumps(payload, default=str) + "\n")
        self._count += 1

    def write_result(self, result: ScanResult) -> None:
        # JSONL is match-centric; results are summarized at finalize time.
        pass

    def finalize(self) -> None:
        if self._file is None:
            # Create the artifact even for a clean scan (no matches).
            try:
                self.path.touch(exist_ok=True)
            except OSError:
                return
            return
        if self._file is not None:
            try:
                self._file.flush()
            except OSError:
                pass
            self._file.close()
            self._file = None

    @property
    def count(self) -> int:
        return self._count

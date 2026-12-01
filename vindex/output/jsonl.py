"""JSONL output handler: one JSON line per match."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler
from vindex.exceptions import OutputError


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
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
        }
        try:
            self._file.write(json.dumps(payload, default=str) + "\n")
            self._file.flush()
            self._count += 1
        except OSError as exc:
            raise OutputError(f"Failed to write JSONL match: {exc}") from exc

    def write_result(self, result: ScanResult) -> None:
        # JSONL is match-centric; results are summarized at finalize time.
        pass

    def finalize(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    @property
    def count(self) -> int:
        return self._count

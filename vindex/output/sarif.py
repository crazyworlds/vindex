"""SARIF 2.1.0 output handler: accumulates matches and writes a SARIF log."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vindex import __version__
from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler


class SARIFHandler(AbstractOutputHandler):
    """Accumulates matches and emits a SARIF 2.1.0 log file on finalize."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._matches: list[RuleMatch] = []

    def write_match(self, match: RuleMatch) -> None:
        self._matches.append(match)

    def write_match_async(self, match: RuleMatch) -> None:
        self._matches.append(match)

    def write_result(self, result: ScanResult) -> None:
        pass

    def finalize(self) -> None:
        sarif = {
            "$schema": "https://docs.oasis-open.org/sarif/sarif-2.1.0/csprd01/schemas/json-schema-2025-05-28/sarif-2.1.0-csprd01.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "vindex",
                            "version": __version__,
                            "rules": self._build_rules(),
                        }
                    },
                    "results": self._build_results(),
                }
            ],
        }
        try:
            self.path.write_text(json.dumps(sarif, indent=2, default=str), encoding="utf-8")
        except OSError as exc:
            raise OutputError(f"Failed to write SARIF report: {exc}") from exc

    def _build_rules(self) -> list[dict[str, Any]]:
        rules: dict[str, dict[str, Any]] = {}
        for m in self._matches:
            if m.rule_id in rules:
                continue
            rules[m.rule_id] = {
                "id": m.rule_id,
                "name": m.rule_name,
                "shortDescription": {"text": m.rule_name},
                "defaultConfiguration": {"level": self._sarif_level(m.severity)},
                "properties": {"tags": m.tags},
            }
        return list(rules.values())

    def _build_results(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for m in self._matches:
            results.append(
                {
                    "ruleId": m.rule_id,
                    "level": self._sarif_level(m.severity),
                    "message": {"text": m.rule_name},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": m.table or "unknown"},
                                "region": {"snippet": {"text": str(m.matched_data)}},
                            }
                        }
                    ],
                    "properties": {
                        "tags": m.tags,
                        "row_pk": str(m.row_pk) if m.row_pk is not None else None,
                    },
                }
            )
        return results

    @staticmethod
    def _sarif_level(severity: str) -> str:
        mapping = {
            "INFO": "note",
            "LOW": "note",
            "MEDIUM": "warning",
            "HIGH": "error",
            "CRITICAL": "error",
        }
        return mapping.get(severity.upper(), "warning")

"""IOC matcher: fast multi-pattern string matching with Aho-Corasick."""

from __future__ import annotations

import re
from typing import Any

from vindex.db.base import RowBatch  # noqa: F401
from vindex.ioc.models import IOCEntry, IOCType
from vindex.models import RuleMatch

# Cells longer than this are truncated before substring matching. Huge HTML or
# blob columns would otherwise dominate the scan cost.
DEFAULT_MAX_CELL_LENGTH = 1_000_000


class IOCMatcher:
    """Matches IOCs against row text columns.

    Exact-match IOCs (hashes, IPs) use a hash set. Substring IOCs (domains,
    URLs, filenames) use Aho-Corasick when available. Without it, all substring
    indicators are combined into a single regular expression so each cell is
    scanned once instead of once per indicator.
    """

    def __init__(
        self, iocs: list[IOCEntry], max_cell_length: int = DEFAULT_MAX_CELL_LENGTH
    ) -> None:
        self.iocs = list(iocs)
        self.max_cell_length = max_cell_length
        self._exact: dict[str, list[IOCEntry]] = {}
        self._substring: list[IOCEntry] = []
        self._substring_by_value: dict[str, IOCEntry] = {}
        self._regex_iocs: list[IOCEntry] = []
        self._ac_automaton: Any = None
        self._substring_regex: re.Pattern[str] | None = None
        self._build()

    def _build(self) -> None:
        try:
            import pyahocorasick  # type: ignore

            automaton = pyahocorasick.Automaton()
        except ImportError:
            automaton = None

        for ioc in self.iocs:
            if ioc.is_exact:
                self._exact.setdefault(ioc.value, []).append(ioc)
            elif ioc.type == IOCType.REGEX:
                self._regex_iocs.append(ioc)
            else:
                self._substring.append(ioc)
                self._substring_by_value[ioc.value] = ioc
                if automaton is not None:
                    automaton.add_word(ioc.value, len(self._substring) - 1)

        if automaton is not None:
            automaton.make_automaton()
        self._ac_automaton = automaton

        if automaton is None and self._substring:
            # Single-pass fallback: one alternation instead of N scans.
            alternatives = sorted(
                (re.escape(ioc.value) for ioc in self._substring), key=len, reverse=True
            )
            self._substring_regex = re.compile("|".join(alternatives))

    def match_row(self, row: dict[str, Any], text_columns: list[str]) -> list[RuleMatch]:
        """Return all IOC matches found in a row's text columns."""

        if not self.iocs:
            return []

        matches: list[RuleMatch] = []
        for column in text_columns:
            value = row.get(column)
            if value is None:
                continue
            text = str(value)
            if len(text) > self.max_cell_length:
                text = text[: self.max_cell_length]

            # Exact match (hashes, IPs): O(1) per cell.
            for ioc in self._exact.get(text, ()):
                matches.append(self._make_match(ioc, column, text, row))

            # Substring match (domains, URLs, filenames)
            for ioc in self._substring_hits(text):
                matches.append(self._make_match(ioc, column, text, row))

            # Regex indicators need one search each.
            for ioc in self._regex_iocs:
                if _regex_match(text, ioc.value):
                    matches.append(self._make_match(ioc, column, text, row))

        return matches

    def _substring_hits(self, text: str) -> list[IOCEntry]:
        """Return the substring indicators present in a cell."""

        if self._ac_automaton is not None:
            return [
                self._substring[index] for _end, index in self._ac_automaton.iter(text)
            ]

        if self._substring_regex is None:  # pragma: no cover - defensive
            return [ioc for ioc in self._substring if ioc.value in text]

        hits: list[IOCEntry] = []
        seen: set[str] = set()
        for match in self._substring_regex.finditer(text):
            value = match.group(0)
            if value in seen:
                continue
            seen.add(value)
            ioc = self._substring_by_value.get(value)
            if ioc is not None:
                hits.append(ioc)
        return hits

    @staticmethod
    def _make_match(
        ioc: IOCEntry, column: str, text: str, row: dict[str, Any]
    ) -> RuleMatch:
        return RuleMatch(
            rule_id=f"ioc:{ioc.type}:{ioc.value}",
            rule_type="IOC",
            rule_name=ioc.value,
            severity=ioc.severity,
            tags=list(ioc.tags),
            meta={"source": ioc.source, "ioc_type": ioc.type},
            matched_data={column: text},
            row_pk=row.get("id"),
            table="",
        )


def _regex_match(text: str, pattern: str) -> bool:
    try:
        return re.search(pattern, text) is not None
    except re.error:
        return False

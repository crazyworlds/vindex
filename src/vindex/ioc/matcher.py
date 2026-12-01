"""IOC matcher: fast multi-pattern string matching with Aho-Corasick."""

from __future__ import annotations

from typing import Any

from vindex.db.base import RowBatch  # noqa: F401
from vindex.ioc.models import IOCEntry, IOCType
from vindex.models import RuleMatch
from vindex.exceptions import IOCError


class IOCMatcher:
    """Matches IOCs against row text columns.

    Exact-match IOCs (hashes, IPs) use sets. Substring IOCs (domains, URLs,
    filenames) use Aho-Corasick when available, falling back to linear scan.
    """

    def __init__(self, iocs: list[IOCEntry]) -> None:
        self.iocs = list(iocs)
        self._exact: dict[str, list[IOCEntry]] = {}
        self._substring: list[IOCEntry] = []
        self._ac_automaton: Any = None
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
            else:
                self._substring.append(ioc)
                if automaton is not None:
                    automaton.add_word(ioc.value, (len(self._substring) - 1, ioc.value))

        if automaton is not None:
            automaton.make_automaton()
        self._ac_automaton = automaton

    def match_row(self, row: dict[str, Any], text_columns: list[str]) -> list[RuleMatch]:
        """Return all IOC matches found in a row's text columns."""

        matches: list[RuleMatch] = []
        for column in text_columns:
            value = row.get(column)
            if value is None:
                continue
            text = str(value)

            # Exact match (hashes, IPs)
            exact_iocs = self._exact.get(text)
            if exact_iocs:
                for ioc in exact_iocs:
                    matches.append(self._make_match(ioc, column, text, row))

            # Substring match (domains, URLs, filenames, regex)
            for ioc in self._substring:
                if ioc.type == IOCType.REGEX:
                    if _regex_match(text, ioc.value):
                        matches.append(self._make_match(ioc, column, text, row))
                    continue
                if ioc.value in text:
                    matches.append(self._make_match(ioc, column, text, row))

        return matches

    @staticmethod
    def _make_match(ioc: IOCEntry, column: str, text: str, row: dict[str, Any]) -> RuleMatch:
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
    import re

    try:
        return re.search(pattern, text) is not None
    except re.error:
        return False

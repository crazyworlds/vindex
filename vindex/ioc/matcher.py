"""IOC matcher: multi-pattern matching over row text columns.

Design goals:

* exact indicators (hashes) are O(1) dictionary lookups;
* IP addresses are extracted once per cell with one regex and checked against
  exact sets or CIDR intervals, never reparsed per indicator;
* substring indicators (domains, URLs, filenames) share one Aho-Corasick
  automaton, so a cell is scanned once regardless of how many indicators exist;
* regular-expression indicators are the only ones evaluated one by one.

A pure-Python Aho-Corasick implementation is used so the default install does
not depend on ``pyahocorasick``; the optional package is used when present.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from bisect import bisect_right
from typing import Any

try:
    import ahocorasick as _pyahocorasick  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional C accelerator
    _pyahocorasick = None

from vindex.db.base import RowBatch  # noqa: F401
from vindex.ioc.models import IOCEntry, IOCType
from vindex.models import RuleMatch

# Cells longer than this are truncated before matching. Huge HTML or blob
# columns would otherwise dominate the scan cost.
DEFAULT_MAX_CELL_LENGTH = 1_000_000

_HAS_DIGIT = re.compile(r"\d")
_IPV4_TOKEN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_TOKEN = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


class _AhoCorasick:
    """Minimal Aho-Corasick automaton with failure links.

    ``iter(text)`` yields ``(end_index, word_index)`` for every occurrence.
    """

    __slots__ = ("_goto", "_fail", "_out")

    def __init__(self, words: list[str]) -> None:
        self._goto: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._out: list[list[int]] = [[]]

        for index, word in enumerate(words):
            state = 0
            for char in word:
                nxt = self._goto[state].get(char)
                if nxt is None:
                    nxt = len(self._goto)
                    self._goto[state][char] = nxt
                    self._goto.append({})
                    self._fail.append(0)
                    self._out.append([])
                state = nxt
            self._out[state].append(index)

        queue: list[int] = list(self._goto[0].values())
        position = 0
        while position < len(queue):
            state = queue[position]
            position += 1
            for char, nxt in self._goto[state].items():
                queue.append(nxt)
                fallback = self._fail[state]
                while fallback and char not in self._goto[fallback]:
                    fallback = self._fail[fallback]
                target = self._goto[fallback].get(char, 0)
                self._fail[nxt] = 0 if target == nxt else target
                self._out[nxt].extend(self._out[self._fail[nxt]])

    def iter(self, text: str):
        goto, fail, out = self._goto, self._fail, self._out
        state = 0
        for position, char in enumerate(text):
            while state and char not in goto[state]:
                state = fail[state]
            state = goto[state].get(char, 0)
            if out[state]:
                for index in out[state]:
                    yield position, index


class _IPv4Ranges:
    """Sorted IPv4 network intervals with overlap-aware lookup."""

    def __init__(self, networks: list[tuple[ipaddress.IPv4Network, IOCEntry]]) -> None:
        self._ranges: list[tuple[int, int, IOCEntry]] = []
        for network, ioc in networks:
            self._ranges.append(
                (int(network.network_address), int(network.broadcast_address), ioc)
            )
        self._ranges.sort(key=lambda item: item[0])
        self._starts = [item[0] for item in self._ranges]
        self._max_end: list[int] = []
        running = -1
        for _start, end, _ioc in self._ranges:
            running = max(running, end)
            self._max_end.append(running)

    def lookup(self, address: ipaddress.IPv4Address) -> list[IOCEntry]:
        return self.lookup_int(int(address))

    def lookup_int(self, value: int) -> list[IOCEntry]:
        index = bisect_right(self._starts, value) - 1
        hits: list[IOCEntry] = []
        while index >= 0 and self._max_end[index] >= value:
            start, end, ioc = self._ranges[index]
            if start <= value <= end:
                hits.append(ioc)
            index -= 1
        return hits


class IOCMatcher:
    """Matches IOCs against row text columns.

    ``allowlist`` holds reverse IOCs (whitelist): a matched indicator whose
    value matches an allowlist entry is dropped before being reported. The
    allowlist uses the same matching rules as the normal indicators, so an IP
    or CIDR allowlist covers individual IP IOCs and a domain allowlist covers
    its subdomains.
    """

    def __init__(
        self,
        iocs: list[IOCEntry],
        max_cell_length: int = DEFAULT_MAX_CELL_LENGTH,
        allowlist: list[IOCEntry] | None = None,
    ) -> None:
        self.iocs = list(iocs)
        self.allowlist = list(allowlist or [])
        self.max_cell_length = max_cell_length
        # Built after the normal indexes are initialized; the inner matcher has
        # no allowlist of its own, so there is no recursion.
        self._allowlist_matcher: IOCMatcher | None = None
        self._exact: dict[str, list[IOCEntry]] = {}
        self._ip_exact: dict[str, list[IOCEntry]] = {}
        self._substring: list[IOCEntry] = []
        self._regex_iocs: list[tuple[IOCEntry, re.Pattern[str]]] = []
        self._v4_ranges: _IPv4Ranges | None = None
        self._v6_networks: list[tuple[ipaddress.IPv6Network, IOCEntry]] = []
        self._has_v6_exact = False
        self._automaton: _AhoCorasick | None = None
        self._c_automaton: Any = None
        self._min_substring = 0
        self._build()
        if self.allowlist:
            self._allowlist_matcher = IOCMatcher(
                self.allowlist, max_cell_length=max_cell_length
            )

    # -- serialization ------------------------------------------------------

    def __getstate__(self) -> dict[str, Any]:
        """Pickle without the optional C automaton (not serializable).

        Worker processes receive the parent's prebuilt matcher instead of
        reloading and rebuilding every IOC feed. The C automaton is rebuilt
        from ``_substring`` on unpickling.
        """

        state = self.__dict__.copy()
        state["_c_automaton"] = None
        return state

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.__dict__.update(state)
        if self._substring and self._c_automaton is None and self._automaton is None:
            if _pyahocorasick is not None:
                words = [ioc.value.lower() for ioc in self._substring]
                grouped: dict[str, list[int]] = {}
                for index, word in enumerate(words):
                    grouped.setdefault(word, []).append(index)
                automaton = _pyahocorasick.Automaton()
                for word, indices in grouped.items():
                    automaton.add_word(word, indices)
                automaton.make_automaton()
                self._c_automaton = automaton

    # -- construction -------------------------------------------------------

    def _build(self) -> None:
        v4_networks: list[tuple[ipaddress.IPv4Network, IOCEntry]] = []
        for ioc in self.iocs:
            if ioc.type == IOCType.CIDR:
                network = _parse_network(ioc.value)
                if network is None:
                    continue
                if isinstance(network, ipaddress.IPv4Network):
                    v4_networks.append((network, ioc))
                else:
                    self._v6_networks.append((network, ioc))
            elif ioc.type in (IOCType.IPV4, IOCType.IPV6):
                key = ioc.value.lower()
                if ioc.type == IOCType.IPV6:
                    try:
                        key = ipaddress.IPv6Address(ioc.value).compressed
                    except ValueError:
                        pass
                    self._has_v6_exact = True
                elif ":" in key:
                    self._has_v6_exact = True
                self._ip_exact.setdefault(key, []).append(ioc)
            elif ioc.is_exact:
                self._exact.setdefault(ioc.value.lower(), []).append(ioc)
            elif ioc.type == IOCType.REGEX:
                try:
                    self._regex_iocs.append((ioc, re.compile(ioc.value)))
                except re.error:
                    continue
            else:
                self._substring.append(ioc)

        if v4_networks:
            self._v4_ranges = _IPv4Ranges(v4_networks)

        if self._substring:
            words = [ioc.value.lower() for ioc in self._substring]
            self._min_substring = min(len(word) for word in words)
            if _pyahocorasick is not None:
                grouped: dict[str, list[int]] = {}
                for index, word in enumerate(words):
                    grouped.setdefault(word, []).append(index)
                automaton = _pyahocorasick.Automaton()
                for word, indices in grouped.items():
                    automaton.add_word(word, indices)
                automaton.make_automaton()
                self._c_automaton = automaton
            else:
                self._automaton = _AhoCorasick(words)

    # -- matching -----------------------------------------------------------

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
            matches.extend(self._match_cell(text, column, row))
        return matches

    def _match_cell(self, text: str, column: str, row: dict[str, Any]) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        # The same indicator can come from several feeds; report it once per cell.
        seen: set[tuple[str, str]] = set()
        lowered: str | None = None

        if self._exact:
            lowered = text.lower()
            for ioc in self._exact.get(lowered, ()):
                if (ioc.type, ioc.value) not in seen:
                    seen.add((ioc.type, ioc.value))
                    matches.append(self._make_match(ioc, column, text, row))

        if self._ip_exact or self._v4_ranges is not None or self._v6_networks:
            for ioc in self._ip_hits(text):
                if (ioc.type, ioc.value) not in seen:
                    seen.add((ioc.type, ioc.value))
                    matches.append(self._make_match(ioc, column, text, row))

        if (
            self._c_automaton is not None or self._automaton is not None
        ) and len(text) >= self._min_substring:
            if lowered is None:
                lowered = text.lower()
            if self._c_automaton is not None:
                hits_iter = (
                    (end, index)
                    for end, indices in self._c_automaton.iter(lowered)
                    for index in indices
                )
            else:
                assert self._automaton is not None
                hits_iter = self._automaton.iter(lowered)
            for end, index in hits_iter:
                ioc = self._substring[index]
                if (ioc.type, ioc.value) in seen:
                    continue
                if ioc.type == IOCType.DOMAIN and not _domain_boundary(
                    lowered, end, len(ioc.value)
                ):
                    # "u.gy" inside binary noise or another word is not a hit.
                    continue
                seen.add((ioc.type, ioc.value))
                matches.append(self._make_match(ioc, column, text, row))

        for ioc, pattern in self._regex_iocs:
            if (ioc.type, ioc.value) in seen:
                continue
            found = pattern.search(text)
            if found is None:
                continue
            seen.add((ioc.type, ioc.value))
            # For regex IOCs check the allowlist against the matched text (the
            # rule value is the pattern, not the concrete indicator).
            if (
                self._allowlist_matcher is not None
                and self._allowlist_matcher.match_row(
                    {"value": found.group(0)}, ["value"]
                )
            ):
                continue
            matches.append(self._make_match(ioc, column, text, row))

        if matches and self._allowlist_matcher is not None:
            matches = [match for match in matches if not self._is_allowlisted(match.rule_name)]

        return matches

    def _is_allowlisted(self, value: str) -> bool:
        """Whether an indicator value matches a reverse IOC (allowlist)."""

        if self._allowlist_matcher is None:
            return False
        return bool(self._allowlist_matcher.match_row({"value": value}, ["value"]))

    def _ip_hits(self, text: str) -> list[IOCEntry]:
        hits: list[IOCEntry] = []
        if not _HAS_DIGIT.search(text):
            return hits

        if "." in text and (self._ip_exact or self._v4_ranges is not None):
            v4_ranges = self._v4_ranges
            ip_exact = self._ip_exact
            inet_pton = socket.inet_pton
            af_inet = socket.AF_INET
            from_bytes = int.from_bytes
            for token in _IPV4_TOKEN.findall(text):
                entries = ip_exact.get(token)
                if entries:
                    hits.extend(entries)
                if v4_ranges is not None:
                    try:
                        packed = inet_pton(af_inet, token)
                    except OSError:
                        continue
                    hits.extend(v4_ranges.lookup_int(from_bytes(packed, "big")))

        if ":" in text and (self._v6_networks or self._has_v6_exact):
            for token in _IPV6_TOKEN.findall(text):
                try:
                    address = ipaddress.ip_address(token)
                except ValueError:
                    continue
                entries = self._ip_exact.get(address.compressed) or self._ip_exact.get(
                    token.lower()
                )
                if entries:
                    hits.extend(entries)
                for network, ioc in self._v6_networks:
                    if address.version == 6 and address in network:
                        hits.append(ioc)
        return hits

    @staticmethod
    def _make_match(
        ioc: IOCEntry, column: str, text: str, row: dict[str, Any]
    ) -> RuleMatch:
        meta: dict[str, Any] = {
            "source": ioc.source,
            "ioc_type": ioc.type,
            "ioc_value": ioc.value,
            "ioc_tags": list(ioc.tags),
            "matched_column": column,
        }
        if ioc.meta:
            meta["ioc_meta"] = dict(ioc.meta)
        return RuleMatch(
            rule_id=f"ioc:{ioc.type}:{ioc.value}",
            rule_type="IOC",
            rule_name=ioc.value,
            severity=ioc.severity,
            tags=list(ioc.tags),
            meta=meta,
            matched_data={column: text},
            row_pk=row.get("id"),
            table="",
        )


_DOMAIN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _domain_boundary(lowered: str, end: int, length: int) -> bool:
    """Check that a domain hit is not glued to alphanumerics.

    Dots are allowed on both sides so that ``evil.com`` still matches inside
    ``sub.evil.com`` and ``evil.com/path``; ``au.gyz`` or random binary noise
    around ``u.gy`` is rejected.
    """

    start = end - length + 1
    if start > 0 and lowered[start - 1] in _DOMAIN_CHARS:
        return False
    if end + 1 < len(lowered) and lowered[end + 1] in _DOMAIN_CHARS:
        return False
    return True


def _parse_network(value: str) -> ipaddress._BaseNetwork | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _regex_match(text: str, pattern: str) -> bool:
    try:
        return re.search(pattern, text) is not None
    except re.error:
        return False

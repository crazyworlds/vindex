"""Pattern registry for semantic pseudonymization.

Patterns are matched against free text (a cell value, a full row rendered as
text, a primary key) and the matched substrings are replaced with
format-preserving pseudonyms. Patterns are tried in priority order: specific,
unambiguous types (email, IPv4, credit card) are registered before generic ones
(path, FQDN) so a value is classified by its most specific interpretation and
never double-replaced (for example an email that lives inside a URL).

The registry is built once per scan and is read-only afterwards, so matching is
cheap and deterministic.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from vindex.pseudo.generators import Generators

__all__ = ["Match", "TypeRegistry", "PseudonymizerFunc"]

# A generator receives the original text and a scan-stable per-category counter
# and returns the replacement token.
PseudonymizerFunc = Callable[[str, int], str]


@dataclass(frozen=True)
class Match:
    """A single pattern hit within a piece of text."""

    category: str
    text: str
    start: int
    end: int
    priority: int
    func: PseudonymizerFunc


# Built-in patterns, ordered specific -> generic. ``priority`` is the position in
# this list: lower wins when two patterns overlap on the same span.
_BUILTINS: list[tuple[str, str, PseudonymizerFunc]] = [
    # Email before URL/FQDN: an address is more specific than the domain it uses.
    (r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", "email", Generators.email),
    # IPv4 (validated octets) before FQDN/path.
    (
        r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])",
        "ipv4",
        Generators.ipv4,
    ),
    # IPv6 before path (an IPv6 literal is full of colons, not slashes).
    (
        r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])",
        "ipv6",
        Generators.ipv6,
    ),
    # URL before FQDN/path: the scheme disambiguates a network location.
    (
        r"\b(?:https?|ftp)://[^\s/$.?#].[^\s]*",
        "url",
        Generators.url,
    ),
    # Credit card: 13-19 digits, optionally separated by spaces or dashes.
    (
        r"(?<![\w\-])(?:\d[ \-]?){12,18}\d(?![\w\-])",
        "credit_card",
        Generators.credit_card,
    ),
    # IBAN: 2 letters + 2 check digits + 11-30 alphanumerics.
    (
        r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
        "iban",
        Generators.iban,
    ),
    # US SSN: NNN-NN-NNNN.
    (r"\b\d{3}-\d{2}-\d{4}\b", "ssn", Generators.ssn),
    # Windows path before Unix path.
    (
        r"[A-Za-z]:\\(?:[^\\\s]+\\)*[^\\\s]*",
        "win_path",
        Generators.win_path,
    ),
    # Unix absolute path (at least one slash-delimited segment).
    (
        r"/(?:[A-Za-z0-9._\-]+/)*[A-Za-z0-9._\-]+",
        "unix_path",
        Generators.unix_path,
    ),
    # FQDN last: a dotted host with a TLD, the most generic network name.
    (
        r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b",
        "fqdn",
        Generators.fqdn,
    ),
]


class TypeRegistry:
    """Priority-ordered regex registry with non-overlapping match resolution."""

    def __init__(self) -> None:
        self._patterns: list[tuple[re.Pattern[str], str, PseudonymizerFunc, int]] = []
        self._register_builtins()

    def _register_builtins(self) -> None:
        for priority, (pattern, category, func) in enumerate(_BUILTINS):
            self.register(pattern, category, func, priority=priority)

    def register(
        self,
        pattern: str,
        category: str,
        func: PseudonymizerFunc,
        priority: int = 0,
    ) -> None:
        """Add a pattern. Lower ``priority`` is matched first on overlap."""

        self._patterns.append((re.compile(pattern), category, func, priority))

    def find_all(self, text: str) -> list[Match]:
        """Return non-overlapping matches ordered by position.

        Candidates from every pattern are collected, then resolved so that a
        higher-priority (more specific) pattern claims a span before a
        lower-priority one. Ties on priority are broken by longer match first,
        then earlier start, which keeps the result deterministic.
        """

        if not text:
            return []

        candidates: list[Match] = []
        for compiled, category, func, priority in self._patterns:
            for found in compiled.finditer(text):
                candidates.append(
                    Match(
                        category=category,
                        text=found.group(0),
                        start=found.start(),
                        end=found.end(),
                        priority=priority,
                        func=func,
                    )
                )

        if not candidates:
            return []

        # Specific patterns first; within a priority, prefer the longest match,
        # then the earliest start.
        candidates.sort(key=lambda m: (m.priority, -(m.end - m.start), m.start))

        accepted: list[Match] = []
        occupied: list[tuple[int, int]] = []
        for candidate in candidates:
            if any(candidate.start < end and start < candidate.end for start, end in occupied):
                continue
            accepted.append(candidate)
            occupied.append((candidate.start, candidate.end))

        accepted.sort(key=lambda m: m.start)
        return accepted
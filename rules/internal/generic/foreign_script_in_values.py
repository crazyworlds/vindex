"""Detect text whose script does not match the expected (Latin) language of the
application.

Attackers frequently inject payloads using characters from scripts the
application never uses. Three patterns are distinguishable:

* ``homoglyph_mix`` — a Cyrillic or Greek letter glued inside an otherwise
  Latin word (``pаssword``, ``аdmin``): the classic homograph spoof.
* ``mixed_script_injection`` — a foreign-language block injected into mostly
  Latin content (SEO spam, hidden keywords).
* ``predominantly_foreign`` — a cell dominated by a foreign script but still
  carrying Latin text, e.g. a CJK payload longer than the host article.

Analysis runs on compiled Unicode ranges (C speed, one pass per cell) instead of
per-character ``unicodedata.name()`` lookups. HTML tags and ``<option>`` blocks
are removed before the script ratio is computed, so markup does not hide short
foreign blocks and multilingual select boxes stay quiet. Isolated single-letter
symbols (``α``, ``β``, ``Ω`` in scientific text) are not counted as foreign
words.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any

from vindex.models import RuleMatch

MAX_CELL_LENGTH = 200_000

# Unicode ranges per script, matched in C. Ranges are disjoint and ordered.
_SCRIPT_RANGES: dict[str, str] = {
    "CYRILLIC": r"\u0400-\u052F\u1C80-\u1C8F\u2DE0-\u2DFF\uA640-\uA69F",
    "GREEK": r"\u0370-\u03FF\u1F00-\u1FFF",
    "ARMENIAN": r"\u0530-\u058F",
    "GEORGIAN": r"\u10A0-\u10FF\u1C90-\u1CBF\u2D00-\u2D2F",
    "HAN": r"\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\U00020000-\U0002FA1F",
    "HIRAGANA": r"\u3040-\u309F",
    "KATAKANA": r"\u30A0-\u30FF\u31F0-\u31FF",
    "HANGUL": r"\u1100-\u11FF\u3130-\u318F\uAC00-\uD7AF",
    "ARABIC": r"\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF",
    "HEBREW": r"\u0590-\u05FF",
    "THAI": r"\u0E00-\u0E7F",
    "DEVANAGARI": r"\u0900-\u097F",
}

_GREEK_CYRILLIC = (
    r"\u0370-\u03FF\u1F00-\u1FFF\u0400-\u052F"
    r"\u1C80-\u1C8F\u2DE0-\u2DFF\uA640-\uA69F"
)

# One alternation over every script: a single C-speed pass yields script+span.
# Quantifiers collapse whole runs, so CJK/Cyrillic blocks cost one match each.
_SCRIPT_RE = re.compile(
    "|".join(f"(?P<{name}>[{ranges}]+)" for name, ranges in _SCRIPT_RANGES.items())
)

# Latin letter directly next to a Greek/Cyrillic letter (homoglyph candidate).
_HOMOGLYPH_RE = re.compile(rf"[A-Za-z][{_GREEK_CYRILLIC}]|[{_GREEK_CYRILLIC}][A-Za-z]")

# Greek prefix notation in chemistry/medicine (βHB, αKG, γGT): not a spoof.
_GREEK_NOTATION_RE = re.compile(r"^[\u0370-\u03FF\u1F00-\u1FFF][A-Z0-9]{1,4}$")

# Characters that keep a domain, email or hyphenated name in one token.
_TOKEN_EXTRA = frozenset("_-.'@")

# Latin scripts: ASCII plus Latin-1/Extended-A/B/Additional (excluding × and ÷).
_LATIN_RE = re.compile(r"[A-Za-z\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF]")

# A real HTML tag, not a stray "<" from prose or formulas.
_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][^>]{0,2000}>")

# Option labels in multilingual select boxes are legitimate i18n content.
_OPTION_BLOCK_RE = re.compile(r"<option\b[^>]*>.*?</option>", re.IGNORECASE | re.DOTALL)

# Single Greek/Cyrillic letters surrounded by non-letters are symbols
# (α, β, Ω in formulas), not foreign words.
_SYMBOL_SCRIPTS = frozenset({"GREEK", "CYRILLIC"})

# A foreign block must contain at least this many consecutive characters to be
# considered injected content; short labels in multilingual forms stay quiet.
_MIN_RUN = 12
_MIN_FOREIGN = 10
_MIN_FOREIGN_DOMINANT = 20
_MIN_LATIN_DOMINANT = 3
# Cells where tags are most of the content are structured values, not prose.
_MIN_VISIBLE_RATIO = 0.25


def _strip_markup(text: str) -> tuple[str, float]:
    """Decode numeric entities and drop tags, returning visible-text share."""

    if "&#" in text:
        text = html.unescape(text)
    if not text:
        return text, 1.0
    original = len(text)
    if "<" in text and ">" in text:
        text = _OPTION_BLOCK_RE.sub(" ", text)
        text = _HTML_TAG_RE.sub(" ", text)
    return text, len(text) / original


def _codepoints(text: str, positions: list[int]) -> list[str]:
    """Human-readable names for the first few offending characters."""

    names: list[str] = []
    for pos in positions[:3]:
        if pos >= len(text):
            continue
        char = text[pos]
        try:
            name = unicodedata.name(char)
        except ValueError:
            name = "UNKNOWN"
        names.append(f"U+{ord(char):04X} {name}")
    return names


def _contextual_preview(text: str, pos: int, radius: int = 20) -> str:
    start = max(0, pos - radius)
    end = min(len(text), pos + radius)
    snippet = text[start:end].replace("\n", " ").replace("\r", " ")
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return f"{prefix}{snippet}{suffix} (pos {pos}, {len(text)} chars)"


def _is_symbol(text: str, start: int, end: int) -> bool:
    """True when a lone Greek/Cyrillic letter is not part of a word."""

    prev = text[start - 1] if start > 0 else ""
    nxt = text[end] if end < len(text) else ""
    return not (
        (prev and _LATIN_RE.match(prev)) or (nxt and _LATIN_RE.match(nxt))
    )


def _analyze(clean: str) -> tuple[int, dict[str, int], int, int, int, list[int]]:
    """Return latin chars, per-script counts, foreign chars, longest run, first
    offset and offsets of the first foreign characters — in one pass."""

    # Fast path: ASCII text cannot contain any foreign script.
    if clean.isascii():
        return 0, {}, 0, 0, 0, []

    per_script: dict[str, int] = {}
    foreign = 0
    longest = 0
    first_pos: int | None = None
    positions: list[int] = []

    for match in _SCRIPT_RE.finditer(clean):
        script = match.lastgroup or "UNKNOWN"
        start, end = match.span()
        length = end - start

        if script in _SYMBOL_SCRIPTS and length == 1 and _is_symbol(clean, start, end):
            continue

        per_script[script] = per_script.get(script, 0) + length
        foreign += length
        if first_pos is None:
            first_pos = start
        if len(positions) < 3:
            positions.append(start)
            if length > 1 and len(positions) < 3:
                positions.append(start + 1)
        if length > longest:
            longest = length

    if not foreign:
        return 0, per_script, 0, 0, 0, []

    latin = len(_LATIN_RE.findall(clean))
    return latin, per_script, foreign, longest, first_pos or 0, positions


def _homoglyph_offsets(clean: str) -> list[int]:
    """Offsets of Greek/Cyrillic letters inside words that also carry Latin."""

    offsets: list[int] = []
    for match in _HOMOGLYPH_RE.finditer(clean):
        start = match.start()
        while start > 0 and (clean[start - 1].isalnum() or clean[start - 1] in _TOKEN_EXTRA):
            start -= 1
        end = match.end()
        while end < len(clean) and (clean[end].isalnum() or clean[end] in _TOKEN_EXTRA):
            end += 1
        token = clean[start:end]
        if _GREEK_NOTATION_RE.match(token.strip("_-.'@")):
            continue
        if len(token) >= 3 and len(_LATIN_RE.findall(token)) >= 2:
            # Report the foreign character, not the adjacent Latin one.
            foreign_pos = match.start()
            if _LATIN_RE.match(clean[foreign_pos]):
                foreign_pos += 1
            offsets.append(foreign_pos)
    return offsets


def _findings(row: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    for column, raw in row.items():
        if not isinstance(raw, str) or not raw:
            continue

        raw_text = raw[:MAX_CELL_LENGTH]
        clean, visible_ratio = _strip_markup(raw_text)
        latin, per_script, foreign, longest, first_pos, positions = _analyze(clean)
        if not foreign:
            continue

        homoglyphs = (
            _homoglyph_offsets(clean)
            if "GREEK" in per_script or "CYRILLIC" in per_script
            else []
        )
        scripts = ",".join(sorted(per_script))
        total = latin + foreign
        ratio = foreign / total if total else 0.0

        if homoglyphs:
            kind = "homoglyph_mix"
            pos = homoglyphs[0]
            codepoint_positions = homoglyphs
        elif (
            foreign >= _MIN_FOREIGN
            and 0.01 <= ratio <= 0.85
            and longest >= _MIN_RUN
        ):
            kind = "mixed_script_injection"
            pos = first_pos
            codepoint_positions = positions
        elif (
            # Markup-heavy cells are structured values (form definitions, i18n
            # blobs): do not flag them as foreign-dominant prose.
            foreign >= _MIN_FOREIGN_DOMINANT
            and ratio > 0.85
            and latin >= _MIN_LATIN_DOMINANT
            and visible_ratio >= _MIN_VISIBLE_RATIO
        ):
            kind = "predominantly_foreign"
            pos = first_pos
            codepoint_positions = positions
        else:
            continue

        key = f"{column}:{scripts}"
        if key in seen:
            continue
        seen.add(key)

        found.append(
            {
                "column": column,
                "kind": kind,
                "scripts": scripts,
                "foreign_chars": foreign,
                "latin_chars": latin,
                "foreign_ratio": round(ratio, 3),
                "longest_run": longest,
                "position": pos,
                "codepoints": _codepoints(clean, codepoint_positions),
                "preview": _contextual_preview(clean, pos),
            }
        )

    return found


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return a match when a cell mixes scripts unexpectedly."""

    findings = _findings(row)
    if not findings:
        return None

    severity = "HIGH" if any(f["kind"] == "homoglyph_mix" for f in findings) else "MEDIUM"
    if all(f["kind"] == "predominantly_foreign" for f in findings):
        severity = "LOW"

    return RuleMatch(
        rule_id="python:generic:foreign_script_in_values",
        rule_type="PYTHON",
        rule_name="Foreign script characters in value",
        severity=severity,
        tags=["attack.defense-evasion", "obfuscation", "foreign-script"],
        meta={"source": "foreign_script_in_values.py"},
        matched_data={"findings": findings},
        row_pk=row.get("id"),
    )

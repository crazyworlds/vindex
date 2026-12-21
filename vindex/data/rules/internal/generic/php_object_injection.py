"""Detect PHP object injection gadget chains and high-entropy config blobs.

Application tables (options, configuration, sessions, jobs) often store
serialized PHP objects or encrypted payloads. This rule flags known gadget
chain class names inside serialized objects and suspiciously random long
strings in configuration-like columns (Shannon entropy >= 5.7).
"""

from __future__ import annotations

import math
import re
from typing import Any

from vindex.models import RuleMatch

POP_CHAIN_RE = re.compile(
    r'O:\d+:"[^"]*(?:GuzzleHttp|Monolog|Symfony|Laravel|PendingBroadcast|'
    r'WP_Theme|Phar|Doctrine|Illuminate)[^"]*"',
    re.IGNORECASE,
)
SUSPICIOUS_COLS = {"option_value", "value", "params", "config", "data", "payload", "session_data"}
MAX_CELL_LENGTH = 200_000


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _findings(row: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for column, raw in row.items():
        if not isinstance(raw, str) or len(raw) < 40:
            continue
        text = raw[:MAX_CELL_LENGTH]
        if POP_CHAIN_RE.search(text):
            found.append({"column": column, "kind": "php_object_injection", "preview": text[:160]})
            continue
        if column.lower() in SUSPICIOUS_COLS and len(text) > 300:
            if text.startswith(("data:image/", "-----BEGIN CERTIFICATE-----")):
                continue
            if " " not in text[:200]:
                ent = _shannon_entropy(text[:4096])
                if ent >= 5.7:
                    found.append(
                        {"column": column, "kind": "high_entropy_config_blob",
                         "entropy": round(ent, 2), "length": len(text)}
                    )
    return found


def rule(row: dict[str, Any]) -> RuleMatch | None:
    findings = _findings(row)
    if not findings:
        return None
    has_injection = any(f["kind"] == "php_object_injection" for f in findings)
    severity = "CRITICAL" if has_injection else "MEDIUM"
    return RuleMatch(
        rule_id="python:generic:php_object_injection",
        rule_type="PYTHON",
        rule_name="PHP object injection or high-entropy config blob",
        severity=severity,
        tags=["attack.execution", "attack.t1059", "deserialization"],
        meta={"source": "php_object_injection.py"},
        matched_data={"findings": findings},
        row_pk=row.get("id"),
    )

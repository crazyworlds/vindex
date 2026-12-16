"""Detect Joomla Content Editor (JCE) installations affected by CVE-2026-48907.

Every JCE version from 1.0.0 to 2.9.99.4 allows unauthenticated profile import,
which leads to PHP upload and remote code execution. The version is stored in
the extension manifest (``#__extensions.manifest_cache``); this rule scans any
table that has that column, such as ``#__extensions``.
"""

from __future__ import annotations

import json
import re
from typing import Any

from vindex.models import RuleMatch

# First fixed release: 2.9.99.5.
FIXED_VERSION = (2, 9, 99, 5)


def _version_tuple(value: Any) -> tuple[int, ...] | None:
    if not isinstance(value, str):
        return None
    numbers = re.findall(r"[0-9]+", value)
    if not numbers:
        return None
    return tuple(int(number) for number in numbers[:4])


def _padded(version: tuple[int, ...]) -> tuple[int, ...]:
    return version + (0,) * (4 - len(version))


def _manifest(row: dict[str, Any]) -> dict[str, Any] | None:
    raw = row.get("manifest_cache")
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "ignore")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return a match when the row describes a vulnerable JCE installation."""

    element = str(row.get("element") or "").lower()
    name = str(row.get("name") or "").lower()
    is_jce = element in {"com_jce", "pkg_jce"} or (
        element == "jce" and name.startswith("plg_") and "jce" in name
    )
    if not is_jce:
        return None

    manifest = _manifest(row)
    if manifest is None:
        return None
    raw_version = manifest.get("version")
    version = _version_tuple(raw_version)
    if version is None:
        return None
    if _padded(version) >= FIXED_VERSION:
        return None

    return RuleMatch(
        rule_id="python:joomla:jce_vulnerable_version",
        rule_type="PYTHON",
        rule_name="Vulnerable JCE version (CVE-2026-48907)",
        severity="CRITICAL",
        tags=["attack.t1505.003", "cve.2026.48907", "vulnerable-component"],
        meta={"source": "jce_vulnerable_version.py"},
        matched_data={
            "extension_id": row.get("extension_id"),
            "element": element,
            "version": raw_version,
            "fixed_in": "2.9.99.5",
        },
        row_pk=row.get("extension_id"),
    )

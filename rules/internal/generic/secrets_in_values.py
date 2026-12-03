"""Detect credentials and private keys stored in database rows.

Post-exploitation data often ends up in a database: configuration dumps,
backup tables, leaked ``.env`` contents, API keys copied into CMS options.
This rule scans every string column of a row with one combined regular
expression and reports only the *kind* of secret plus a redacted preview, so a
scan report never becomes a new credential leak.

The preview deliberately keeps at most the first four characters. The original
value is never written to the match, the console output or the JSONL file.
"""

from __future__ import annotations

import re
from typing import Any

from vindex.models import RuleMatch

# One combined pattern: each alternative is a named group, so a single scan per
# cell identifies the kind of secret.
_PATTERNS: dict[str, str] = {
    "aws_access_key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "github_fine_grained": r"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    "slack_token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "stripe_live_key": r"\bsk_live_[0-9A-Za-z]{20,}\b",
    "shopify_token": r"\bshp(?:at|ca|ss)_[A-Fa-f0-9]{32}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "private_key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
    "database_uri": (
        r"\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://"
        r"[^\s:/@]+:[^\s@/]+@"
    ),
    "jwt_token": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
}

# A cell that holds many hex digests is a credential dump, not a hash column of
# a single user. Five or more distinct NTLM/MD5/SHA digests in one value.
_HASH_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
_HASH_DUMP_MIN = 5

_CRITICAL = {"aws_access_key", "database_uri", "private_key"}

# A single alternation with named groups: one regex pass per cell.
_COMBINED = re.compile(
    "|".join(f"(?P<{name}>{pattern})" for name, pattern in _PATTERNS.items())
)

MAX_CELL_LENGTH = 200_000


def _redact(kind: str, value: str) -> str:
    """Return a preview that cannot be used as a credential."""

    if kind == "private_key":
        return "-----BEGIN ... PRIVATE KEY-----"
    visible = value[:4]
    return f"{visible}*** ({len(value)} chars)"


def _findings(row: dict[str, Any]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[str] = set()

    for column, raw in row.items():
        if not isinstance(raw, str) or not raw:
            continue
        text = raw[:MAX_CELL_LENGTH]
        for match in _COMBINED.finditer(text):
            kind = match.lastgroup or "secret"
            if kind in seen:
                continue
            seen.add(kind)
            found.append(
                {
                    "column": column,
                    "kind": kind,
                    "preview": _redact(kind, match.group(0)),
                }
            )

        if "hash_dump" not in seen:
            digests = {token.lower() for token in _HASH_TOKEN.findall(text)}
            if len(digests) >= _HASH_DUMP_MIN:
                seen.add("hash_dump")
                found.append(
                    {
                        "column": column,
                        "kind": "hash_dump",
                        "preview": f"{len(digests)} distinct password digests",
                    }
                )
    return found


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return a match when the row contains credential material."""

    findings = _findings(row)
    if not findings:
        return None

    severity = "CRITICAL" if any(f["kind"] in _CRITICAL for f in findings) else "HIGH"
    return RuleMatch(
        rule_id="python:generic:secrets_in_values",
        rule_type="PYTHON",
        rule_name="Credential material stored in database",
        severity=severity,
        tags=["attack.credential-access", "attack.t1552", "secret"],
        meta={"source": "secrets_in_values.py"},
        matched_data={"findings": findings},
        row_pk=row.get("id"),
    )

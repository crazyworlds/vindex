"""Upload configuration and script references stored in database rows.

Two generic signals that tie database content to files on disk:

* a configuration row (editor/uploader profile, media options) that allows
  executable extensions such as ``php`` or ``phar`` for uploads
* content that points at a script inside an upload or media directory

The matched path is reported as evidence. Checking whether that file exists in
the file scan (and whether it matched YARA) is a correlation step on top of
these findings.
"""

from __future__ import annotations

import re
from typing import Any

from vindex.models import RuleMatch

EXEC_EXT = (
    r"(?:php\d?|phtml|phar|pht|shtml|inc|asp|aspx|ashx|asmx|jsp|jspx|cfm|cgi|pl|py|rb)"
)

# "extensions": "gif,php,phtml" / filetypes = ... / allowed_extensions: ...
UPLOAD_EXT_CONFIG = re.compile(
    r"(?:extensions?|filetypes?|allowed[_ ]?(?:ext\w*)?)[\"']?\s*[:=]\s*[\"']?[^\"'}\]]{0,160}"
    r"\b" + EXEC_EXT + r"\b",
    re.IGNORECASE,
)
# Script paths in upload / media / cache directories.
SCRIPT_IN_UPLOAD_DIR = re.compile(
    r"(?:images|userupload|uploads?|media|tmp|cache|files|attachments)"
    r"/[\w./%+-]{0,200}\." + EXEC_EXT + r"\b",
    re.IGNORECASE,
)
_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _findings(row: dict[str, Any]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for column, raw in row.items():
        if not isinstance(raw, str) or not raw:
            continue
        text = raw[:200_000]
        match = UPLOAD_EXT_CONFIG.search(text)
        if match:
            found.append(
                {
                    "column": column,
                    "kind": "upload_allows_script_extension",
                    "severity": "HIGH",
                    "snippet": text[max(0, match.start() - 20): match.end() + 20][:200],
                }
            )
        for path in SCRIPT_IN_UPLOAD_DIR.finditer(text):
            candidate = path.group(0)
            # Front-controller paths (administrator/index.php, .../index.php)
            # are normal routing links, not uploaded payloads.
            if "administrator/" in candidate.lower() or candidate.lower().endswith(
                ("/index.php", "/index.html")
            ):
                continue
            found.append(
                {
                    "column": column,
                    "kind": "script_referenced_in_upload_dir",
                    "severity": "MEDIUM",
                    "snippet": candidate[:200],
                }
            )
            break
    return found


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return a match when a row enables script uploads or references scripts there."""

    findings = _findings(row)
    if not findings:
        return None
    severity = max((f["severity"] for f in findings), key=lambda s: _RANK[s])
    return RuleMatch(
        rule_id="python:db:upload_and_references",
        rule_type="PYTHON",
        rule_name="Script upload enabled or script referenced in upload directory",
        severity=severity,
        tags=["attack.initial-access", "attack.t1505.003", "file-correlation"],
        meta={"source": "upload_and_references.py"},
        matched_data={"findings": findings},
        row_pk=row.get("id"),
    )

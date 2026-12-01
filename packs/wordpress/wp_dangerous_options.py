"""Detect dangerous WordPress option values.

WordPress keeps configuration, plugin lists and often credentials in
``wp_options``. After compromising a site, attackers change ``siteurl``/``home``
to redirect traffic, enable self-registration with an administrator default
role, or store a dropper in an option value. The rule inspects the option name
and value only; it never prints the full value.
"""

from __future__ import annotations

from typing import Any

from vindex.models import RuleMatch

URL_OPTIONS = {"siteurl", "home"}
SERIALIZED_OPTIONS = {"active_plugins", "template", "stylesheet", "mu_plugins"}
SUSPICIOUS_TOKENS = (
    "base64_decode(",
    "eval($_",
    "eval(function",
    "shell_exec(",
    "system($_",
    "gzinflate(",
    "wso",
    "c99shell",
    "r57shell",
    "b374k",
    "backdoor",
)
SUSPICIOUS_FILENAMES = (".php", "shell", "uploader", "filemanager", "wso")


def _preview(value: str, limit: int = 80) -> str:
    text = value if len(value) <= limit else value[:limit] + "…"
    return text.replace("\n", " ").strip()


def _is_web_url(value: str) -> bool:
    lowered = value.strip().lower()
    return lowered.startswith(("http://", "https://"))


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return a match when a wp_options row is a known compromise pattern."""

    name = str(row.get("option_name") or "").strip().lower()
    raw = row.get("option_value")
    if not name or not isinstance(raw, str) or not raw:
        return None

    value = raw[:200_000]
    lowered = value.lower()
    findings: list[str] = []
    severity = "MEDIUM"

    if name in URL_OPTIONS and not _is_web_url(value):
        findings.append(f"{name} does not point to an http(s) URL")
        severity = "CRITICAL"
    if name in URL_OPTIONS and any(
        token in lowered for token in ("<script", "javascript:", "onerror=")
    ):
        findings.append(f"{name} contains script code")
        severity = "CRITICAL"

    if name == "default_role" and value.strip().lower() == "administrator":
        findings.append("default_role is administrator (self-registration escalates)")
        severity = "HIGH"

    for token in SUSPICIOUS_TOKENS:
        if token in lowered:
            findings.append(f"{name} contains web shell marker {token!r}")
            severity = "CRITICAL"
            break

    if name in SERIALIZED_OPTIONS:
        for filename in SUSPICIOUS_FILENAMES:
            if filename in lowered:
                findings.append(f"{name} references suspicious file {filename!r}")
                severity = "CRITICAL" if ".php" in filename else "HIGH"
                break

    if not findings:
        return None

    return RuleMatch(
        rule_id="python:wordpress:wp_dangerous_options",
        rule_type="PYTHON",
        rule_name="Dangerous WordPress option",
        severity=severity,
        tags=["attack.persistence", "attack.t1505.003", "wordpress"],
        meta={"source": "wp_dangerous_options.py"},
        matched_data={
            "option_name": name,
            "findings": findings,
            "preview": _preview(value),
        },
        row_pk=row.get("option_id"),
    )

"""Anomalous account detection for any CMS user table.

Works on rows that carry an e-mail and a login column (Joomla ``users``,
WordPress ``users``, Drupal, Moodle and similar). Three generic signals:

* the e-mail domain is a disposable or personal mailbox provider
* the login is a generic or known-malicious name (``admin``, ``root``, ``test``
  with optional digits), or a generic display name

Cross-table signals (group membership, blocked status, last login relative to
other accounts) are evaluated by the scenario hunts, not here.
"""

from __future__ import annotations

import re
from typing import Any

from vindex.models import RuleMatch

EMAIL_KEYS = ("email", "user_email", "mail")
LOGIN_KEYS = ("username", "user_login", "login", "uname")
NAME_KEYS = ("name", "display_name", "user_nicename", "firstname")

DISPOSABLE = re.compile(
    r"(?:mailinator|yopmail|guerrillamail|tempmail|temp-mail|10minutemail|trashmail|"
    r"sharklasers|getnada|maildrop)\.",
    re.IGNORECASE,
)
PERSONAL = re.compile(
    r"(?:gmail|yahoo|hotmail|outlook|live|icloud|protonmail|proton|yandex|mail\.ru|"
    r"tutanota|gmx|aol|libero|virgilio)\.(?:[a-z]{2,3})$",
    re.IGNORECASE,
)
SUSPICIOUS_LOGIN = re.compile(
    r"^(?:admin|administrator|root|test|tester|support|backdoor|sysadmin|webmaster|"
    r"wpadmin|hacker|kali|demo|guest|superuser|super[._-]?user|helpdesk|service|"
    r"default|cms|master|joomla|wordpress|moodle|drupal|user)[._-]?\d*$",
    re.IGNORECASE,
)
# Letters followed by two or more digits: typical of auto-generated accounts.
GENERATED_LOGIN = re.compile(r"^[a-z]{4,12}\d{2,}$", re.IGNORECASE)
GENERIC_DISPLAY = re.compile(
    r"^(?:super\s*user|administrator|amministratore|admin|root|webmaster|redazione)$",
    re.IGNORECASE,
)
# Invisible and direction-changing characters used to make a login look like a
# legitimate one while comparing differently.
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_CYRILLIC = set("абвгдеёжзийклмнопрстуфхцчшщъыьэюя")
_GREEK = set("αβγδεζηθικλμνξοπρστυφχψω")
# Cyrillic/Greek letters that render exactly like Latin ones.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "ӏ": "l", "һ": "h", "ԛ": "q",
        "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
        "τ": "t", "υ": "u", "χ": "x",
    }
)
_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _first(row: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _findings(row: dict[str, Any]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    email = _first(row, EMAIL_KEYS)
    login = _first(row, LOGIN_KEYS)
    display = _first(row, NAME_KEYS)

    if email and "@" in email:
        domain = email.rsplit("@", 1)[1].lower()
        if DISPOSABLE.search(domain):
            found.append({"kind": "disposable_mailbox", "severity": "HIGH", "value": domain})
        elif PERSONAL.search(domain):
            # Journalists and external contributors legitimately use personal
            # mailboxes: informational unless combined with another signal.
            found.append({
                "kind": "personal_mailbox_on_account",
                "severity": "LOW",
                "value": domain,
            })

    # A login that only looks like an admin name is an impersonation attempt.
    for value in (login, display):
        if not value:
            continue
        if INVISIBLE.search(value):
            found.append({
                "kind": "invisible_characters_in_name",
                "severity": "HIGH",
                "value": value,
            })
        scripts = set()
        if any(ch in _CYRILLIC for ch in value.lower()):
            scripts.add("cyrillic")
        if any(ch in _GREEK for ch in value.lower()):
            scripts.add("greek")
        if any(ch.isascii() and ch.isalpha() for ch in value):
            scripts.add("latin")
        if len(scripts) > 1:
            folded = value.lower().translate(_CONFUSABLES)
            kind = (
                "confusable_admin_name"
                if SUSPICIOUS_LOGIN.match(folded.strip())
                else "mixed_script_name"
            )
            found.append({"kind": kind, "severity": "HIGH", "value": value})

    if login:
        if SUSPICIOUS_LOGIN.match(login):
            found.append({"kind": "known_malicious_login", "severity": "HIGH", "value": login})
        elif GENERATED_LOGIN.match(login):
            found.append({"kind": "generated_looking_login", "severity": "LOW", "value": login})

    if display and GENERIC_DISPLAY.match(display):
        found.append({"kind": "generic_display_name", "severity": "MEDIUM", "value": display})

    return found


def rule(row: dict[str, Any]) -> RuleMatch | None:
    """Return a match when the account shows one or more anomaly signals."""

    findings = _findings(row)
    if not findings:
        return None
    severity = max((f["severity"] for f in findings), key=lambda s: _RANK[s])
    # Low-only signals (personal mailbox, generated login) describe legitimate
    # accounts; do not surface them as standalone anomalous findings. They are
    # still recorded as context when paired with a higher-severity signal.
    if severity == "LOW":
        return None
    return RuleMatch(
        rule_id="python:db:account_anomalies",
        rule_type="PYTHON",
        rule_name="Anomalous user account",
        severity=severity,
        tags=["attack.persistence", "attack.t1136.001", "account"],
        meta={"source": "account_anomalies.py"},
        matched_data={
            "login": _first(row, LOGIN_KEYS),
            "email": _first(row, EMAIL_KEYS),
            "findings": findings,
        },
        row_pk=row.get("id") or row.get("ID") or row.get("uid"),
    )

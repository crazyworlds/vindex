"""Log line parsing for the log scanner.

The parsers turn one line into a flat mapping. Sigma keyword rules work on any
value, while field rules use the canonical names below plus common aliases used
by SigmaHQ web rules (``c-ip``, ``cs-method``, ``cs-uri-stem``, ...).
"""

from __future__ import annotations

import json
import re
from typing import Any

_APACHE = re.compile(
    r'^(?P<remote_addr>\S+) (?P<ident>\S+) (?P<remote_user>\S+) '
    r'\[(?P<time_local>[^\]]+)\] "(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) (?P<body_bytes_sent>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)
_SYSLOG = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)
_KV = re.compile(r"""(?P<key>[A-Za-z_][\w.-]*)=("(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<bare>\S+))""")

_ALIASES: dict[str, tuple[str, ...]] = {
    "remote_addr": ("src_ip", "c-ip", "client_ip", "ClientIP", "ip"),
    "method": ("cs-method", "http_method", "request_method"),
    "path": ("uri", "cs-uri-stem", "request_uri", "url", "request_url"),
    "status": ("sc-status", "status_code", "response_status"),
    "user_agent": (
        "http_user_agent",
        "cs-user-agent",
        "cs(User-Agent)",
        "c-useragent",
        "useragent",
    ),
    "referer": ("cs-referer", "referrer", "http_referer"),
    "body_bytes_sent": ("bytes", "sc-bytes", "size"),
}


def _match_apache(line: str) -> tuple[re.Match[str] | None, str | None]:
    """Match a combined/access line, tolerating a leading virtual host.

    Apache virtual-host logs prefix the client address with the vhost name
    (``example.com 1.2.3.4 - - [...]``), which the plain pattern rejects. Try
    the line as-is first, then drop the first token; the dropped token is
    returned so it can be exposed as ``vhost``.
    """

    match = _APACHE.match(line)
    if match is not None:
        return match, None
    if " " in line:
        first, rest = line.split(" ", 1)
        if first and not first.startswith("["):
            match = _APACHE.match(rest)
            if match is not None:
                return match, first
    return None, None


def detect_format(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("{"):
        return "json"
    if _match_apache(line)[0] is not None:
        return "apache"
    if _SYSLOG.match(line):
        return "syslog"
    if len(_KV.findall(line)) >= 2:
        return "kv"
    return "raw"


def parse_line(line: str, fmt: str = "auto") -> tuple[dict[str, Any], str]:
    """Parse one log line and return ``(fields, detected_format)``."""

    if fmt == "auto":
        stripped = line.lstrip()
        if stripped.startswith("{"):
            selected = "json"
            fields = _parse_json(line)
        else:
            match, vhost = _match_apache(line)
            if match is not None:
                selected = "apache"
                fields = _fields_from_apache_match(match, vhost)
            else:
                syslog_match = _SYSLOG.match(line)
                if syslog_match is not None:
                    selected = "syslog"
                    fields = {
                        key: value
                        for key, value in syslog_match.groupdict().items()
                        if value is not None
                    }
                else:
                    kv_fields = _parse_kv(line)
                    if len(kv_fields) >= 2:
                        selected = "kv"
                        fields = kv_fields
                    else:
                        selected = "raw"
                        fields = {}
    else:
        selected = fmt.lower()
        if selected in ("apache", "nginx"):
            fields = _parse_apache(line)
        elif selected == "json":
            fields = _parse_json(line)
        elif selected == "syslog":
            fields = _parse_syslog(line)
        elif selected == "kv":
            fields = _parse_kv(line)
        elif selected == "raw":
            fields = {}
        else:
            raise ValueError(f"Unknown log format: {fmt}")

    # Keyword rules should always see the original line.
    fields.setdefault("message", line)
    fields.setdefault("line", line)
    _add_aliases(fields)
    return fields, selected


def _fields_from_apache_match(match: re.Match[str], vhost: str | None) -> dict[str, Any]:
    fields: dict[str, Any] = {
        key: value for key, value in match.groupdict().items() if value is not None
    }
    if vhost:
        fields["vhost"] = vhost
    request = fields.pop("request", "")
    parts = request.split()
    if len(parts) >= 3:
        fields["method"] = parts[0]
        fields["path"] = parts[1]
        fields["protocol"] = parts[2]
    elif parts:
        fields["path"] = parts[0]
    if "status" in fields:
        try:
            fields["status"] = int(fields["status"])
        except ValueError:
            pass
    return fields


def _parse_apache(line: str) -> dict[str, Any]:
    match, vhost = _match_apache(line)
    if match is None:
        return {}
    return _fields_from_apache_match(match, vhost)


def _parse_json(line: str) -> dict[str, Any]:
    try:
        data = json.loads(line)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {"data": data}
    fields: dict[str, Any] = {}
    for key, value in data.items():
        fields[str(key)] = json.dumps(value, ensure_ascii=False) if isinstance(
            value, (dict, list)
        ) else value
    return fields


def _parse_syslog(line: str) -> dict[str, Any]:
    match = _SYSLOG.match(line)
    if match is None:
        return {}
    return {
        key: value for key, value in match.groupdict().items() if value is not None
    }


def _parse_kv(line: str) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for match in _KV.finditer(line):
        value = match.group("dq") or match.group("sq") or match.group("bare") or ""
        fields[match.group("key")] = value
    return fields


def _add_aliases(fields: dict[str, Any]) -> None:
    for canonical, aliases in _ALIASES.items():
        value = fields.get(canonical)
        if value is None:
            for alias in aliases:
                if alias in fields:
                    value = fields[alias]
                    break
        if value is None:
            continue
        fields.setdefault(canonical, value)
        for alias in aliases:
            fields.setdefault(alias, value)

"""On-demand login extraction from firewall and system logs.

Unlike the Sigma/IOC scanners this module does not apply detection rules: it
recognizes authentication events directly from the parsed log fields (FortiGate,
Check Point, Cisco ASA, pfSense/OPNsense, Palo Alto, OpenVPN, Linux syslog/auth
logs, generic JSON/CSV/KV exports and Windows EVTX logon events) and normalizes
them to a single :class:`LoginEvent` shape.

The extraction is intentionally deterministic and rule-independent: every login
success/failure/logout is reported with its account, source address, host,
service and evidence locator, so an analyst can review who logged in where
without maintaining a rule set.
"""

from __future__ import annotations

import csv
import gzip
import ipaddress
import re
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.config import LogsConfig
from vindex.core.logparse import (
    csv_row_fields,
    parse_event_time,
    parse_line,
    prepare_csv_headers,
)
from vindex.core.paths import expand_paths
from vindex.core.timewindow import in_window

KINDS = ("admin", "vpn", "system")
STATUSES = ("success", "failure", "logout")

# Formats handled directly by ``parse_line`` plus ``csv`` (read row by row) and
# ``auto`` (line-by-line detection).
LOG_FORMATS = {
    "auto",
    "apache",
    "nginx",
    "combined",
    "json",
    "syslog",
    "kv",
    "raw",
    "csv",
    "audit",
    "mail",
    "firewall",
    "dhcp",
    "dns",
    "web_error",
    "nginx_error",
    "samba",
    "postgres",
    "mysql",
    "clamav",
    "pylog",
    "dpkg",
    "dnsmasq",
    "haproxy",
    "openvpn",
    "squid",
    "cups_access",
    "cups_error",
    "apt",
    "app",
    "vpcflow",
    "aws_alb",
    "xorg",
    "alternatives",
    "cisco_asa",
    "pfsense",
    "paloalto",
}

# Output formats that never carry authentication events (web/DNS/DHCP/mail
# traffic). They are excluded from the generic message fallback to avoid
# matching URLs such as ``/login`` or words in mail bodies.
_NON_AUTH_FORMATS = frozenset(
    {
        "apache",
        "nginx",
        "web_error",
        "nginx_error",
        "mail",
        "dhcp",
        "dns",
        "dnsmasq",
        "haproxy",
        "squid",
        "cups_access",
        "cups_error",
        "apt",
        "dpkg",
        "vpcflow",
        "aws_alb",
        "xorg",
        "alternatives",
        "clamav",
        "pylog",
        "samba",
    }
)

_FIREWALL_FORMATS = frozenset({"firewall", "cisco_asa", "pfsense", "paloalto"})
_SYSTEM_PROGRAMS = (
    "sshd",
    "dropbear",
    "login",
    "su",
    "sudo",
    "pam",
    "systemd-logind",
    "gdm",
    "lightdm",
    "sddm",
)

_MESSAGE_LIMIT = 2000
_FIELD_SEPARATORS = re.compile(r"[\s,]+")

# --- generic helpers --------------------------------------------------------

_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_RE = re.compile(
    r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])"
)
_PORT_RE = re.compile(r"^\d{1,5}$")
_PORT_SERVICES = {
    "22": "ssh",
    "23": "telnet",
    "80": "http",
    "443": "https",
    "3389": "rdp",
    "1194": "openvpn",
    "500": "ike",
    "4500": "ipsec-nat-t",
    "1812": "radius",
    "1813": "radius-acct",
}

_NULL_VALUES = {"", "-", "--", "n/a", "na", "none", "null", "unknown", "(null)"}


def _clean(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().strip("\x00")
    if text.lower() in _NULL_VALUES:
        return ""
    return text


def _lower_fields(fields: dict[str, Any] | None) -> dict[str, Any]:
    return {
        str(key).lower(): value
        for key, value in (fields or {}).items()
        if value is not None and str(value).strip() != ""
    }


def _first(lower: dict[str, Any], *names: str) -> str:
    for name in names:
        if name in lower:
            value = _clean(lower[name])
            if value:
                return value
    return ""


def _first_ci(lower: dict[str, Any], *fragments: str) -> str:
    """First non-empty value whose lowercase key contains one of the fragments."""

    for key, value in lower.items():
        if any(fragment in key for fragment in fragments):
            text = _clean(value)
            if text:
                return text
    return ""


def _parse_ip(value: Any) -> str:
    text = _clean(value)
    if not text:
        return ""
    text = text.strip("[]\"'")
    # Handle Cisco-style ``iface:ip/port`` and ``ip:port`` / ``ip/port``.
    text = text.strip()
    if text.lower().startswith(("af_inet:", "af_inet6:")):
        text = text.split(":", 1)[1]
    text = text.strip("[]")
    if "/" in text:
        candidate, tail = text.rsplit("/", 1)
        if tail.isdigit() or "/" not in candidate:
            text = candidate
    if "%" in text:
        text = text.split("%", 1)[0]
    if ":" in text and text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if _PORT_RE.match(port):
            text = host
    try:
        ipaddress.ip_address(text)
    except ValueError:
        # Maybe ``iface:1.2.3.4``.
        if ":" in text:
            tail = text.rsplit(":", 1)[1]
            try:
                ipaddress.ip_address(tail)
                return str(ipaddress.ip_address(tail))
            except ValueError:
                pass
        return ""
    return str(ipaddress.ip_address(text))


def _is_ip(value: str) -> bool:
    return bool(_parse_ip(value))


def _find_ip(text: str) -> str:
    for pattern in (_IPV4_RE, _IPV6_RE):
        for match in pattern.finditer(text or ""):
            parsed = _parse_ip(match.group(0))
            if parsed:
                return parsed
    return ""


def _find_ips(text: str) -> list[str]:
    found: list[str] = []
    for match in _IPV4_RE.finditer(text or ""):
        parsed = _parse_ip(match.group(0))
        if parsed and parsed not in found:
            found.append(parsed)
    return found


def _find_port(text: str) -> str:
    match = re.search(r"\bport\s+(\d{1,5})\b", text or "", re.IGNORECASE)
    if match:
        return match.group(1)
    match = re.search(r":(\d{1,5})(?:[\]\s,]|$)", text or "")
    if match and _PORT_RE.match(match.group(1)):
        return match.group(1)
    return ""


def _extract_ip_from_fields(
    lower: dict[str, Any], *, prefer: tuple[str, ...] = ()
) -> str:
    names = list(prefer) + [
        "src_ip",
        "srcip",
        "source_ip",
        "sourceip",
        "source_ip_address",
        "client_ip",
        "clientip",
        "remip",
        "remote_ip",
        "remotegw",
        "remote_addr",
        "ipaddress",
        "ip_address",
        "sourceaddress",
        "saddr",
        "srcaddr",
        "issrc",
        "orig",
        "src",
        "source",
        "hostip",
        "tunnelip",
        "host",
        "ip",
    ]
    for name in names:
        if name in lower:
            parsed = _parse_ip(lower.get(name))
            if parsed:
                return parsed
    # Some exports embed ``iface:ip/port`` or `[AF_INET]ip:port` in a generic field.
    for name in ("addr", "address", "remote", "client"):
        if name in lower:
            text = _clean(lower.get(name))
            for match in _IPV4_RE.finditer(text):
                parsed = _parse_ip(match.group(0))
                if parsed:
                    return parsed
    return ""


def _extract_port_from_fields(lower: dict[str, Any]) -> str:
    value = _first(
        lower,
        "src_port",
        "srcport",
        "sport",
        "spt",
        "source_port",
        "sourceport",
        "client_port",
        "ipport",
        "ip_port",
    )
    return value if _PORT_RE.match(value) else ""


def _extract_user_from_fields(lower: dict[str, Any]) -> str:
    names = (
        "user",
        "username",
        "user_name",
        "userid",
        "usr",
        "account",
        "account_name",
        "login",
        "login_name",
        "auth_user",
        "authuser",
        "src_user",
        "dst_user",
        "target_user",
        "targetusername",
        "target_user_name",
        "subjectusername",
        "subject_user_name",
        "common_name",
        "commonname",
        "cn",
        "xauthuser",
        "xauth_user",
        "client_user",
        "remote_user",
        "acct",
        "name",
    )
    for name in names:
        if name in lower:
            value = _clean(lower[name])
            if value and not _is_ip(value):
                return value
    return ""


_USER_TEXT_PATTERNS = (
    re.compile(
        r"\b(?:user(?:\s*name)?|account|login)\s*[=:]\s*['\"]?"
        r"(?P<user>[A-Za-z0-9_.@\\$/().-]+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bfor\s+(?:invalid\s+)?user\s+['\"]?(?P<user>[A-Za-z0-9_.@\\$/().-]+)",
        re.IGNORECASE,
    ),
    re.compile(r"\buser\s+['\"](?P<user>[^'\"]{1,80})['\"]", re.IGNORECASE),
    re.compile(
        r"\bfor\s+['\"]?(?P<user>[A-Za-z0-9_.@\\$/().-]+)['\"]?\s+from\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:by|as)\s+['\"]?(?P<user>[A-Za-z0-9_.@\\$/().-]+)['\"]?",
        re.IGNORECASE,
    ),
    re.compile(
        r"['\"](?P<user>[A-Za-z0-9_.@\\$/().-]+)['\"]\s+"
        r"(?:logged|authenticated|signed)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?P<user>[A-Za-z0-9_.@\\$/().-]+)['\"]?\s+"
        r"(?:logged|signed)\s+(?:in|out)\b",
        re.IGNORECASE,
    ),
)

_USER_JUNK = frozenset(
    {
        "the",
        "a",
        "an",
        "user",
        "users",
        "userlogin",
        "account",
        "login",
        "sshd",
        "sudo",
        "root",
    }
)


def _extract_user_from_text(text: str) -> str:
    for pattern in _USER_TEXT_PATTERNS:
        match = pattern.search(text or "")
        if match is None:
            continue
        user = match.group("user").strip(".,;:)]}\"'")
        if not user or user.lower() in _NULL_VALUES:
            continue
        if user.lower() in _USER_JUNK and len(user) < 5:
            continue
        if _is_ip(user):
            continue
        return user
    return ""


def _extract_port_from_text(text: str) -> str:
    match = re.search(r"\bport\s+(\d{1,5})\b", text or "", re.IGNORECASE)
    if match:
        return match.group(1)
    return ""


def _extract_ip_from_text(text: str) -> str:
    text = text or ""
    patterns = (
        r"\bfrom\s+\[?(?:[AF_INET6?]?\s*)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\]?(?::\d+)?",
        r"\b(?:src(?:ip)?|source|client(?:ip)?|ip|addr(?:ess)?)\s*[=:]\s*"
        r"\[?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\]?",
        r"\bIP\s*<\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            parsed = _parse_ip(match.group("ip"))
            if parsed:
                return parsed
    for match in _IPV4_RE.finditer(text):
        parsed = _parse_ip(match.group(0))
        if parsed:
            return parsed
    return ""


# --- status / kind classification ------------------------------------------

_FAILURE_RE = re.compile(
    r"\b(?:fail(?:ed|ure|s)?|denied|deny|rejected|reject|invalid|"
    r"unauthori[sz]ed|refused|error|timeout|timed\s+out|blocked|"
    r"bad\s+password|wrong\s+password|permission\s+denied|access\s+denied|"
    r"not\s+allowed|unauthenticated)\b",
    re.IGNORECASE,
)
_LOGOUT_RE = re.compile(
    r"\b(?:log\s*out|logout|log\s*off|logoff|logged\s+out|signed\s+out|"
    r"disconnect(?:ed)?|terminated|session\s+(?:closed|ended|terminated)|"
    r"tunnel[-_ ]down|deauth(?:enticated)?|closed)\b",
    re.IGNORECASE,
)
_SUCCESS_RE = re.compile(
    r"\b(?:success(?:ful|fully)?|succeed(?:ed|s)?|accepted|allowed|permitted|"
    r"granted|authenticated|ok|connected|established|tunnel[-_ ]up|"
    r"logged\s+in|signed\s+in|session\s+opened|log\s*in|login|logon)\b",
    re.IGNORECASE,
)


def _status_from_text(text: str) -> str:
    """Classify a status token string; failure/logout win over success."""

    if not text:
        return ""
    if _FAILURE_RE.search(text):
        return "failure"
    if _LOGOUT_RE.search(text):
        return "logout"
    if _SUCCESS_RE.search(text):
        return "success"
    return ""


_VPN_TOKENS = (
    "vpn",
    "sslvpn",
    "ssl vpn",
    "ssl-vpn",
    "ssl-login",
    "ssl login",
    "ipsec",
    "ikev2",
    "openvpn",
    "globalprotect",
    "global protect",
    "anyconnect",
    "webvpn",
    "wireguard",
    "l2tp",
    "pptp",
    "fortissl",
    "xauth",
    "tunnel-up",
    "tunnel-up",
    "tunnel down",
    "tunnel-down",
    "tunnel_up",
    "tunnel_down",
    "remote-access",
    "remote access",
)

_ADMIN_TOKENS = (
    "admin",
    "administrator",
    "webconfigurator",
    "web configurator",
    "webconfig",
    "web ui",
    "webui",
    "management gui",
    "management web",
    "smartconsole",
    "sysadmin",
    "asdm",
    "config mode",
    "console login",
    "firewall admin",
)


def _classify_kind(fmt: str, lower: dict[str, Any], text: str) -> str:
    context = " ".join(
        [
            text or "",
            _clean(lower.get("program")),
            _clean(lower.get("service")),
            _clean(lower.get("product")),
            _clean(lower.get("subtype")),
            _clean(lower.get("type")),
            _clean(lower.get("action")),
            _clean(lower.get("logdesc")),
        ]
    ).lower()
    if fmt == "openvpn":
        return "vpn"
    if any(token in context for token in _VPN_TOKENS):
        return "vpn"
    if any(token in context for token in _ADMIN_TOKENS):
        return "admin"
    if fmt in _FIREWALL_FORMATS or "devname" in lower or "logid" in lower:
        return "admin"
    if _clean(lower.get("subtype")) == "system" and _clean(lower.get("action")).lower() in (
        "login",
        "logout",
        "log in",
        "log out",
    ):
        return "admin"
    return "system"


# --- product / host / service helpers --------------------------------------

_FIREWALL_HINTS = (
    ("fortigate", "fortigate"),
    ("fortios", "fortigate"),
    ("check point", "checkpoint"),
    ("checkpoint", "checkpoint"),
    ("fw-1", "checkpoint"),
    ("firewall-1", "checkpoint"),
    ("sophos", "sophos"),
    ("pfsense", "pfsense"),
    ("opnsense", "pfsense"),
    ("globalprotect", "paloalto"),
    ("palo alto", "paloalto"),
    ("pan-os", "paloalto"),
    ("cisco", "cisco_asa"),
    ("openvpn", "openvpn"),
)


def _detect_product(fmt: str, lower: dict[str, Any], text: str) -> str:
    vendor = _first(lower, "firewall_vendor", "vendor").lower()
    if vendor:
        return vendor
    product = _first(lower, "product", "device_product", "device_product_name").lower()
    if product:
        for needle, name in _FIREWALL_HINTS:
            if needle in product:
                return name
        return product[:40]
    if fmt == "cisco_asa":
        platform = _first(lower, "platform").lower()
        if platform in ("asa", "ftd", "pix"):
            return f"cisco_{platform}"
        return platform or "cisco_asa"
    if fmt == "pfsense":
        return "pfsense"
    if fmt == "paloalto":
        return "paloalto"
    if fmt == "openvpn":
        return "openvpn"
    if fmt == "evtx":
        return "windows"
    haystack = " ".join(
        [
            text or "",
            _first(lower, "devname", "device_name", "logid", "log_id"),
            _first(lower, "program"),
        ]
    ).lower()
    for needle, name in _FIREWALL_HINTS:
        if needle in haystack:
            return name
    if "devname" in lower or "logid" in lower or "forti" in haystack:
        return "fortigate"
    if fmt == "firewall":
        return "firewall"
    if fmt == "syslog":
        program = _first(lower, "program").split("[", 1)[0].lower()
        return program or "syslog"
    return fmt or "log"


def _host_from_fields(lower: dict[str, Any]) -> str:
    return _first(
        lower,
        "hostname",
        "devname",
        "device_name",
        "host",
        "computer",
        "computer_name",
        "firewall_host",
        "syslog_hostname",
    )


def _service_from_fields(
    lower: dict[str, Any], fmt: str, kind: str, message: str
) -> str:
    explicit = _first(
        lower,
        "tunneltype",
        "tunnel_type",
        "vpn_type",
        "service",
        "app",
        "application",
        "proto",
        "protocol",
        "program",
    )
    if explicit and explicit not in ("0", "-"):
        if explicit.lower().startswith("sshd"):
            return "ssh"
        return explicit[:60]
    port = _first(lower, "dst_port", "dstport", "dport", "dpt", "destination_port")
    if port in _PORT_SERVICES:
        return _PORT_SERVICES[port]
    port = _first(lower, "src_port", "srcport", "sport", "spt")
    if port in _PORT_SERVICES:
        return _PORT_SERVICES[port]
    program = _first(lower, "program").split("[", 1)[0].lower()
    if program:
        if program.startswith("sshd"):
            return "ssh"
        return program[:60]
    if re.search(r"\bssh\b", message or "", re.IGNORECASE):
        return "ssh"
    return kind


def _timestamp_raw(lower: dict[str, Any]) -> str:
    for name in (
        "timestamp",
        "time_local",
        "accept_date",
        "generated_time",
        "receive_time",
        "event_time",
        "systemtime",
    ):
        value = _first(lower, name)
        if value:
            return value
    date = _first(lower, "date")
    time = _first(lower, "time")
    if date and time:
        return f"{date} {time}"
    return ""


def _event_name(*candidates: str) -> str:
    for candidate in candidates:
        text = _clean(candidate)
        if not text:
            continue
        normalized = re.sub(r"[^0-9A-Za-z]+", "_", text.lower()).strip("_")
        if normalized:
            return normalized[:48]
    return "login"


def _build_event(
    *,
    lower: dict[str, Any],
    fmt: str,
    source_file: str,
    line_no: int,
    message: str,
    kind: str,
    status: str,
    user: str = "",
    source_ip: str = "",
    source_port: str = "",
    host: str = "",
    service: str = "",
    method: str = "",
    product: str = "",
    event: str = "",
    timestamp: datetime | None = None,
) -> LoginEvent:
    if timestamp is None:
        timestamp = parse_event_time(lower)
    return LoginEvent(
        timestamp=timestamp,
        timestamp_raw=_timestamp_raw(lower),
        kind=kind,
        status=status,
        user=user[:120],
        source_ip=source_ip,
        source_port=source_port,
        host=host[:120],
        service=service[:80],
        method=method[:60],
        product=product[:60],
        event=event[:64],
        source_file=source_file,
        line=line_no,
        message=(message or "")[:_MESSAGE_LIMIT],
    )


@dataclass(slots=True)
class LoginEvent:
    """One normalized authentication event extracted from a log line/record."""

    timestamp: datetime | None = None
    timestamp_raw: str = ""
    kind: str = "system"  # admin | vpn | system
    status: str = "success"  # success | failure | logout
    user: str = ""
    source_ip: str = ""
    source_port: str = ""
    host: str = ""
    service: str = ""
    method: str = ""
    product: str = ""
    event: str = ""
    source_file: str = ""
    line: int = 0
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": (
                self.timestamp.astimezone(UTC).isoformat() if self.timestamp else ""
            ),
            "timestamp_raw": self.timestamp_raw,
            "kind": self.kind,
            "status": self.status,
            "user": self.user,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "host": self.host,
            "service": self.service,
            "method": self.method,
            "product": self.product,
            "event": self.event,
            "source_file": self.source_file,
            "line": self.line,
            "message": self.message,
        }


# --- vendor/format extractors ----------------------------------------------

_CISCO_LOGIN_RE = re.compile(
    r"Login\s+(?P<verb>permitted|denied)\s+from\s+"
    r"(?:(?P<src_iface>[A-Za-z0-9_.-]+):)?"
    r"(?P<src_ip>[0-9a-fA-F:.]+)/(?P<src_port>\d+)\s+to\s+"
    r"(?:(?P<dst_iface>[A-Za-z0-9_.-]+):)?"
    r"(?P<dst_ip>[0-9a-fA-F:.]+)/(?P<service>\S+)\s+for user\s+"
    r"['\"]?(?P<user>[^'\"\s]+)['\"]?",
    re.IGNORECASE,
)
_CISCO_LOGOUT_RE = re.compile(
    r"User\s+['\"]?(?P<user>[^'\"\s]+)['\"]?\s+logged\s+out", re.IGNORECASE
)
_CISCO_AAA_RE = re.compile(
    r"AAA\s+user\s+authentication\s+(?P<verb>Successful|Rejected|Failed|Denied)\b"
    r".*?\buser\s*=\s*['\"]?(?P<user>[^'\"\s]+)",
    re.IGNORECASE,
)
_CISCO_ANYCONNECT_RE = re.compile(
    r"Group\s*<\s*(?P<group>[^>]+?)\s*>\s*User\s*<\s*(?P<user>[^>]+?)\s*>\s*"
    r"IP\s*<\s*(?P<ip>[^>]+?)\s*>",
    re.IGNORECASE,
)
_CISCO_IPSEC_RE = re.compile(
    r"(?:Group\s*=\s*(?P<group>[^,\s]+),?\s+)?Username\s*=\s*(?P<user>[^,\s]+),?\s+"
    r"IP\s*=\s*(?P<ip>[^,\s]+)",
    re.IGNORECASE,
)


def _extract_cisco(
    lower: dict[str, Any],
    message: str,
    line: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    msg_id = _first(lower, "msg_id", "msgid", "event_id")
    product = _detect_product("cisco_asa", lower, message)
    host = _host_from_fields(lower)
    if not host:
        host = _first(lower, "hostname", "device_name")

    match = _CISCO_LOGIN_RE.search(message)
    if match is not None:
        status = "failure" if match.group("verb").lower() == "denied" else "success"
        return _build_event(
            lower=lower,
            fmt=fmt,
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="admin",
            status=status,
            user=_clean(match.group("user")),
            source_ip=_parse_ip(match.group("src_ip")),
            source_port=_clean(match.group("src_port")),
            host=host,
            service=_clean(match.group("service")),
            product=product,
            event="admin_login" if status == "success" else "admin_login_failed",
        )

    match = _CISCO_ANYCONNECT_RE.search(message)
    if match is not None:
        status = _status_from_text(message) or "success"
        if status not in STATUSES:
            status = "success"
        # A session-established message with a "failed" word elsewhere is a
        # failure; a termination message is a logout.
        return _build_event(
            lower=lower,
            fmt=fmt,
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="vpn",
            status=status,
            user=_clean(match.group("user")),
            source_ip=_parse_ip(match.group("ip")),
            host=host,
            service="anyconnect",
            product=product,
            event="anyconnect_session",
        )

    match = _CISCO_AAA_RE.search(message)
    if match is not None:
        failure = match.group("verb").lower() != "successful"
        context = message.lower()
        adminish = any(
            token in context for token in ("asdm", "admin", "ssh", "console")
        )
        vpnish = any(
            token in context
            for token in (
                "vpn",
                "anyconnect",
                "webvpn",
                "ssl",
                "ike",
                "ipsec",
                "l2tp",
                "pptp",
                "remote",
            )
        )
        kind = "admin" if adminish and not vpnish else "vpn"
        source_ip = _extract_ip_from_fields(lower)
        if not source_ip:
            explicit = re.search(
                r"\b(?:from|IP\s*=)\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
                message,
                re.IGNORECASE,
            )
            if explicit is not None:
                source_ip = _parse_ip(explicit.group("ip"))
        return _build_event(
            lower=lower,
            fmt=fmt,
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind=kind,
            status="failure" if failure else "success",
            user=_clean(match.group("user")),
            source_ip=source_ip,
            source_port=_extract_port_from_fields(lower) or _extract_port_from_text(message),
            host=host,
            service="aaa",
            product=product,
            event="aaa_authentication",
        )

    match = _CISCO_IPSEC_RE.search(message)
    if match is not None and _clean(match.group("user")):
        status = _status_from_text(message) or "success"
        return _build_event(
            lower=lower,
            fmt=fmt,
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="vpn",
            status=status,
            user=_clean(match.group("user")),
            source_ip=_parse_ip(match.group("ip"))
            or _extract_ip_from_fields(lower)
            or _extract_ip_from_text(message),
            host=host,
            service="ipsec",
            product=product,
            event=_event_name("ipsec", status),
        )

    match = _CISCO_LOGOUT_RE.search(message)
    if match is not None:
        context = message.lower()
        kind = "vpn" if any(t in context for t in _VPN_TOKENS) else "admin"
        return _build_event(
            lower=lower,
            fmt=fmt,
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind=kind,
            status="logout",
            user=_clean(match.group("user")),
            source_ip=_extract_ip_from_fields(lower) or _extract_ip_from_text(message),
            source_port=_extract_port_from_fields(lower) or _extract_port_from_text(message),
            host=host,
            service="admin" if kind == "admin" else "vpn",
            product=product,
            event="logout",
        )
    if msg_id in ("605004", "605005", "605006", "113004", "113005"):
        return None
    return None


_OPENVPN_EVENTS = {
    "verify_ok": "success",
    "verify_error": "failure",
    "auth_failed": "failure",
    "tls_auth_error": "failure",
}


def _extract_openvpn(
    lower: dict[str, Any],
    message: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    event = _first(lower, "event").lower()
    status = _OPENVPN_EVENTS.get(event)
    if status is None:
        # Some OpenVPN logs omit the parser event but carry the message text.
        if "VERIFY OK" in message:
            event, status = "verify_ok", "success"
        elif "VERIFY ERROR" in message or "VERIFY failed" in message:
            event, status = "verify_error", "failure"
        elif "AUTH_FAILED" in message or "Auth failed" in message:
            event, status = "auth_failed", "failure"
        elif "TLS Auth Error" in message:
            event, status = "tls_auth_error", "failure"
        else:
            return None
    if status not in STATUSES:
        return None
    if event == "tls_auth_error" and not _extract_user_from_fields(lower):
        # TLS handshake error has no user identity; keep it because it is a
        # failed VPN connection attempt from a source address.
        status = "failure"
    user = _extract_user_from_fields(lower)
    if not user:
        cn = re.search(r"\bCN=(?P<cn>[^\s,]+)", message)
        if cn:
            user = cn.group("cn")
        else:
            cn = re.search(r"\[(?P<cn>[^\]]+)\]\s+Peer Connection Initiated", message)
            if cn:
                user = cn.group("cn")
    if not user:
        user = _extract_user_from_text(message)
    source_ip = _extract_ip_from_fields(lower) or _extract_ip_from_text(message)
    source_port = _extract_port_from_fields(lower) or _extract_port_from_text(message)
    return _build_event(
        lower=lower,
        fmt=fmt,
        source_file=source_file,
        line_no=line_no,
        message=message,
        kind="vpn",
        status=status,
        user=user,
        source_ip=source_ip,
        source_port=source_port,
        host=_host_from_fields(lower),
        service="openvpn",
        method=_first(lower, "auth_method", "method"),
        product="openvpn",
        event=event,
    )


_SSHD_ACCEPTED = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSHD_FAILED = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSHD_INVALID = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S*)\s+from\s+(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSHD_DISCONNECT = re.compile(
    r"^(?:Connection\s+closed\s+by|Disconnected\s+from)"
    r"(?:\s+authenticating\s+user|\s+invalid\s+user|\s+user)?\s*"
    r"(?P<user>\S+)?\s*(?:from\s+)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_LOGIND_NEW = re.compile(
    r"New\s+session\s+\d+\s+of\s+user\s+(?P<user>[^\s.]+)", re.IGNORECASE
)
_LOGIND_LOGOUT = re.compile(
    r"Session\s+\d+\s+logged\s+out.*?(?:user\s+['\"]?(?P<user>[^'\"\s]+)['\"]?)?",
    re.IGNORECASE,
)
_LOGIN_FAILED_PROG = re.compile(
    r"FAILED\s+LOGIN(?:[^:]*?)\s+FOR\s+['\"]?(?P<user>[^'\"\s,]+)['\"]?",
    re.IGNORECASE,
)
_ROOT_LOGIN = re.compile(r"ROOT\s+LOGIN(?:\s+ON\s+(?P<tty>\S+))?", re.IGNORECASE)
_DROPBEAR_OK = re.compile(
    r"(?:Password|Pubkey|Publickey|Keyboard-interactive)\s+auth\s+succeeded\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_DROPBEAR_FAIL = re.compile(
    r"Bad\s+password\s+attempt\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_SU_OK = re.compile(
    r"Successful\s+su\s+for\s+(?P<user>\S+)\s+by\s+(?P<invoker>\S+)",
    re.IGNORECASE,
)
_SU_FAIL = re.compile(
    r"FAILED\s+SU\s+\(to\s+(?P<user>[^)]+)\)\s+FOR\s+(?P<invoker>\S+)",
    re.IGNORECASE,
)

_NOISY_PROGRAMS = (
    "cron",
    "crond",
    "atd",
    "packagekit",
    "snapd",
    "unattended-upgrade",
    "colord",
    "tracker",
    "cups",
    "systemd-resolved",
    "systemd-timesyncd",
    "systemd-udevd",
)
_NOISY_PAM_SERVICES = (
    "cron",
    "atd",
    "packagekit",
    "snapd",
    "unattended-upgrade",
    "systemd",
    "polkit",
)

_WEB_LOGIN_OK = re.compile(
    r"(?:(?:Successful|Success)\s+login\s+(?:for\s+)?(?:user\s+)?"
    r"['\"]?(?P<user1>[^'\"\s]+)['\"]?(?:\s+from:?\s*(?P<ip1>\S+))?)"
    r"|(?:(?:user\s+)?['\"]?(?P<user2>[^'\"\s]+)['\"]?\s+authenticated"
    r"(?:\s+successfully)?(?:\s+(?:from:?\s*)(?P<ip2>\S+))?)",
    re.IGNORECASE,
)
_WEB_LOGIN_FAIL = re.compile(
    r"(?:(?:Authentication|Login)\s+(?:failed|failure|denied|rejected)|"
    r"Failed\s+login|Login\s+failed)"
    r"[^.]{0,120}?(?:user\s+)?['\"]?(?P<user>[^'\"\s:]+)['\"]?"
    r"(?:.{0,80}?\bfrom\s*:?\s*(?P<ip>\S+))?",
    re.IGNORECASE,
)


def _is_ignored_syslog(lower: dict[str, Any]) -> bool:
    auth_event = _first(lower, "auth_event").lower()
    if auth_event in ("sudo_command", "cron_command"):
        return True
    program = _first(lower, "program").split("[", 1)[0].lower()
    if any(program.startswith(name) for name in _NOISY_PROGRAMS):
        return True
    pam = _first(lower, "pam_service").lower().split(":", 1)[0]
    if pam in _NOISY_PAM_SERVICES:
        return True
    return False


def _extract_syslog(
    lower: dict[str, Any],
    message: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    program = _first(lower, "program")
    program_l = program.split("[", 1)[0].lower()
    pam_service = _first(lower, "pam_service")
    service = program_l or pam_service.split(":", 1)[0].lower()
    if service.startswith("sshd"):
        service = "ssh"
    if service.startswith("openvpn"):
        service = "openvpn"
    user = _extract_user_from_fields(lower)
    source_ip = _extract_ip_from_fields(lower)
    source_port = _extract_port_from_fields(lower)
    method = _first(lower, "auth_method", "method")
    host = _host_from_fields(lower)
    product = _detect_product("syslog", lower, message)

    auth_event = _first(lower, "auth_event").lower()
    if auth_event:
        if auth_event in ("accepted", "failed", "invalid_user", "auth_failure"):
            status = "success" if auth_event == "accepted" else "failure"
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status=status,
                user=user or _extract_user_from_text(message),
                source_ip=source_ip or _extract_ip_from_text(message),
                source_port=source_port or _extract_port_from_text(message),
                host=host,
                service=service or "auth",
                method=method,
                product=product,
                event=auth_event,
            )
        if auth_event in ("session_opened", "session_closed", "disconnected"):
            status = {
                "session_opened": "success",
                "session_closed": "logout",
                "disconnected": "logout",
            }[auth_event]
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status=status,
                user=user or _extract_user_from_text(message),
                source_ip=source_ip or _extract_ip_from_text(message),
                source_port=source_port or _extract_port_from_text(message),
                host=host,
                service=service or "pam",
                method=method,
                product=product,
                event=auth_event,
            )

    # Raw sshd messages (JSON/KV/syslog exports may carry the text only).
    for pattern, status, event in (
        (_SSHD_ACCEPTED, "success", "accepted"),
        (_SSHD_FAILED, "failure", "failed"),
        (_SSHD_INVALID, "failure", "invalid_user"),
    ):
        match = pattern.match(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status=status,
                user=_clean(match.groupdict().get("user")),
                source_ip=_parse_ip(match.groupdict().get("ip")),
                source_port=_clean(match.groupdict().get("port")),
                host=host,
                service="ssh",
                method=_clean(match.groupdict().get("method")),
                product=product,
                event=event,
            )
    match = _SSHD_DISCONNECT.match(message)
    if match is not None:
        return _build_event(
            lower=lower,
            fmt=fmt,
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="logout",
            user=_clean(match.group("user")),
            source_ip=_parse_ip(match.group("ip")),
            source_port=_clean(match.group("port")),
            host=host,
            service="ssh",
            product=product,
            event="disconnected",
        )

    if program_l.startswith("systemd-logind"):
        match = _LOGIND_NEW.search(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="success",
                user=_clean(match.group("user")),
                host=host,
                service="logind",
                product=product,
                event="new_session",
            )
        match = _LOGIND_LOGOUT.search(message)
        if match is not None and _clean(match.groupdict().get("user")):
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="logout",
                user=_clean(match.groupdict().get("user")),
                host=host,
                service="logind",
                product=product,
                event="session_logged_out",
            )

    if program_l.startswith(("login", "shadow", "util-linux")):
        match = _LOGIN_FAILED_PROG.search(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="failure",
                user=_clean(match.group("user")),
                source_ip=source_ip or _extract_ip_from_text(message),
                host=host,
                service="login",
                product=product,
                event="failed_login",
            )
        if _ROOT_LOGIN.search(message):
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="admin",
                status="success",
                user="root",
                host=host,
                service="login",
                product=product,
                event="root_login",
            )

    if program_l.startswith("dropbear") or "auth succeeded for" in message.lower():
        match = _DROPBEAR_OK.search(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="success",
                user=_clean(match.group("user")),
                source_ip=_parse_ip(match.group("ip")),
                host=host,
                service="ssh",
                product=product,
                event="accepted",
            )
        match = _DROPBEAR_FAIL.search(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="failure",
                user=_clean(match.group("user")),
                source_ip=_parse_ip(match.group("ip")),
                host=host,
                service="ssh",
                product=product,
                event="failed",
            )

    if program_l.startswith("su") or "successful su for" in message.lower():
        match = _SU_OK.search(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="success",
                user=_clean(match.group("user")),
                host=host,
                service="su",
                product=product,
                event="su_success",
            )
        match = _SU_FAIL.search(message)
        if match is not None:
            return _build_event(
                lower=lower,
                fmt=fmt,
                source_file=source_file,
                line_no=line_no,
                message=message,
                kind="system",
                status="failure",
                user=_clean(match.group("user")),
                host=host,
                service="su",
                product=product,
                event="su_failed",
            )
    return None


_FORTIGATE_ADMIN_STATUS = {
    "0100032001": "success",
    "0100032002": "failure",
    "0100032003": "logout",
}
_LOGIN_ACTIONS = {
    "login",
    "log in",
    "logon",
    "signin",
    "sign in",
    "sign-in",
    "auth",
    "authenticate",
    "authentication",
    "log_in",
}
_ADMIN_SYSTEM_ACTIONS = _LOGIN_ACTIONS | {
    "logout",
    "log out",
    "logoff",
    "signout",
    "sign out",
    "log_out",
}


def _extract_structured(
    lower: dict[str, Any],
    message: str,
    line: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    action = _first(lower, "action", "act", "event_action", "log_action").lower()
    status_raw = _first(
        lower, "status", "result", "outcome", "res", "state"
    ).lower()
    subtype = _first(lower, "subtype", "log_subtype", "event_subtype").lower()
    log_type = _first(lower, "type", "log_type", "event_type", "eventtype").lower()
    logid = _first(lower, "logid", "log_id")
    eventid = _first(lower, "eventid", "event_id").lower()
    logdesc = _first(
        lower, "logdesc", "log_desc", "description", "desc", "msg", "event"
    ).lower()
    tunneltype = _first(
        lower, "tunneltype", "tunnel_type", "vpn_type", "protocol_type"
    ).lower()
    product_raw = _first(lower, "product", "vendor", "device_product").lower()
    service_raw = _first(lower, "service", "app", "application", "proto", "protocol")

    fortigate_admin = logid in _FORTIGATE_ADMIN_STATUS
    admin_product = any(
        token in product_raw for token in ("firewall", "fw-1", "smartconsole")
    )
    vpn_context = (
        subtype == "vpn"
        or "vpn" in log_type
        or tunneltype in ("ssl", "ipsec", "ssl-tunnel", "ipsec-tunnel")
        or bool(tunneltype and "vpn" in tunneltype)
        or logid.startswith("0101039")
        or any(
            token
            in " ".join(
                [
                    subtype,
                    log_type,
                    action,
                    logdesc,
                    eventid,
                    product_raw,
                    tunneltype,
                    service_raw,
                ]
            )
            for token in _VPN_TOKENS
        )
    )
    if (
        admin_product
        and not tunneltype
        and subtype != "vpn"
        and "tunnel" not in action
        and "ssl-login" not in action
        and "vpn" not in action
    ):
        vpn_context = False

    login_source = " ".join([action, eventid, logdesc])
    has_login_word = bool(_LOGIN_WORD_RE.search(login_source))
    loginish = (
        fortigate_admin
        or vpn_context
        or has_login_word
        or action in _LOGIN_ACTIONS
        or logid.startswith("0100032")
    )
    if not loginish:
        return None

    if fortigate_admin:
        status = _FORTIGATE_ADMIN_STATUS[logid]
    else:
        status = _status_from_text(status_raw) or _status_from_text(login_source)
        if not status and action in _LOGIN_ACTIONS:
            status = "success"
        if not status and action in ("tunnel-up", "tunnel_up", "connect", "connected"):
            status = "success"
        if not status:
            return None

    if vpn_context:
        kind = "vpn"
    elif fortigate_admin:
        kind = "admin"
    elif any(token in f"{product_raw} {action} {logdesc}" for token in _ADMIN_TOKENS):
        kind = "admin"
    elif subtype == "system" and has_login_word:
        kind = "admin"
    elif fmt in _FIREWALL_FORMATS or "devname" in lower or "logid" in lower:
        kind = "admin"
    elif admin_product:
        kind = "admin"
    else:
        kind = _classify_kind(fmt, lower, message)

    if kind == "vpn":
        prefer = (
            "remip",
            "remotegw",
            "client_ip",
            "clientip",
            "remote_ip",
            "remote_addr",
            "src_ip",
            "srcip",
        )
        source_ip = _extract_ip_from_fields(lower, prefer=prefer) or _extract_ip_from_text(
            message
        )
        service = tunneltype or _service_from_fields(lower, fmt, kind, message)
        if service in ("vpn", "ssl", "tunnel"):
            service = f"vpn-{service}" if service != "vpn" else "vpn"
    else:
        source_ip = _extract_ip_from_fields(lower) or _extract_ip_from_text(message)
        service = _service_from_fields(lower, fmt, kind, message)

    user = _extract_user_from_fields(lower) or _extract_user_from_text(message)
    source_port = _extract_port_from_fields(lower) or _extract_port_from_text(message)
    event = _event_name(action, eventid, logid, logdesc, status)
    return _build_event(
        lower=lower,
        fmt=fmt,
        source_file=source_file,
        line_no=line_no,
        message=message,
        kind=kind,
        status=status,
        user=user,
        source_ip=source_ip,
        source_port=source_port,
        host=_host_from_fields(lower),
        service=service,
        method=_first(lower, "method", "authmethod", "auth_method", "xauthmethod"),
        product=_detect_product(fmt, lower, message),
        event=event,
    )


_LOGIN_WORD_RE = re.compile(
    r"\b(?:log\s?in|log\s?on|log\s?out|log\s?off|login|logon|logout|logoff|"
    r"sign\s?in|sign\s?on|signin|signon|authenticat\w*|auth|"
    r"session\s+(?:open\w*|clos\w*|start\w*|end\w*)|"
    r"tunnel[-_ ]?(?:up|down))\b",
    re.IGNORECASE,
)


def _extract_audit(
    lower: dict[str, Any],
    message: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    audit_type = (_first(lower, "audit_type", "type") or "").upper()
    op_match = re.search(r"\bop=(login|logout|auth)\b", message, re.IGNORECASE)
    op = op_match.group(1).lower() if op_match else ""
    if audit_type not in ("USER_LOGIN", "USER_AUTH", "USER_START", "USER_END") and not op:
        return None
    res_match = re.search(r"\bres=(\S+)", message, re.IGNORECASE)
    res = (res_match.group(1) if res_match else _first(lower, "res", "result")).lower()
    status = (
        "failure"
        if res.startswith(("fail", "no", "0", "denied", "error"))
        else ("logout" if op == "logout" or audit_type == "USER_END" else "success")
    )
    acct_match = re.search(r"\bacct=[\"']?([^\"'\s]+)", message, re.IGNORECASE)
    addr_match = re.search(r"\baddr=([^\s\"']+)", message, re.IGNORECASE)
    exe_match = re.search(r"\bexe=[\"']([^\"']+)[\"']", message, re.IGNORECASE)
    user = (
        _clean(acct_match.group(1)) if acct_match else ""
    ) or _extract_user_from_fields(lower) or _extract_user_from_text(message)
    src_ip = (
        _parse_ip(addr_match.group(1)) if addr_match else ""
    ) or _extract_ip_from_fields(lower) or _extract_ip_from_text(message)
    exe = _clean(exe_match.group(1)) if exe_match else _first(lower, "exe")
    service = Path(exe).name if exe else "audit"
    if service.startswith("sshd"):
        service = "ssh"
    return _build_event(
        lower=lower,
        fmt=fmt,
        source_file=source_file,
        line_no=line_no,
        message=message,
        kind="system",
        status=status,
        user=user,
        source_ip=src_ip,
        host=_host_from_fields(lower),
        service=service,
        product=_detect_product(fmt, lower, message),
        event=_event_name(audit_type.lower(), op, status),
    )


def _extract_evtx(
    lower: dict[str, Any],
    message: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    event_id = _first(lower, "eventid", "event_id")
    if not event_id:
        return None
    channel = _first(lower, "channel")
    computer = _first(lower, "computer", "computer_name", "hostname")
    user = _first(
        lower,
        "targetusername",
        "target_user_name",
        "user",
        "subjectusername",
        "subject_user_name",
        "accountname",
        "account_name",
    )
    source_ip = _parse_ip(
        _first(lower, "ipaddress", "ip_address", "source_ip", "client_ip")
    )
    source_port = _first(lower, "ipport", "ip_port", "source_port")
    logon_type = _first(lower, "logontype", "logon_type").strip()
    logon_names = {
        "2": "interactive",
        "3": "network",
        "4": "batch",
        "5": "service",
        "7": "unlock",
        "8": "networkcleartext",
        "9": "newcredentials",
        "10": "remoteinteractive",
        "11": "cachedinteractive",
        "12": "cachedremoteinteractive",
        "13": "cachedunlock",
    }
    method = logon_names.get(logon_type, f"logon_type_{logon_type}" if logon_type else "")
    service = "rdp" if (
        logon_type in ("10", "12") or "terminalservices" in channel.lower()
    ) else "windows-logon"

    timestamp = parse_event_time({"timestamp": _first(lower, "systemtime", "timecreated")})
    if event_id in ("4624", "4625"):
        if not user or user.upper() in (
            "SYSTEM",
            "LOCAL SERVICE",
            "NETWORK SERVICE",
            "ANONYMOUS LOGON",
            "DWM-1",
            "UMFD-0",
            "UMFD-1",
        ):
            return None
        if user.endswith("$"):
            return None
        return _build_event(
            lower=lower,
            fmt="evtx",
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="success" if event_id == "4624" else "failure",
            user=user,
            source_ip=source_ip,
            source_port=source_port,
            host=computer,
            service=service,
            method=method,
            product="windows",
            event="logon" if event_id == "4624" else "logon_failed",
            timestamp=timestamp,
        )
    if event_id in ("4634", "4647"):
        if not user:
            return None
        return _build_event(
            lower=lower,
            fmt="evtx",
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="logout",
            user=user,
            source_ip=source_ip,
            host=computer,
            service=service,
            method=method,
            product="windows",
            event="logoff",
            timestamp=timestamp,
        )
    if event_id == "4648":
        if not user:
            return None
        return _build_event(
            lower=lower,
            fmt="evtx",
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="success",
            user=user,
            source_ip=source_ip,
            host=computer,
            service="explicit-credentials",
            method=method,
            product="windows",
            event="explicit_credentials",
            timestamp=timestamp,
        )
    if event_id == "4776":
        if not user:
            return None
        status_code = _first(lower, "status", "resultcode", "result_code")
        failed = status_code not in ("", "0", "0x0")
        return _build_event(
            lower=lower,
            fmt="evtx",
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="failure" if failed else "success",
            user=user,
            host=computer,
            service="ntlm",
            method="ntlm",
            product="windows",
            event="ntlm_auth",
            timestamp=timestamp,
        )
    if event_id in ("1149", "21", "25"):
        if not user:
            return None
        return _build_event(
            lower=lower,
            fmt="evtx",
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="success",
            user=user,
            source_ip=source_ip,
            host=computer,
            service="rdp",
            method=method,
            product="windows",
            event="rdp_session",
            timestamp=timestamp,
        )
    if event_id in ("23", "24"):
        if not user:
            return None
        return _build_event(
            lower=lower,
            fmt="evtx",
            source_file=source_file,
            line_no=line_no,
            message=message,
            kind="system",
            status="logout",
            user=user,
            source_ip=source_ip,
            host=computer,
            service="rdp",
            method=method,
            product="windows",
            event="rdp_session_end",
            timestamp=timestamp,
        )
    return None


_AUTH_KEYWORD_RE = re.compile(
    r"\b(?:login|logon|log\s*in|log\s*on|log\s*out|log\s*off|logout|logoff|"
    r"sign\s*in|sign\s*on|authenticat\w*|auth|password|"
    r"logged\s+(?:in|out)|signed\s+(?:in|out)|"
    r"tunnel[-_ ]?(?:up|down)|accepted\s+\S+\s+for|failed\s+\S+\s+for|"
    r"invalid\s+user|captive\s+portal)\b",
    re.IGNORECASE,
)


def _extract_generic(
    lower: dict[str, Any],
    message: str,
    line: str,
    fmt: str,
    source_file: str,
    line_no: int,
) -> LoginEvent | None:
    if fmt in _NON_AUTH_FORMATS:
        return None
    text = message or line
    if not _AUTH_KEYWORD_RE.search(text):
        return None
    status = _status_from_text(text)
    if not status:
        return None
    # An explicit account in the message (``user 'admin'``, ``for alice from``)
    # is more reliable than vendor-specific CSV column guesses such as PAN-OS
    # SYSTEM rows whose fixed columns do not follow the TRAFFIC layout.
    user = _extract_user_from_text(text) or _extract_user_from_fields(lower)
    source_ip = _extract_ip_from_fields(lower) or _extract_ip_from_text(text)
    source_port = _extract_port_from_fields(lower) or _extract_port_from_text(text)
    if not user and not source_ip:
        return None
    if not user and not re.search(
        r"(?:login|logon|authenticat\w*|auth|password)", text, re.IGNORECASE
    ):
        return None
    # A generic line that only says "session closed" without a user/identity is
    # not a login event.
    if status == "logout" and not user and not source_ip:
        return None
    kind = _classify_kind(fmt, lower, text)
    service = _service_from_fields(lower, fmt, kind, text)
    return _build_event(
        lower=lower,
        fmt=fmt,
        source_file=source_file,
        line_no=line_no,
        message=text,
        kind=kind,
        status=status,
        user=user,
        source_ip=source_ip,
        source_port=source_port,
        host=_host_from_fields(lower),
        service=service,
        method=_first(lower, "method", "auth_method", "authmethod"),
        product=_detect_product(fmt, lower, text),
        event=_event_name(status),
    )


def extract_login_event(
    fields: dict[str, Any] | None,
    line: str,
    fmt: str = "auto",
    *,
    source_file: str = "",
    line_no: int = 0,
) -> LoginEvent | None:
    """Extract one normalized login event from parsed fields/line, if any."""

    fields = fields or {}
    lower = _lower_fields(fields)
    fmt_l = (fmt or "auto").lower()
    if fmt_l == "combined":
        fmt_l = "apache"
    message = _clean(fields.get("message")) or line

    # EVTX records.
    if fmt_l == "evtx" or (
        _first(lower, "eventid", "event_id")
        and _first(lower, "channel")
        and ("systemtime" in lower or "computer" in lower)
    ):
        event = _extract_evtx(lower, message, "evtx", source_file, line_no)
        if event is not None:
            return event
        if fmt_l == "evtx":
            return None

    # Cisco ASA/FTD/PIX.
    if (
        fmt_l == "cisco_asa"
        or _first(lower, "msg_id")
        or _first(lower, "platform") in ("ASA", "FTD", "PIX")
    ):
        event = _extract_cisco(lower, message, line, fmt_l, source_file, line_no)
        if event is not None:
            return event
        if fmt_l == "cisco_asa":
            return None

    # OpenVPN.
    if (
        fmt_l == "openvpn"
        or _first(lower, "event").lower() in _OPENVPN_EVENTS
        or _first(lower, "program").lower().startswith("openvpn")
    ):
        event = _extract_openvpn(lower, message, fmt_l, source_file, line_no)
        if event is not None:
            return event
        if fmt_l == "openvpn":
            return None

    # Syslog / OS authentication.
    program = _first(lower, "program")
    is_syslog = fmt_l == "syslog" or bool(_first(lower, "auth_event")) or bool(program)
    if is_syslog:
        if _is_ignored_syslog(lower):
            return None
        event = _extract_syslog(lower, message, fmt_l, source_file, line_no)
        if event is not None:
            return event

    if fmt_l == "audit" or (
        "msg=audit(" in line
        or re.search(r"\btype=USER_(?:LOGIN|AUTH|START|END)\b", line)
    ):
        event = _extract_audit(lower, message, fmt_l, source_file, line_no)
        if event is not None:
            return event
        if fmt_l == "audit":
            return None

    # Structured exports: FortiGate/Check Point/Sophos KV, firewall CSV, JSON.
    event = _extract_structured(
        lower, message, line, fmt_l, source_file, line_no
    )
    if event is not None:
        return event

    if fmt_l == "evtx":
        return None
    return _extract_generic(lower, message, line, fmt_l, source_file, line_no)


# --- file scanning ----------------------------------------------------------


@dataclass
class LoginReport:
    """Collected login events plus scan counters/errors."""

    events: list[LoginEvent] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0
    errors: list[str] = field(default_factory=list)


def _is_evtx_path(path: Path) -> bool:
    if path.name.lower().endswith(".evtx"):
        return True
    try:
        with path.open("rb") as handle:
            return handle.read(8) == b"ElfFile\x00"
    except OSError:
        return False


def _is_csv_path(path: Path, fmt: str) -> bool:
    if fmt == "csv":
        return True
    if fmt != "auto":
        return False
    name = path.name.lower()
    if name.endswith(".gz"):
        name = name[:-3]
    return name.endswith((".csv", ".tsv"))


def _open_text(path: Path) -> Any:
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8-sig", errors="replace", newline="")
    return path.open("r", encoding="utf-8-sig", errors="replace", newline="")


def _csv_delimiter(path: Path, sample: str, config: LogsConfig) -> str:
    configured = (config.csv_delimiter or "auto").strip()
    if configured and configured.lower() != "auto":
        return "\t" if configured in ("\\t", "tab") else configured
    name = path.name.lower()
    if name.endswith(".gz"):
        name = name[:-3]
    if name.endswith(".tsv"):
        return "\t"
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except csv.Error:
        return ","


def _iter_csv_events(
    path: Path,
    config: LogsConfig,
    *,
    source_file: str,
) -> Iterator[tuple[int, LoginEvent | None]]:
    with _open_text(path) as handle:
        sample = handle.read(8192)
        handle.seek(0)
        delimiter = _csv_delimiter(path, sample, config)
        reader_kwargs: dict[str, Any] = {
            "delimiter": delimiter,
            "quotechar": config.csv_quotechar or '"',
        }
        if config.csv_escapechar:
            reader_kwargs["escapechar"] = config.csv_escapechar
        if config.csv_skipinitialspace:
            reader_kwargs["skipinitialspace"] = True
        reader = csv.reader(handle, **reader_kwargs)
        headers: list[str] = prepare_csv_headers(config.csv_columns)
        if config.csv_has_header:
            try:
                raw_headers = next(reader)
            except StopIteration:
                return
            if not headers:
                headers = prepare_csv_headers(raw_headers)
        row_no = 0
        for row in reader:
            if not row or all(not (cell or "").strip() for cell in row):
                continue
            row_no += 1
            fields = csv_row_fields(
                headers,
                row,
                mapping=config.csv_mapping,
                flatten_json=config.csv_flatten_json,
                auto_aliases=config.csv_auto_aliases,
                aliases=config.csv_aliases,
            )
            line = delimiter.join(cell or "" for cell in row)
            if config.max_line_length:
                line = line[: config.max_line_length]
            fields.setdefault("line", line)
            yield row_no, extract_login_event(
                fields,
                line,
                "csv",
                source_file=source_file,
                line_no=row_no + 1,
            )


def _iter_text_events(
    path: Path,
    fmt: str,
    config: LogsConfig,
    *,
    source_file: str,
) -> Iterator[tuple[int, LoginEvent | None]]:
    with _open_text(path) as handle:
        line_no = 0
        for raw_line in handle:
            line_no += 1
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            if config.max_line_length:
                line = line[: config.max_line_length]
            fields, parsed_fmt = parse_line(line, fmt)
            yield line_no, extract_login_event(
                fields,
                line,
                parsed_fmt,
                source_file=source_file,
                line_no=line_no,
            )


def _iter_evtx_events(
    path: Path,
    *,
    source_file: str,
) -> Iterator[tuple[int, LoginEvent | None]]:
    from vindex.core.evtx_reader import SafeEvtx, ensure_evtx_available, record_xml
    from vindex.core.evtx_scanner import flatten_evtx_record

    ensure_evtx_available()
    index = 0
    with SafeEvtx(path) as reader:
        for record in reader.records():
            index += 1
            xml = record_xml(record)
            fields = flatten_evtx_record(xml)
            fields.setdefault("timestamp", fields.get("SystemTime", ""))
            yield index, extract_login_event(
                fields,
                xml,
                "evtx",
                source_file=source_file,
                line_no=index,
            )


def collect_login_events(
    paths: Iterable[str | Path],
    *,
    fmt: str = "auto",
    exclude: Iterable[str] = (),
    kinds: set[str] | None = None,
    statuses: set[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    config: LogsConfig | None = None,
) -> LoginReport:
    """Scan files/directories/globs and collect login events on demand."""

    fmt_l = (fmt or "auto").lower()
    if fmt_l not in LOG_FORMATS:
        raise ValueError(f"Unknown log format: {fmt}")
    csv_config = config or LogsConfig()
    report = LoginReport()
    patterns = [str(path) for path in paths]
    errors: list[str] = []
    expanded = list(
        expand_paths(
            patterns,
            exclude=list(exclude),
            on_error=lambda exc: errors.append(str(exc)),
        )
    )
    report.errors.extend(errors)

    for path in expanded:
        report.files_scanned += 1
        try:
            if _is_evtx_path(path):
                iterator = _iter_evtx_events(path, source_file=str(path))
            elif _is_csv_path(path, fmt_l):
                iterator = _iter_csv_events(
                    path, csv_config, source_file=str(path)
                )
            else:
                iterator = _iter_text_events(
                    path, fmt_l, csv_config, source_file=str(path)
                )
            for _number, event in iterator:
                report.lines_scanned += 1
                if event is None:
                    continue
                if kinds and event.kind not in kinds:
                    continue
                if statuses and event.status not in statuses:
                    continue
                if not in_window(event.timestamp, since, until):
                    continue
                report.events.append(event)
        except (OSError, EOFError, zlib.error, csv.Error, ValueError) as exc:
            report.errors.append(f"{path}: {exc}")
        except Exception as exc:  # pragma: no cover - optional EVTX/binary failure
            report.errors.append(f"{path}: {type(exc).__name__}: {exc}")
    return report


# --- aggregation / summary --------------------------------------------------


def _iso(value: datetime | None) -> str:
    return value.astimezone(UTC).isoformat() if value else ""


def _counter_top(counter: Counter[str], limit: int = 10) -> list[str]:
    return [
        name
        for name, _count in sorted(
            counter.items(), key=lambda item: (-item[1], item[0].lower())
        )[:limit]
        if name
    ]


def summarize_login_events(events: Iterable[LoginEvent]) -> dict[str, Any]:
    """Aggregate login events into report-ready counters and account summaries."""

    by_kind: dict[str, dict[str, int]] = {
        kind: {"total": 0, "success": 0, "failure": 0, "logout": 0}
        for kind in KINDS
    }
    by_status: dict[str, int] = {status: 0 for status in STATUSES}
    accounts: dict[tuple[str, str], dict[str, Any]] = {}
    sources: Counter[str] = Counter()
    source_users: dict[str, set[str]] = {}
    source_kinds: dict[str, set[str]] = {}
    hosts: Counter[str] = Counter()
    products: Counter[str] = Counter()
    services: Counter[str] = Counter()
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    total = 0

    for event in events:
        total += 1
        kind = event.kind if event.kind in KINDS else "system"
        status = event.status if event.status in STATUSES else "success"
        by_kind[kind]["total"] += 1
        by_kind[kind][status] += 1
        by_status[status] += 1
        if event.timestamp is not None:
            if first_seen is None or event.timestamp < first_seen:
                first_seen = event.timestamp
            if last_seen is None or event.timestamp > last_seen:
                last_seen = event.timestamp

        display_user = event.user or "(unknown)"
        key = (kind, display_user.lower())
        account = accounts.get(key)
        if account is None:
            account = {
                "kind": kind,
                "user": display_user,
                "total": 0,
                "success": 0,
                "failure": 0,
                "logout": 0,
                "first_seen": None,
                "last_seen": None,
                "last_success": None,
                "last_failure": None,
                "sources": Counter(),
                "hosts": Counter(),
                "services": Counter(),
                "products": Counter(),
            }
            accounts[key] = account
        account["total"] += 1
        account[status] += 1
        if event.timestamp is not None:
            if account["first_seen"] is None or event.timestamp < account["first_seen"]:
                account["first_seen"] = event.timestamp
            if account["last_seen"] is None or event.timestamp > account["last_seen"]:
                account["last_seen"] = event.timestamp
            if status == "success" and (
                account["last_success"] is None
                or event.timestamp > account["last_success"]
            ):
                account["last_success"] = event.timestamp
            if status == "failure" and (
                account["last_failure"] is None
                or event.timestamp > account["last_failure"]
            ):
                account["last_failure"] = event.timestamp
        if event.source_ip:
            account["sources"][event.source_ip] += 1
            sources[event.source_ip] += 1
            source_users.setdefault(event.source_ip, set()).add(display_user)
            source_kinds.setdefault(event.source_ip, set()).add(kind)
        if event.host:
            account["hosts"][event.host] += 1
            hosts[event.host] += 1
        if event.service:
            account["services"][event.service] += 1
            services[event.service] += 1
        if event.product:
            account["products"][event.product] += 1
            products[event.product] += 1

    account_list: list[dict[str, Any]] = []
    for account in accounts.values():
        account_list.append(
            {
                "kind": account["kind"],
                "user": account["user"],
                "total": account["total"],
                "success": account["success"],
                "failure": account["failure"],
                "logout": account["logout"],
                "first_seen": _iso(account["first_seen"]),
                "last_seen": _iso(account["last_seen"]),
                "last_success": _iso(account["last_success"]),
                "last_failure": _iso(account["last_failure"]),
                "sources": _counter_top(account["sources"]),
                "hosts": _counter_top(account["hosts"]),
                "services": _counter_top(account["services"]),
                "products": _counter_top(account["products"]),
            }
        )
    account_list.sort(
        key=lambda item: (
            -int(item["failure"]),
            -int(item["total"]),
            str(item["kind"]),
            str(item["user"]).lower(),
        )
    )

    source_list = [
        {
            "ip": ip,
            "total": count,
            "users": sorted(source_users.get(ip, set()), key=str.lower)[:20],
            "kinds": sorted(source_kinds.get(ip, set())),
        }
        for ip, count in sorted(
            sources.items(), key=lambda item: (-item[1], item[0])
        )
    ]
    host_list = [
        {"host": host, "total": count}
        for host, count in sorted(hosts.items(), key=lambda item: (-item[1], item[0]))
    ]
    return {
        "total": total,
        "success": by_status["success"],
        "failure": by_status["failure"],
        "logout": by_status["logout"],
        "unique_users": len({(item["kind"], item["user"].lower()) for item in account_list}),
        "by_kind": by_kind,
        "by_status": by_status,
        "first_seen": _iso(first_seen),
        "last_seen": _iso(last_seen),
        "accounts": account_list,
        "sources": source_list,
        "hosts": host_list,
        "products": [
            {"product": product, "total": count}
            for product, count in sorted(
                products.items(), key=lambda item: (-item[1], item[0])
            )
        ],
        "services": [
            {"service": service, "total": count}
            for service, count in sorted(
                services.items(), key=lambda item: (-item[1], item[0])
            )
        ],
    }


def sorted_login_events(
    events: Iterable[LoginEvent], *, newest_first: bool = False
) -> list[LoginEvent]:
    """Sort events chronologically; events without a time go last."""

    def key(event: LoginEvent) -> tuple[int, datetime]:
        if event.timestamp is None:
            return (1, datetime.max.replace(tzinfo=UTC))
        return (0, event.timestamp)

    ordered = sorted(events, key=key)
    return list(reversed(ordered)) if newest_first else ordered


def split_choices(
    values: Iterable[str] | None, allowed: Iterable[str], label: str
) -> set[str] | None:
    """Parse repeatable/comma-separated CLI filters, validating each value."""

    if not values:
        return None
    allowed_set = set(allowed)
    selected: set[str] = set()
    for raw in values:
        for item in str(raw).split(","):
            token = item.strip().lower()
            if not token or token == "all":
                continue
            if token not in allowed_set:
                raise ValueError(
                    f"Unknown {label} {token!r}. Available: {', '.join(sorted(allowed_set))}"
                )
            selected.add(token)
    return selected or None

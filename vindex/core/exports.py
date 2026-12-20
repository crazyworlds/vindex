"""Reader for network and authentication exports (CSV or key=value text).

Exports from firewalls, proxies and authentication systems share a handful of
fields: a time, a source and destination address, a destination port, an
action and sometimes byte counters or a user. Every such export is normalized
to the same event shape here, so the anomaly detectors do not depend on the
vendor. Columns that a file does not provide stay empty and the detectors that
need them are skipped.
"""

from __future__ import annotations

import csv
import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

# Canonical field -> header/key spellings (lowercase). First match wins.
_ALIASES: dict[str, tuple[str, ...]] = {
    "src_ip": ("srcip", "src_ip", "source_ip", "saddr", "src"),
    "dst_ip": ("dstip", "dst_ip", "destination_ip", "daddr", "dst"),
    "dst_port": ("dstport", "dst_port", "destination_port", "dport"),
    "src_port": ("srcport", "src_port", "sport"),
    "action": ("action", "verdict"),
    "service": ("service", "app", "application"),
    "proto": ("proto", "protocol"),
    "sent": ("sentbyte", "bytes_out", "sent_bytes"),
    "rcvd": ("rcvdbyte", "bytes_in", "rcvd_bytes"),
    "src_country": ("srccountry",),
    "dst_country": ("dstcountry",),
    "user": ("user", "username"),
    "policy": ("policyname", "policy", "policyid"),
}
_KV = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|(\S+))')
_DATETIME = re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(\.\d+)?")
_OFFSET = re.compile(r"([+-])(\d{2}):?(\d{2})$")
_DEFAULT_TIMEZONE = "UTC"
_DENY_WORDS = ("deny", "drop", "block", "reject", "refused", "timeout")


@dataclass
class ExportEvent:
    source: str
    line: int
    when: datetime | None
    src_ip: str
    dst_ip: str
    dst_port: str
    src_port: str
    action: str
    service: str
    proto: str
    sent: int | None
    rcvd: int | None
    src_country: str
    dst_country: str
    user: str
    policy: str

    @property
    def denied(self) -> bool:
        return any(word in self.action.lower() for word in _DENY_WORDS)


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    return int(text) if text.isdigit() else None


def parse_export_time(
    date_text: str, tz_text: str = "", default_timezone: str = _DEFAULT_TIMEZONE
) -> datetime | None:
    """Parse an export timestamp.

    Accepts ``2026-12-18 16:40:38.000 CET`` and kv pairs ``date=... time=...
    tz="+0100"``. Numeric offsets are used as given. Naive values and zone
    abbreviations (``CET``/``CEST``) are read in ``default_timezone`` (an IANA
    name, UTC by default; set the client's zone in the configuration when the
    export omits an offset). Returns an aware UTC datetime.
    """

    match = _DATETIME.search(date_text or "")
    if not match:
        return None
    base = datetime.fromisoformat(f"{match.group(1)}T{match.group(2)}")
    if tz_text:
        offset = _OFFSET.search(tz_text.strip())
        if offset:
            minutes = int(offset.group(2)) * 60 + int(offset.group(3))
            sign = -1 if offset.group(1) == "-" else 1
            local = base.replace(tzinfo=timezone(sign * timedelta(minutes=minutes)))
            return local.astimezone(UTC)
    try:
        zone = ZoneInfo(default_timezone)
    except (KeyError, ValueError):
        zone = UTC
    return base.replace(tzinfo=zone).astimezone(UTC)


def _pick(values: dict[str, str], key: str) -> str:
    for name in _ALIASES[key]:
        if name in values and values[name] not in (None, ""):
            return str(values[name]).strip()
    return ""


def _event(
    source: str,
    line: int,
    values: dict[str, str],
    default_timezone: str = _DEFAULT_TIMEZONE,
) -> ExportEvent | None:
    lowered = {k.strip().lower(): v for k, v in values.items() if k}
    stamp = lowered.get("_time") or ""
    if not stamp and lowered.get("date") and lowered.get("time"):
        stamp = f"{lowered['date']} {lowered['time']}"
    when = parse_export_time(stamp, lowered.get("tz", ""), default_timezone)
    src = _pick(lowered, "src_ip")
    dst = _pick(lowered, "dst_ip")
    if not src and not dst:
        return None
    return ExportEvent(
        source=source,
        line=line,
        when=when,
        src_ip=src,
        dst_ip=dst,
        dst_port=_pick(lowered, "dst_port"),
        src_port=_pick(lowered, "src_port"),
        action=_pick(lowered, "action"),
        service=_pick(lowered, "service"),
        proto=_pick(lowered, "proto"),
        sent=_to_int(_pick(lowered, "sent")),
        rcvd=_to_int(_pick(lowered, "rcvd")),
        src_country=_pick(lowered, "src_country"),
        dst_country=_pick(lowered, "dst_country"),
        user=_pick(lowered, "user"),
        policy=_pick(lowered, "policy"),
    )


def _iter_csv(path: Path, default_timezone: str = _DEFAULT_TIMEZONE) -> Iterator[ExportEvent]:
    with path.open("r", newline="", encoding="utf-8-sig", errors="replace") as handle:
        for number, row in enumerate(csv.DictReader(handle), start=2):
            event = _event(str(path), number, row, default_timezone)
            if event is not None:
                yield event


def _iter_kv(path: Path, default_timezone: str = _DEFAULT_TIMEZONE) -> Iterator[ExportEvent]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if "=" not in line:
                continue
            values = {
                m.group(1): (m.group(2) if m.group(2) is not None else m.group(3))
                for m in _KV.finditer(line)
            }
            event = _event(str(path), number, values, default_timezone)
            if event is not None:
                yield event


def is_export(path: Path) -> bool:
    """Whether a file looks like a network/auth export (CSV or key=value log)."""

    try:
        with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            head = handle.read(4096)
    except OSError:
        return False
    first = head.splitlines()[0].lower() if head else ""
    if path.suffix.lower() == ".csv":
        return any(name in first for name in ("srcip", "src_ip", "dstip", "dst_ip", "_time"))
    return "srcip=" in head or "dstip=" in head


def iter_events(
    paths: Iterable[Path], default_timezone: str = _DEFAULT_TIMEZONE
) -> Iterator[ExportEvent]:
    """Stream normalized events from CSV or key=value files."""

    for path in paths:
        if path.suffix.lower() == ".csv":
            yield from _iter_csv(path, default_timezone)
        else:
            yield from _iter_kv(path, default_timezone)


def network_of(address: str, internal: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    """Whether an address belongs to an internal network (RFC1918 plus config)."""

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return True
    return any(ip in network for network in internal)

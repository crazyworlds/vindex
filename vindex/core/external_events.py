"""Reconcile event exports produced elsewhere with the EVTX records of a scan.

Another tool (a SIEM export, a Hayabusa-style timeline, ...) may already have
analysed the same hosts. Each external event is matched to an EVTX record by
``(host, channel, EventRecordID)``, or by ``(host, channel, EventID, second)``
when the export carries no record id. The outcome per external event is:

* **covered** – an EVTX record with the same EventID and time (within one
  second) exists: the event is discarded, it adds nothing;
* **conflict** – the key matches but EventID or time differ: a finding, since
  the two sources disagree about that record;
* **missing** – no EVTX record matches: a finding, because the other source
  saw something this scan did not. Missing events are grouped so that a bulk
  export does not produce one finding per line; every missing event still goes
  to the timeline.

Nothing here is specific to a host or a malware family: the keys come from the
export's own columns, and two column dialects are recognized by header name.
"""

from __future__ import annotations

import csv
import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vindex.core.timeline import _NO_TIME_KEY, build_row, format_time
from vindex.core.timewindow import in_window
from vindex.exceptions import VindexError
from vindex.models import RuleMatch

# Canonical field -> header names it may come from (matched case-insensitively,
# first match wins). Covers Wazuh/Elastic exports and Hayabusa-style timelines.
_ALIASES: dict[str, tuple[str, ...]] = {
    "host": (
        "_source.data.win.system.computer",
        "computer",
        "hostname",
        "host",
        "_source.agent.name",
    ),
    "channel": ("_source.data.win.system.channel", "channel"),
    "event_id": ("_source.data.win.system.eventid", "eventid", "event_id"),
    "record_id": (
        "_source.data.win.system.eventrecordid",
        "recordid",
        "eventrecordid",
        "record_id",
    ),
    "time": (
        "_source.data.win.system.systemtime",
        "timestamp",
        "@timestamp",
        "timecreated",
        "datetime",
    ),
    "title": ("ruletitle", "_source.rule.description"),
    "level": ("level",),
    "summary": ("details", "_source.data.win.system.message", "message"),
    "provider": ("_source.data.win.system.providername", "provider", "provider_name"),
    "user": (
        "_source.data.win.eventdata.targetusername",
        "_source.data.win.eventdata.subjectusername",
        "user",
    ),
}
_CHANNEL_ALIASES = {"app": "application", "sec": "security", "sys": "system"}
_LEVEL_MAP = {
    "critical": "CRITICAL",
    "crit": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "med": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
}
_TZ_TAIL = re.compile(r"\s([+-]\d{2}:?\d{2})$")
_FRACTION = re.compile(r"(\.\d{6})\d+")
_SAME_TOLERANCE = timedelta(seconds=1)


@dataclass
class ExternalEvent:
    source: str
    fmt: str
    row: int
    host: str
    channel: str
    event_id: str
    record_id: int | None
    time: datetime | None
    title: str = ""
    level: str = ""
    summary: str = ""
    user: str = ""
    provider: str = ""


@dataclass
class Reconciliation:
    covered: int = 0
    conflicts: list[tuple[ExternalEvent, dict[str, str]]] = field(default_factory=list)
    # Absent from EVTX although this run scanned the same host and channel:
    # a real gap (deleted, missing or unscanned file) worth a finding each group.
    missing: list[ExternalEvent] = field(default_factory=list)
    # Host/channel this run never scanned: the export has data this scan does
    # not cover. Reported as one coverage finding per host/channel.
    out_of_scope: list[ExternalEvent] = field(default_factory=list)


def norm_host(value: str) -> str:
    """Host label without domain, lowercase (``HOST.corp.it`` -> ``host``)."""

    return (value or "").strip().lower().split(".", 1)[0]


def norm_channel(value: str) -> str:
    """Channel name, expanding abbreviations such as ``App`` -> ``application``."""

    text = (value or "").strip().lower()
    return _CHANNEL_ALIASES.get(text, text)


def parse_time(value: str) -> datetime | None:
    """Parse export timestamps: ISO-8601, ``YYYY-MM-DD HH:MM:SS.fff +02:00``."""

    text = (value or "").strip()
    if not text:
        return None
    tail = _TZ_TAIL.search(text)
    if tail:  # "+0200" and "+02:00" both become "+02:00"
        offset = tail.group(1)
        if ":" not in offset:
            offset = f"{offset[:3]}:{offset[3:]}"
        text = f"{text[: tail.start()]}{offset}"
    text = text.replace("Z", "+00:00").replace(" ", "T", 1)
    text = _FRACTION.sub(r"\1", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _columns(headers: Iterable[str]) -> dict[str, str]:
    lowered = {name.strip().lower(): name for name in headers if name}
    found: dict[str, str] = {}
    for canonical, names in _ALIASES.items():
        for candidate in names:
            if candidate in lowered:
                found[canonical] = lowered[candidate]
                break
    return found


def _format_name(headers: Iterable[str], columns: dict[str, str]) -> str:
    lowered = {name.strip().lower() for name in headers if name}
    if "_source.data.win.system.eventid" in lowered:
        return "wazuh"
    if "ruletitle" in lowered:
        return "hayabusa"
    return "generic"


def read_external_events(path: Path) -> tuple[str, list[ExternalEvent]]:
    """Read one export. Returns ``(format, events)``; rows without an event id
    and a time are skipped (they cannot be reconciled)."""

    with path.open("r", newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle)
        headers = reader.fieldnames or []
        columns = _columns(headers)
        if "event_id" not in columns or "time" not in columns:
            raise VindexError(
                f"{path}: not a recognized event export (needs an EventID and a time column)"
            )
        fmt = _format_name(headers, columns)
        events: list[ExternalEvent] = []
        for number, row in enumerate(reader, start=2):
            values = {
                key: (row.get(column) or "").strip() if column else ""
                for key, column in columns.items()
            }
            event_id = values.get("event_id", "")
            when = parse_time(values.get("time", ""))
            if not event_id or when is None:
                continue
            record_text = values.get("record_id", "")
            events.append(
                ExternalEvent(
                    source=str(path),
                    fmt=fmt,
                    row=number,
                    host=norm_host(values.get("host", "")),
                    channel=norm_channel(values.get("channel", "")),
                    event_id=event_id,
                    record_id=int(record_text) if record_text.isdigit() else None,
                    time=when,
                    title=values.get("title", ""),
                    level=values.get("level", ""),
                    summary=values.get("summary", "")[:1000],
                    user=values.get("user", ""),
                    provider=values.get("provider", ""),
                )
            )
    return fmt, events


def _in_scope(event: ExternalEvent, since: datetime | None, until: datetime | None) -> bool:
    return in_window(event.time, since, until)


def _same(event: ExternalEvent, row: dict[str, str]) -> bool:
    if str(event.event_id) != row.get("event_id", ""):
        return False
    row_time = parse_time(row.get("datetime", ""))
    if event.time is None or row_time is None or row.get("datetime") == _NO_TIME_KEY:
        return True
    return abs(event.time - row_time) <= _SAME_TOLERANCE


def reconcile(
    events: list[ExternalEvent],
    evtx_rows: Iterable[dict[str, str]],
    *,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Reconciliation:
    """Match external events against the EVTX timeline rows of this run.

    ``evtx_rows`` is streamed, so the EVTX side is never held in memory. Events
    outside the time window are dropped before matching, the same way the
    EVTX records were filtered.
    """

    events = [event for event in events if _in_scope(event, since, until)]
    by_record: dict[tuple[str, str, int], list[int]] = {}
    by_time: dict[tuple[str, str, str, str], list[int]] = {}
    for index, event in enumerate(events):
        if event.record_id is not None:
            by_record.setdefault((event.host, event.channel, event.record_id), []).append(index)
        elif event.time is not None:
            key = (event.host, event.channel, event.event_id, format_time(event.time)[:19])
            by_time.setdefault(key, []).append(index)

    status: list[str | None] = [None] * len(events)
    conflict_row: list[dict[str, str] | None] = [None] * len(events)
    scanned_pairs: set[tuple[str, str]] = set()

    for row in evtx_rows:
        host = norm_host(row.get("host", ""))
        channel = norm_channel(row.get("channel", ""))
        scanned_pairs.add((host, channel))
        candidates: list[int] = []
        record_text = row.get("record_id", "")
        if record_text.isdigit():
            candidates.extend(by_record.get((host, channel, int(record_text)), []))
        stamp = row.get("datetime", "")
        if stamp and stamp != _NO_TIME_KEY:
            candidates.extend(by_time.get((host, channel, row.get("event_id", ""), stamp[:19]), []))
        for index in candidates:
            if status[index] == "same":
                continue
            if _same(events[index], row):
                status[index] = "same"
            elif status[index] is None:
                status[index] = "conflict"
                conflict_row[index] = row

    result = Reconciliation()
    for index, event in enumerate(events):
        if status[index] == "same":
            result.covered += 1
        elif status[index] == "conflict" and conflict_row[index] is not None:
            result.conflicts.append((event, conflict_row[index]))  # type: ignore[arg-type]
        elif (event.host, event.channel) in scanned_pairs:
            result.missing.append(event)
        else:
            result.out_of_scope.append(event)
    return result


def timeline_rows(result: Reconciliation, source: str, fmt: str) -> list[dict[str, str]]:
    """Timeline rows for the external events that are not covered by EVTX.

    Covered events are already in the EVTX timeline, so they are not repeated.
    """

    rows: list[dict[str, str]] = []
    selected = [*result.missing, *result.out_of_scope]
    selected += [event for event, _row in result.conflicts]
    for event in selected:
        parts = [f"title={event.title}" if event.title else "", event.summary]
        summary = "; ".join(part for part in parts if part)
        rows.append(
            build_row(
                event_time=event.time,
                host=event.host,
                channel=event.channel,
                event_id=event.event_id,
                provider=event.provider,
                record_id=event.record_id,
                user=event.user,
                origin=f"external:{fmt}",
                source_file=source,
                summary=summary,
            )
        )
    return rows


def _severity(level: str) -> str:
    return _LEVEL_MAP.get((level or "").strip().lower(), "MEDIUM")


def _digest_name(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def to_findings(source: str, result: Reconciliation) -> list[RuleMatch]:
    """Turn a reconciliation into findings.

    Missing events are grouped by ``(label, host, channel, EventID)``; each group
    carries the count, the time span and a few sample record ids. Conflicts are
    reported one by one.
    """

    findings: list[RuleMatch] = []
    groups: dict[tuple[str, str, str, str], list[ExternalEvent]] = {}
    for event in result.missing:
        label = event.title or f"EventID {event.event_id} not in EVTX set"
        groups.setdefault((label, event.host, event.channel, event.event_id), []).append(event)

    for (label, host, channel, event_id), items in groups.items():
        times = [item.time for item in items if item.time is not None]
        first = items[0]
        records = [item.record_id for item in items if item.record_id is not None]
        findings.append(
            RuleMatch(
                rule_id=f"external:{_digest_name(source, label, host, channel, event_id)}",
                rule_type="EXTERNAL",
                rule_name=label,
                severity=_severity(first.level) if first.title else "LOW",
                tags=["external", "reconciliation"],
                meta={
                    "module": "evtx",
                    "source": source,
                    "format": first.fmt,
                    "host": host,
                    "channel": channel,
                    "event_id": event_id,
                    "count": len(items),
                    "first_seen": format_time(min(times)) if times else "",
                    "last_seen": format_time(max(times)) if times else "",
                    "sample_record_ids": sorted(records)[:20],
                    "reason": "present in external export, absent from EVTX set",
                },
                matched_data={
                    "source": source,
                    "host": host,
                    "channel": channel,
                    "event_id": event_id,
                    "sample_rows": [item.row for item in items[:20]],
                },
                table=source,
                origin="evtx",
                timestamp=min(times) if times else datetime.now(UTC),
            )
        )

    coverage: dict[tuple[str, str], list[ExternalEvent]] = {}
    for event in result.out_of_scope:
        coverage.setdefault((event.host, event.channel), []).append(event)
    for (host, channel), items in coverage.items():
        times = [item.time for item in items if item.time is not None]
        findings.append(
            RuleMatch(
                rule_id=f"external-scope:{_digest_name(source, host, channel)}",
                rule_type="CORRELATION",
                rule_name="External events for a host/channel not scanned in this run",
                severity="INFO",
                tags=["external", "reconciliation", "coverage"],
                meta={
                    "module": "evtx",
                    "source": source,
                    "format": items[0].fmt,
                    "host": host,
                    "channel": channel,
                    "count": len(items),
                    "event_ids": sorted({item.event_id for item in items})[:50],
                    "first_seen": format_time(min(times)) if times else "",
                    "last_seen": format_time(max(times)) if times else "",
                    "reason": "the other source covers data that is not among the EVTX inputs",
                },
                matched_data={"source": source, "host": host, "channel": channel},
                table=source,
                origin="evtx",
                timestamp=min(times) if times else datetime.now(UTC),
            )
        )

    for event, row in result.conflicts:
        findings.append(
            RuleMatch(
                rule_id=f"external-conflict:{_digest_name(source, event.row, row.get('datetime'))}",
                rule_type="CORRELATION",
                rule_name="External record conflicts with EVTX record",
                severity="MEDIUM",
                tags=["external", "reconciliation", "conflict"],
                meta={
                    "module": "evtx",
                    "source": source,
                    "format": event.fmt,
                    "host": event.host,
                    "channel": event.channel,
                    "event_id": event.event_id,
                    "record_id": event.record_id,
                    "external_time": format_time(event.time),
                    "evtx_event_id": row.get("event_id", ""),
                    "evtx_time": row.get("datetime", ""),
                    "reason": "same host, channel and record, but EventID or time differ",
                },
                matched_data={"source": source, "row": event.row},
                table=source,
                origin="evtx",
                timestamp=event.time or datetime.now(UTC),
            )
        )
    return findings

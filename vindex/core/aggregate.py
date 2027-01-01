"""Generic aggregation of repeated findings from log/EVTX streams.

A single noisy Sigma rule (or IOC) can match thousands of events in the same
host/source. Emitting one finding per event bloats reports and hides the
signal. This module collapses repeated findings for the same rule, asset and
primary subject into a single finding that keeps:

* the original rule metadata and a representative ``matched_data`` sample;
* ``meta.occurrences`` with the number of collapsed events;
* the first/last timestamp;
* up to a few sample locations for evidence navigation.

Small clusters (below ``threshold``) are left untouched so rare findings keep
one record per event.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any

from vindex.models import RuleMatch

# Fields used to identify the primary subject of a finding. The first candidate
# present in the event is used for grouping (case-insensitive lookup).
_SUBJECT_FIELDS: tuple[str, ...] = (
    # Network clients/servers
    "ipaddress",
    "sourceip",
    "src_ip",
    "srcip",
    "client_ip",
    "clientip",
    "remote_addr",
    "source_ip",
    "ip",
    # Accounts
    "subjectusername",
    "targetusername",
    "username",
    "user",
    "account",
    # Processes / files / web targets
    "image",
    "newprocessname",
    "parentprocessname",
    "processname",
    "commandline",
    "targetfilename",
    "filename",
    "objectname",
    "path",
    "uri",
    "url",
)

_HOST_FIELDS: tuple[str, ...] = (
    "computer",
    "host",
    "hostname",
    "devname",
    "host.name",
)

_MAX_SAMPLES = 10
_MAX_SUBJECT_LENGTH = 200


def _lower_lookup(match: RuleMatch) -> dict[str, Any]:
    """Build a lowercase field view across matched_data, fields and meta."""

    view: dict[str, Any] = {}
    meta = match.meta or {}
    matched = match.matched_data if isinstance(match.matched_data, dict) else {}
    fields = matched.get("fields") if isinstance(matched, dict) else None
    for source in (fields, matched, meta):
        if not isinstance(source, dict):
            continue
        for key, value in source.items():
            if value in (None, ""):
                continue
            view.setdefault(str(key).lower(), value)
    return view


def _text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if len(text) > _MAX_SUBJECT_LENGTH:
        text = text[:_MAX_SUBJECT_LENGTH] + "…"
    return text


def _first_field(view: dict[str, Any], names: tuple[str, ...]) -> tuple[str, str]:
    for name in names:
        value = view.get(name)
        if value not in (None, ""):
            text = _text(value)
            if text:
                return name, text
    return "", ""


_LOG_ROTATION_SUFFIX = re.compile(r"(?i)[_.-]\d[\w.-]*$")
_COMPRESSED_SUFFIXES = (".gz", ".bz2", ".xz", ".zip")


def _log_source_key(file_text: str) -> str:
    """Group rotated files (access.log.1, access.log-20261216-00) together."""

    path = PurePosixPath(file_text.replace("\\", "/"))
    name = path.name
    for suffix in _COMPRESSED_SUFFIXES:
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    base = _LOG_ROTATION_SUFFIX.sub("", name) or name
    return str(path.with_name(base))


def _group_key(
    match: RuleMatch,
) -> tuple[str, str, str, str, str, str]:
    view = _lower_lookup(match)
    host_name, host = _first_field(view, _HOST_FIELDS)
    if not host:
        file_value = (
            (match.meta or {}).get("file")
            or (match.matched_data or {}).get("file")
            or match.table
            or ""
        )
        origin = match.origin or str((match.meta or {}).get("module") or "")
        if origin in ("logs", "evtx") and file_value:
            host_name = "log_source"
            host = _text(_log_source_key(str(file_value)))
        else:
            host_name = "file"
            host = _text(file_value)
    subject_name, subject = _first_field(view, _SUBJECT_FIELDS)
    event_id = _text(
        view.get("eventid")
        or view.get("event_id")
        or (match.meta or {}).get("event_id")
        or ""
    )
    channel = _text(view.get("channel") or (match.meta or {}).get("channel") or "")
    # Include the rule name as well as the id: the HTTP post-filter rewrites
    # failed-request findings to "... (repeated 404 probes)" while keeping the
    # original rule_id, and those must not be folded into successful findings.
    rule_key = f"{match.rule_id or ''}:{match.rule_name or ''}"
    origin = match.origin or str((match.meta or {}).get("module") or "")
    return (
        origin,
        rule_key,
        f"{host_name}:{host}",
        f"{channel}:{event_id}",
        subject_name,
        subject,
    )


def _match_time(match: RuleMatch) -> datetime | None:
    value = match.timestamp
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _sample_location(match: RuleMatch) -> dict[str, Any]:
    meta = match.meta or {}
    matched = match.matched_data if isinstance(match.matched_data, dict) else {}
    sample: dict[str, Any] = {}
    for key in ("file", "record_number", "line", "event_time", "channel", "event_id"):
        value = matched.get(key)
        if value is None:
            value = meta.get(key)
        if value not in (None, ""):
            sample[key] = value
    if "file" not in sample and match.table:
        sample["file"] = match.table
    return sample


_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _occurrences(item: RuleMatch) -> int:
    """Count events represented by one finding (handles nested aggregation)."""

    value = (item.meta or {}).get("occurrences", 1)
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return 1


def _aggregate(items: list[RuleMatch], key: tuple[str, str, str, str, str, str]) -> RuleMatch:
    first = items[0]
    total_occurrences = sum(_occurrences(item) for item in items)
    severity = max(
        (str(item.severity).upper() for item in items),
        key=lambda value: _SEVERITY_ORDER.get(value, -1),
    )
    times = [stamp for item in items if (stamp := _match_time(item)) is not None]
    first_seen = min(times) if times else _match_time(first)
    last_seen = max(times) if times else first_seen
    meta = dict(first.meta or {})
    meta.update(
        {
            "aggregated": True,
            "occurrences": total_occurrences,
            "first_seen": first_seen.isoformat() if first_seen else None,
            "last_seen": last_seen.isoformat() if last_seen else None,
            "event_first": first_seen.isoformat() if first_seen else None,
            "event_last": last_seen.isoformat() if last_seen else None,
            "aggregation_key": {
                "host": key[2],
                "event": key[3],
                "subject_field": key[4],
                "subject": key[5],
            },
            "sample_locations": [
                _sample_location(item) for item in items[:_MAX_SAMPLES]
            ],
        }
    )
    matched_data: dict[str, Any] = (
        dict(first.matched_data) if isinstance(first.matched_data, dict) else {}
    )
    matched_data["occurrences"] = total_occurrences
    return RuleMatch(
        rule_id=first.rule_id,
        rule_type=first.rule_type,
        rule_name=first.rule_name,
        severity=severity,
        tags=list(first.tags),
        meta=meta,
        matched_data=matched_data,
        row_pk=first.row_pk,
        row_index=first.row_index,
        table=first.table,
        origin=first.origin,
        timestamp=first_seen or first.timestamp,
    )


def aggregate_repeated_findings(
    matches: list[RuleMatch],
    *,
    threshold: int = 5,
    origins: tuple[str, ...] = ("evtx", "logs"),
) -> list[RuleMatch]:
    """Collapse repeated findings per rule/asset/subject.

    A group with fewer than ``threshold`` matches is returned unchanged.
    """

    if threshold <= 1:
        threshold = 2
    buckets: dict[tuple[str, str, str, str, str, str], list[RuleMatch]] = {}
    slots: list[tuple[str, Any]] = []
    for match in matches:
        origin = match.origin or str((match.meta or {}).get("module") or "")
        if origin not in origins:
            slots.append(("match", match))
            continue
        key = _group_key(match)
        bucket = buckets.get(key)
        if bucket is None:
            buckets[key] = [match]
            slots.append(("key", key))
        else:
            bucket.append(match)

    result: list[RuleMatch] = []
    for kind, value in slots:
        if kind == "match":
            result.append(value)
            continue
        bucket = buckets[value]
        if len(bucket) >= threshold:
            result.append(_aggregate(bucket, value))
        else:
            result.extend(bucket)
    return result

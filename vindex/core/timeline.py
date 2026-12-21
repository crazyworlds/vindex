"""DFIR timeline export: normalized event rows, sorted shards and a k-way merge.

Workers write one shard per scan task. Each shard is sorted by event time, so
the final CSV is produced by merging sorted shards without holding every row
in memory. Columns follow the Timesketch CSV convention (``datetime``,
``timestamp``, ``message``, ``timestamp_desc``) so the file imports directly.
"""

from __future__ import annotations

import csv
import heapq
import uuid
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TIMELINE_COLUMNS = [
    "datetime",
    "timestamp",
    "message",
    "timestamp_desc",
    "host",
    "channel",
    "event_id",
    "provider",
    "record_id",
    "user",
    "origin",
    "source_file",
    "sigma",
    "ioc",
    "yara",
    "summary",
]

TIMESTAMP_DESC = "Event Recorded"
_NO_TIME_KEY = "9999-12-31T23:59:59.999999Z"  # events without a time sort last
_MERGE_FANIN = 128
_MESSAGE_LIMIT = 1000


def format_time(value: datetime | None) -> str:
    """UTC ISO-8601 with fixed-width microseconds (lexicographically sortable)."""

    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def build_row(
    *,
    event_time: datetime | None,
    host: str = "",
    channel: str = "",
    event_id: str = "",
    provider: str = "",
    record_id: Any = "",
    user: str = "",
    origin: str = "",
    source_file: str = "",
    sigma: Iterable[str] = (),
    ioc: Iterable[str] = (),
    yara: Iterable[str] = (),
    summary: str = "",
) -> dict[str, str]:
    """Normalize one event to a timeline row (all values are strings)."""

    stamp = format_time(event_time)
    epoch_us = ""
    if event_time is not None:
        aware = event_time if event_time.tzinfo else event_time.replace(tzinfo=UTC)
        epoch_us = str(int(aware.timestamp() * 1_000_000))
    label = f"EventID {event_id or '?'} {channel or '?'} on {host or '?'}"
    message = f"{label}: {summary}".strip() if summary else label
    return {
        "datetime": stamp or _NO_TIME_KEY,
        "timestamp": epoch_us,
        "message": message[:_MESSAGE_LIMIT],
        "timestamp_desc": TIMESTAMP_DESC,
        "host": host,
        "channel": channel,
        "event_id": event_id,
        "provider": provider,
        "record_id": "" if record_id is None else str(record_id),
        "user": user,
        "origin": origin,
        "source_file": source_file,
        "sigma": "; ".join(sorted(set(sigma))),
        "ioc": "; ".join(sorted(set(ioc))),
        "yara": "; ".join(sorted(set(yara))),
        "summary": summary[:_MESSAGE_LIMIT],
    }


def write_shard(rows: list[dict[str, str]], directory: Path) -> Path:
    """Write rows sorted by time to a new shard file in ``directory``."""

    rows.sort(key=lambda row: row["datetime"])
    path = directory / f"{uuid.uuid4().hex}.csv"
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=TIMELINE_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return path


_ORIGIN = TIMELINE_COLUMNS.index("origin")
_FINDING_COLUMNS = [TIMELINE_COLUMNS.index(name) for name in ("sigma", "ioc", "yara")]


_FINDING_ORIGINS = ("external", "exports", "ransomware")


def has_finding(row: list[str]) -> bool:
    """A row carries a finding when a rule/IOC/YARA hit or a finding origin is set."""

    if row[_ORIGIN].startswith(_FINDING_ORIGINS):
        return True
    return any(row[index] for index in _FINDING_COLUMNS)


def _iter_shard(path: Path) -> Iterator[tuple[str, list[str]]]:
    with path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)
        next(reader, None)
        for row in reader:
            yield row[0], row


def _merge_group(shards: list[Path], out: Any) -> None:
    streams = [_iter_shard(path) for path in shards]
    writer = csv.writer(out)
    for _key, row in heapq.merge(*streams, key=lambda item: item[0]):
        writer.writerow(row)


def merge_shards(
    shards: list[Path],
    out_path: Path,
    *,
    only_findings: bool = False,
) -> int:
    """Merge sorted shards into ``out_path``. Returns the number of rows written.

    Shards are merged in groups of ``_MERGE_FANIN`` so the number of open files
    stays bounded on large runs; intermediate groups are removed afterwards.
    With ``only_findings`` the final file keeps rows that carry a finding.
    """

    counter = 0
    pending = list(shards)
    temp_files: list[Path] = []
    while len(pending) > _MERGE_FANIN:
        next_round: list[Path] = []
        for start in range(0, len(pending), _MERGE_FANIN):
            group = pending[start : start + _MERGE_FANIN]
            merged = out_path.with_name(f"{uuid.uuid4().hex}.merge.csv")
            with merged.open("w", newline="", encoding="utf-8") as handle:
                csv.writer(handle).writerow(TIMELINE_COLUMNS)
                _merge_group(group, handle)
            temp_files.append(merged)
            next_round.append(merged)
        pending = next_round

    with out_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(TIMELINE_COLUMNS)
        for _key, row in heapq.merge(*(_iter_shard(p) for p in pending), key=lambda i: i[0]):
            if only_findings and not has_finding(row):
                continue
            writer.writerow(row)
            counter += 1
    for temp in temp_files:
        temp.unlink(missing_ok=True)
    return counter


def read_rows(path: Path) -> Iterator[dict[str, str]]:
    """Stream timeline rows from a shard or merged CSV as dictionaries."""

    with path.open("r", newline="", encoding="utf-8") as handle:
        yield from csv.DictReader(handle)

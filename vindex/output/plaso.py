"""DFIR timeline export in log2timeline (L2T) CSV format.

Plaso/log2timeline can ingest this CSV directly, so the timeline extraction
produced by :mod:`vindex.core.timeline` is usable as a plaso timeline without
installing plaso itself. The file is a plain CSV with the L2T column order:

``date, time, timezone, MACB, source, sourcetype, user, host, short, desc, notes, extra``

Fields that vindex does not populate (MACB, inode, version, format, …) are
written empty so the file keeps the expected column count.
"""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

from vindex.core.timeline import TIMELINE_COLUMNS, has_finding, read_rows

# L2T CSV columns (order matters for plaso's CSV importer).
L2T_COLUMNS = [
    "date",
    "time",
    "timezone",
    "MACB",
    "source",
    "sourcetype",
    "user",
    "host",
    "short",
    "desc",
    "notes",
    "extra",
]

_NO_TIME = "9999-12-31T23:59:59.999999Z"


def _split_dt(stamp: str) -> tuple[str, str]:
    """Split an ISO-8601 UTC stamp into ``(date, time)`` for L2T output."""

    if not stamp or stamp == _NO_TIME:
        return "", ""
    text = stamp.replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return "", ""
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    when = when.astimezone(UTC)
    return when.date().isoformat(), when.time().isoformat(timespec="microseconds")


def _notes(row: dict[str, str]) -> str:
    parts = [row.get(name, "") for name in ("sigma", "ioc", "yara")]
    return "; ".join(part for part in parts if part)


def _row_to_l2t(row: dict[str, str]) -> dict[str, str]:
    date_part, time_part = _split_dt(row.get("datetime", ""))
    return {
        "date": date_part,
        "time": time_part,
        "timezone": "UTC",
        "MACB": "",
        "source": row.get("origin", ""),
        "sourcetype": row.get("channel", "") or row.get("provider", ""),
        "user": row.get("user", ""),
        "host": row.get("host", ""),
        "short": row.get("event_id") or row.get("message", "")[:80],
        "desc": row.get("message", "") or row.get("summary", ""),
        "notes": _notes(row),
        "extra": row.get("source_file", ""),
    }


def _write_rows(
    rows: Iterable[dict[str, str]],
    out_path: Path,
    *,
    only_findings: bool,
) -> int:

    count = 0
    with out_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=L2T_COLUMNS)
        writer.writeheader()
        for row in rows:
            values = [row.get(name, "") for name in TIMELINE_COLUMNS]
            if only_findings and not has_finding(values):
                continue
            writer.writerow(_row_to_l2t(row))
            count += 1
    return count


def write_plaso_csv_from_rows(
    rows: Iterable[dict[str, str]],
    out_path: Path | str,
    *,
    only_findings: bool = False,
) -> int:
    """Write a plaso L2T CSV from an iterable of timeline row dicts."""

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    return _write_rows(rows, out_path, only_findings=only_findings)


def write_plaso_csv(
    timeline_path: Path | str,
    out_path: Path | str,
    *,
    only_findings: bool = False,
) -> int:
    """Write a plaso L2T CSV from the merged timeline CSV.

    Returns the number of event rows written.
    """

    return write_plaso_csv_from_rows(
        read_rows(Path(timeline_path)), out_path, only_findings=only_findings
    )

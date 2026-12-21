"""Optional time window shared by event scanners and external event sources.

Bounds are ISO-8601 strings. Naive values are read as UTC. The window is off
unless ``since`` or ``until`` is set; events without a timestamp are kept.
"""

from __future__ import annotations

from datetime import UTC, datetime

from vindex.exceptions import VindexError


def parse_bound(value: str | None, label: str) -> datetime | None:
    """Parse a ``since``/``until`` value into an aware UTC datetime."""

    if value is None or not str(value).strip():
        return None
    text = str(value).strip().replace("Z", "+00:00").replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise VindexError(
            f"Invalid {label} value {value!r}: use ISO-8601, e.g. 2026-12-01 or "
            "2026-12-01T08:00:00+01:00"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def in_window(value: datetime | None, since: datetime | None, until: datetime | None) -> bool:
    """Whether an event time falls inside the window (no time means inside)."""

    if value is None or (since is None and until is None):
        return True
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    if since is not None and value < since:
        return False
    if until is not None and value > until:
        return False
    return True

"""Live scan progress: one Rich bar per module on a terminal.

Each module (``sql``, ``files``, ``logs``) owns a track. On an interactive
terminal the tracks render as live bars with count, rate, elapsed time and an
ETA. Everywhere else (pipes, files, CI, ``NO_PROGRESS``) the same updates are
written as throttled ``[vindex]`` lines, so logs stay readable.
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from typing import TextIO

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

from vindex.log import log, set_live_console

_FALLBACK_INTERVAL = 3.0  # seconds between plain progress lines per track


@dataclass
class _Track:
    label: str
    unit: str
    total: int | None = None
    done: int = 0
    detail: str = ""
    task: TaskID | None = None
    last_emit: float = 0.0


def _is_tty(stream: TextIO) -> bool:
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


class ScanProgress:
    """Tracks scan progress for every module and renders it.

    Safe to call when disabled: updates are then only accounted, with plain
    lines emitted at a fixed interval.
    """

    def __init__(self, *, enabled: bool | None = None, stream: TextIO | None = None) -> None:
        stream = stream or sys.stderr
        if enabled is None:
            enabled = _is_tty(stream) and not os.environ.get("NO_PROGRESS")
        self.enabled = enabled
        self._tracks: dict[str, _Track] = {}
        self._bars: Progress | None = None
        if enabled:
            self._bars = Progress(
                SpinnerColumn(),
                TextColumn("[bold]{task.description}"),
                BarColumn(bar_width=28),
                TextColumn("{task.percentage:>5.1f}%"),
                TextColumn("{task.fields[count]}"),
                TimeElapsedColumn(),
                TimeRemainingColumn(),
                TextColumn("[dim]{task.fields[detail]}"),
                console=Console(stderr=True),
                transient=False,
                refresh_per_second=4,
            )

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        if self._bars is not None:
            set_live_console(self._bars.console)
            self._bars.start()

    def stop(self) -> None:
        if self._bars is not None:
            self._bars.stop()
            set_live_console(None)

    # -- tracks --------------------------------------------------------------

    def add(self, key: str, label: str, *, unit: str = "", total: int | None = None) -> None:
        """Register a module track. ``total=None`` means an open-ended count."""

        track = _Track(label=label, unit=unit, total=total)
        self._tracks[key] = track
        if self._bars is not None:
            track.task = self._bars.add_task(
                label,
                total=total,
                count=self._count_text(track),
                detail="",
            )

    def advance(self, key: str, amount: int = 1, *, detail: str | None = None) -> None:
        """Add ``amount`` completed units to a track."""

        track = self._tracks.get(key)
        if track is None:
            return
        track.done += amount
        if track.total is not None and track.done > track.total:
            # Estimates (e.g. DB row counts) can be low: grow the bar instead
            # of showing more than 100% of an invented total.
            track.total = track.done
        if detail is not None:
            track.detail = detail
        self._render(track)
        self._maybe_emit(track)

    def set_detail(self, key: str, detail: str) -> None:
        track = self._tracks.get(key)
        if track is None:
            return
        track.detail = detail
        self._render(track)
        # Without live bars the detail is the only signal a module is working
        # (e.g. the DB pass, whose rows advance is separate): emit it throttled.
        self._maybe_emit(track)

    def finish(self, key: str, summary: str) -> None:
        """Mark a track complete and print its final summary line."""

        track = self._tracks.get(key)
        if track is not None:
            if track.total is None:
                track.total = track.done
            track.detail = summary
            self._render(track, finished=True)
        log(summary)

    # -- rendering -----------------------------------------------------------

    def _count_text(self, track: _Track) -> str:
        if track.total:
            return f"{track.done:,}/{track.total:,} {track.unit}".rstrip()
        return f"{track.done:,} {track.unit}".rstrip()

    def _render(self, track: _Track, *, finished: bool = False) -> None:
        if self._bars is None or track.task is None:
            return
        self._bars.update(
            track.task,
            completed=track.done,
            total=track.total,
            count=self._count_text(track),
            detail=track.detail,
        )
        if finished:
            self._bars.update(track.task, total=track.total or track.done, completed=track.done)

    def _maybe_emit(self, track: _Track) -> None:
        # With live bars the display is the progress; plain lines are only for
        # non-interactive output.
        if self.enabled:
            return
        now = time.monotonic()
        if now - track.last_emit < _FALLBACK_INTERVAL:
            return
        track.last_emit = now
        line = f"{track.label}: {self._count_text(track)}"
        if track.detail:
            line += f", {track.detail}"
        log(line)

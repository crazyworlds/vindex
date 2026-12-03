"""Colored ``[vindex]`` status lines shared by the scanners.

The prefix alternates between the two brand colors (bronze and cyan) so
progress lines are easy to scan. Color is only emitted on a TTY and is
disabled by ``NO_COLOR``; output redirected to a file stays plain text.
"""

from __future__ import annotations

import os
import sys
import time
from itertools import cycle
from typing import TYPE_CHECKING, TextIO

from vindex.branding import BRONZE, CYAN

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rich.console import Console

_PREFIX = "[vindex]"

# Live Rich console (set while the progress bars are running). When set, status
# lines are printed through it so they appear *above* the live bars instead of
# being written straight to stderr and garbling the animation.
_live_console: "Console | None" = None


def set_live_console(console: "Console | None") -> None:
    """Route :func:`log` through ``console`` (a Rich ``Console``) or clear it."""

    global _live_console
    _live_console = console


# Scan clock: every status line starts with the time elapsed since the scan
# began, so long runs can be read back and compared. ``reset_clock`` is called
# at the start of each scan.
_started = time.monotonic()


def reset_clock() -> None:
    """Restart the elapsed-time clock used by :func:`log`."""

    global _started
    _started = time.monotonic()


def elapsed_label() -> str:
    """Return the elapsed scan time as ``HH:MM:SS``."""

    seconds = int(time.monotonic() - _started)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def _hex_rgb(value: str) -> tuple[int, int, int]:
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


_colors = cycle((_hex_rgb(BRONZE), _hex_rgb(CYAN)))


def _color(stream: TextIO) -> tuple[int, int, int] | None:
    if os.environ.get("NO_COLOR"):
        return None
    try:
        if not stream.isatty():
            return None
    except (AttributeError, ValueError):
        return None
    return next(_colors)


def log(message: str, *, stream: TextIO | None = None) -> None:
    """Write ``HH:MM:SS [vindex] message`` to stderr (or ``stream``).

    The prefix is colored on a TTY only. While the Rich progress bars are
    running the line is printed through the live console so it scrolls above
    the bars without corrupting them.
    """

    target = stream or sys.stderr
    stamp = elapsed_label()
    color = _color(target)
    if color is None:
        text = f"{stamp} {_PREFIX} {message}"
    else:
        red, green, blue = color
        text = f"{stamp} \x1b[38;2;{red};{green};{blue}m{_PREFIX}\x1b[0m {message}"

    # With live bars active, defer to the Rich console (markup/highlight off so
    # the embedded ANSI color and any bracketed text are emitted verbatim).
    if _live_console is not None and stream is None:
        _live_console.print(text, markup=False, highlight=False)
        return

    target.write(text + "\n")

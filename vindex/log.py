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
from typing import TextIO

from vindex.branding import BRONZE, CYAN

_PREFIX = "[vindex]"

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

    The prefix is colored on a TTY only.
    """

    target = stream or sys.stderr
    stamp = elapsed_label()
    color = _color(target)
    if color is None:
        target.write(f"{stamp} {_PREFIX} {message}\n")
    else:
        red, green, blue = color
        target.write(
            f"{stamp} \x1b[38;2;{red};{green};{blue}m{_PREFIX}\x1b[0m {message}\n"
        )

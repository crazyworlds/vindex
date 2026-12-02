"""Colored ``[vindex]`` status lines shared by the scanners.

The prefix alternates between the two brand colors (bronze and cyan) so
progress lines are easy to scan. Color is only emitted on a TTY and is
disabled by ``NO_COLOR``; output redirected to a file stays plain text.
"""

from __future__ import annotations

import os
import sys
from itertools import cycle
from typing import TextIO

from vindex.branding import BRONZE, CYAN

_PREFIX = "[vindex]"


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
    """Write ``[vindex] message`` to stderr (or ``stream``), colored on a TTY."""

    target = stream or sys.stderr
    color = _color(target)
    if color is None:
        target.write(f"{_PREFIX} {message}\n")
    else:
        red, green, blue = color
        target.write(f"\x1b[38;2;{red};{green};{blue}m{_PREFIX}\x1b[0m {message}\n")

"""Colored [vindex] status lines."""

from __future__ import annotations

import io
import re

from vindex import log as vlog

_STAMP = r"\d{2}:\d{2}:\d{2} "


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:  # noqa: D401
        return True


def test_plain_when_not_a_tty():
    buf = io.StringIO()
    vlog.log("hello", stream=buf)
    assert re.fullmatch(_STAMP + r"\[vindex\] hello\n", buf.getvalue())


def test_elapsed_clock_restarts():
    vlog.reset_clock()
    assert vlog.elapsed_label() == "00:00:00"


def test_color_when_tty(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    buf = _FakeTTY()
    vlog.log("hello", stream=buf)
    out = buf.getvalue()
    assert "\x1b[38;2;" in out
    assert "[vindex]" in out and out.endswith("hello\n")


def test_no_color_disables(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    buf = _FakeTTY()
    vlog.log("hello", stream=buf)
    assert re.fullmatch(_STAMP + r"\[vindex\] hello\n", buf.getvalue())


def test_prefix_alternates_colors(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    buf = _FakeTTY()
    vlog.log("a", stream=buf)
    vlog.log("b", stream=buf)
    first, second = buf.getvalue().splitlines()
    # Two brand colors alternate -> the ANSI codes differ between lines.
    assert first.split("[vindex]")[0] != second.split("[vindex]")[0]
    assert re.match(_STAMP, first)

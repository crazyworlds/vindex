"""Unit tests for the shared branding module (banner, icon, logo)."""

from __future__ import annotations

import io

from rich.console import Console

from vindex.branding import (
    ICON_SVG,
    LOGO_SVG,
    TAGLINE,
    print_banner,
    wordmark_rows,
)


def _capture(version: str, *, compact: bool, full: bool = False, width: int = 200) -> str:
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=width, no_color=True)
    print_banner(console, version, compact=compact, full=full)
    return buf.getvalue()


def test_wordmark_rows_are_aligned():
    """Every block-letter row has the same visible width."""

    rows = wordmark_rows()
    assert len(rows) == 5
    widths = {len(row) for row in rows}
    assert len(widths) == 1, f"misaligned wordmark widths: {widths}"


def test_banner_full_contains_wordmark_and_tagline():
    out = _capture("9.9.9", compact=False, full=True)
    # Block letters are drawn with the full block glyph.
    assert "█" in out
    assert TAGLINE in out
    assert "9.9.9" in out
    # Tagline frame is present.
    assert "┌" in out and "└" in out


def test_banner_compact_is_single_line():
    out = _capture("9.9.9", compact=True)
    assert "Vindex" in out
    assert TAGLINE in out
    assert "█" not in out
    # One logical line (ignoring the trailing newline).
    assert out.strip().count("\n") == 0


def test_icon_and_logo_are_self_contained_svgs():
    for svg in (ICON_SVG, LOGO_SVG):
        assert svg.startswith("<svg") and svg.endswith("</svg>")
        # Brand colours are present.
        assert "#F59E0B" in svg and "#22D3EE" in svg
        # The only "http" is the SVG namespace, never a fetched resource.
        assert svg.count("http") == 1
        assert 'xmlns="http://www.w3.org/2000/svg"' in svg
        assert "src=" not in svg and "href=" not in svg

def test_rc_version_is_displayed_with_semver_hyphen():
    from vindex import __version__ as package_version
    from vindex import display_version as package_display_version
    from vindex.branding import __version__, display_version

    assert __version__ == "0.1.0rc2.dev3"  # Canonical PEP 440 version
    assert display_version() == "0.1.0-rc2.dev3"  # Human-facing SemVer style
    assert package_version == __version__
    assert package_display_version() == display_version()

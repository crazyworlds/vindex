"""Vindex identity: canonical version, shared branding and CLI banner.

Single source of truth for the package/runtime version and visual identity so
package metadata, CLI, HTML report and other surfaces stay consistent. Everything
here is offline and dependency-light: the SVGs are plain strings and the banner
is rendered with Rich markup by :func:`print_banner`.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from rich.console import Console

__all__ = [
    "__version__",
    "display_version",
    "TAGLINE",
    "PROJECT_URL",
    "ICON_SVG",
    "LOGO_SVG",
    "BRONZE",
    "CYAN",
    "wordmark_rows",
    "print_banner",
]

# Canonical PEP 440 version, also used by package metadata in pyproject.toml.
__version__ = "0.2.0"

_VERSION_RE = re.compile(r"^(?P<base>\d+\.\d+\.\d+).*$")


def display_version() -> str:
    """Return a human-friendly SemVer-style version for CLI/report display.

    Strips any pre-release/dev/+local suffix from the canonical PEP 440
    ``__version__`` so the display shows a clean ``X.Y.Z``. If the version
    does not match the expected shape it is returned unchanged.
    """

    match = _VERSION_RE.match(__version__)
    return match.group("base") if match else __version__


# Brand palette (Roman bronze + DFIR cyan).
BRONZE = "#F59E0B"
CYAN = "#22D3EE"

# Canonical project home; used in reports and diagnostics so archived output
# stays self-describing.
PROJECT_URL = "https://github.com/crazyworlds/vindex"

TAGLINE = "DATABASE · FILES · LOGS · DFIR SCANNER"

# Square app icon (128x128). Inline SVG: no external resources.
ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" '
    'height="128" role="img" aria-label="Vindex">'
    '<rect x="4" y="4" width="120" height="120" rx="24" fill="#0B1120" '
    'stroke="#1E293B" stroke-width="2"/>'
    '<polygon points="22,11 106,11 112,17 112,67 64,117 16,67 16,17" fill="#111C33" '
    'stroke="#334155" stroke-width="2.5" stroke-linejoin="round"/>'
    '<rect x="37" y="29" width="54" height="7" rx="3.5" fill="#22304A"/>'
    '<rect x="32" y="45" width="64" height="7" rx="3.5" fill="#22304A"/>'
    '<rect x="39" y="61" width="50" height="7" rx="3.5" fill="#22304A"/>'
    '<line x1="10" y1="65" x2="118" y2="65" stroke="#22D3EE" stroke-width="1.8" '
    'stroke-opacity="0.75"/>'
    '<circle cx="10" cy="65" r="3" fill="#22D3EE"/>'
    '<circle cx="118" cy="65" r="3" fill="#22D3EE"/>'
    '<polygon points="32,24 48,24 64,77 64,98" fill="#F59E0B"/>'
    '<polygon points="96,24 80,24 64,77 64,98" fill="#22D3EE"/>'
    "</svg>"
)

# Full horizontal logo (560x156): wordmark + tagline + engine pills.
LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 156" width="560" '
    'height="156" role="img" aria-label="Vindex — Database, Files and Logs DFIR Scanner">'
    '<rect x="6" y="6" width="548" height="144" rx="16" fill="#0B1120" '
    'stroke="#1E293B" stroke-width="2"/>'
    '<polygon points="40,26 124,26 130,32 130,82 82,132 34,82 34,32" fill="#111C33" '
    'stroke="#334155" stroke-width="2.5" stroke-linejoin="round"/>'
    '<rect x="55" y="44" width="54" height="7" rx="3.5" fill="#22304A"/>'
    '<rect x="50" y="60" width="64" height="7" rx="3.5" fill="#22304A"/>'
    '<rect x="57" y="76" width="50" height="7" rx="3.5" fill="#22304A"/>'
    '<line x1="28" y1="80" x2="136" y2="80" stroke="#22D3EE" stroke-width="1.8" '
    'stroke-opacity="0.75"/>'
    '<circle cx="28" cy="80" r="3" fill="#22D3EE"/>'
    '<circle cx="136" cy="80" r="3" fill="#22D3EE"/>'
    '<polygon points="50,39 66,39 82,92 82,113" fill="#F59E0B"/>'
    '<polygon points="114,39 98,39 82,92 82,113" fill="#22D3EE"/>'
    '<text x="164" y="69" font-family="Inter, Segoe UI, system-ui, sans-serif" '
    'font-size="42" font-weight="800" letter-spacing="3" fill="#F8FAFC">VINDEX</text>'
    '<text x="166" y="94" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" '
    'font-size="11.5" font-weight="700" letter-spacing="1.1" fill="#94A3B8">'
    'DATABASE · FILES · LOGS · DFIR SCANNER</text>'
    '<rect x="166" y="110" width="54" height="22" rx="5" fill="#131E33" '
    'stroke="#F59E0B" stroke-width="1.2"/>'
    '<text x="193" y="125" text-anchor="middle" font-family="ui-monospace, Menlo, monospace" '
    'font-size="11" font-weight="700" fill="#F59E0B">YARA</text>'
    '<rect x="230" y="110" width="62" height="22" rx="5" fill="#131E33" '
    'stroke="#22D3EE" stroke-width="1.2"/>'
    '<text x="261" y="125" text-anchor="middle" font-family="ui-monospace, Menlo, monospace" '
    'font-size="11" font-weight="700" fill="#22D3EE">SIGMA</text>'
    '<rect x="302" y="110" width="46" height="22" rx="5" fill="#131E33" '
    'stroke="#38BDF8" stroke-width="1.2"/>'
    '<text x="325" y="125" text-anchor="middle" font-family="ui-monospace, Menlo, monospace" '
    'font-size="11" font-weight="700" fill="#38BDF8">DSL</text>'
    '<rect x="358" y="110" width="46" height="22" rx="5" fill="#131E33" '
    'stroke="#A78BFA" stroke-width="1.2"/>'
    '<text x="381" y="125" text-anchor="middle" font-family="ui-monospace, Menlo, monospace" '
    'font-size="11" font-weight="700" fill="#A78BFA">IOC</text>'
    "</svg>"
)


# 5-row block glyphs for the ASCII wordmark. Every glyph is exactly 5 columns
# wide and 5 rows tall, so columns line up when the letters are joined.
_GLYPHS = {
    "V": ["█   █", "█   █", "█   █", " █ █ ", "  █  "],
    "I": ["█████", "  █  ", "  █  ", "  █  ", "█████"],
    "N": ["█   █", "██  █", "█ █ █", "█  ██", "█   █"],
    "D": ["████ ", "█   █", "█   █", "█   █", "████ "],
    "E": ["█████", "█    ", "████ ", "█    ", "█████"],
    "X": ["█   █", " █ █ ", "  █  ", " █ █ ", "█   █"],
}
_GLYPH_HEIGHT = 5


def wordmark_rows(word: str = "VINDEX") -> list[str]:
    """Return the block-letter ``word`` as a list of equal-width text rows."""

    letters = [_GLYPHS[ch] for ch in word]
    return [" ".join(glyph[row] for glyph in letters) for row in range(_GLYPH_HEIGHT)]


def _lerp_hex(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> str:
    r = round(c1[0] + (c2[0] - c1[0]) * t)
    g = round(c1[1] + (c2[1] - c1[1]) * t)
    b = round(c1[2] + (c2[2] - c1[2]) * t)
    return f"#{r:02X}{g:02X}{b:02X}"


def _gradient(count: int) -> list[str]:
    """``count`` hex colours interpolating bronze -> cyan."""

    bronze = (0xF5, 0x9E, 0x0B)
    cyan = (0x22, 0xD3, 0xEE)
    if count <= 1:
        return [_lerp_hex(bronze, cyan, 0.0)]
    return [_lerp_hex(bronze, cyan, i / (count - 1)) for i in range(count)]


def print_banner(
    console: "Console", version: str, *, compact: bool = False, full: bool = False
) -> None:
    """Print the Vindex banner to ``console``.

    Default: a compact boxed header (version + tagline). ``full`` also draws the
    block-letter wordmark above it. ``compact`` renders a single line instead
    (useful for non-interactive logs).
    """

    if compact:
        console.print(f"[bold {BRONZE}]Vindex[/] [dim]v{version} — {TAGLINE}[/]")
        return

    if full:
        rows = wordmark_rows()
        for text, color in zip(rows, _gradient(len(rows)), strict=True):
            console.print(f"[{color}]{text}[/]")
        console.print()

    body = f"Vindex v{version}"
    inner = max(len(body), len(TAGLINE))
    width = inner + 6  # "│  " + content + "  │"
    console.print(f"[{BRONZE}]┌" + "─" * (width - 2) + "┐[/]")
    console.print(
        f"[{BRONZE}]│[/]  [bold]{body}[/]"
        + " " * (inner - len(body))
        + f"  [{BRONZE}]│[/]"
    )
    console.print(
        f"[{BRONZE}]│[/]  [{CYAN}]{TAGLINE}[/]"
        + " " * (inner - len(TAGLINE))
        + f"  [{BRONZE}]│[/]"
    )
    console.print(f"[{BRONZE}]└" + "─" * (width - 2) + "┘[/]")
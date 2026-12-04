"""Rule engines for Vindex: YARA, Sigma, DSL, Python, IOC."""

from __future__ import annotations

from typing import TYPE_CHECKING

from vindex.exceptions import RuleError
from vindex.rules.base import AbstractRuleEngine

if TYPE_CHECKING:  # pragma: no cover - typing only
    from vindex.config import VindexSettings

#: Accepted values for ``scan.yara_engine``.
YARA_ENGINE_CHOICES = ("yara-python", "yara-x", "auto")


def _yara_x_available() -> bool:
    try:
        import yara_x  # noqa: F401
    except ImportError:
        return False
    return True


def create_yara_engine(settings: VindexSettings) -> AbstractRuleEngine:
    """Build the YARA engine selected by ``scan.yara_engine``.

    - ``auto`` (default): hybrid mode. YARA-X handles the rules it can compile
      and yara-python takes the files it rejects, so adding YARA-X never drops
      a rule that the legacy engine could still evaluate. ``yara-x`` is a
      default dependency; if it is missing anyway, the legacy engine is used.
    - ``yara-python``: the legacy engine only, unchanged behavior.
    - ``yara-x``: the Rust engine only; missing yara-x is a hard error.
    """

    choice = (settings.scan.yara_engine or "auto").strip().lower()
    max_blob_size = settings.scan.yara_max_blob_size
    chunk_size = settings.scan.yara_chunk_size

    if choice == "yara-python":
        from vindex.rules.yara_engine import YaraEngine

        return YaraEngine(max_blob_size=max_blob_size, chunk_size=chunk_size)

    if choice == "yara-x":
        if not _yara_x_available():
            raise RuleError(
                "scan.yara_engine is 'yara-x' but the yara-x package is not "
                "installed. Reinstall vindex (`pip install .`) or "
                "`pip install yara-x`, or use 'auto' / 'yara-python'."
            )
        from vindex.rules.yara_x_engine import YaraXEngine

        return YaraXEngine(max_blob_size=max_blob_size, chunk_size=chunk_size)

    if choice == "auto":
        from vindex.rules.yara_engine import YaraEngine

        if not _yara_x_available():
            return YaraEngine(max_blob_size=max_blob_size, chunk_size=chunk_size)

        from vindex.rules.yara_hybrid import HybridYaraEngine
        from vindex.rules.yara_x_engine import YaraXEngine

        return HybridYaraEngine(
            YaraXEngine(max_blob_size=max_blob_size, chunk_size=chunk_size),
            YaraEngine(max_blob_size=max_blob_size, chunk_size=chunk_size),
        )

    raise RuleError(
        f"Unknown yara_engine {choice!r}. Use one of: {', '.join(YARA_ENGINE_CHOICES)}."
    )


__all__ = ["YARA_ENGINE_CHOICES", "create_yara_engine"]
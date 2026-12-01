"""Rule registry: load, compile, cache, invalidate rule sources."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class RuleRegistry:
    """Holds compiled rules grouped by engine type."""

    def __init__(self) -> None:
        self._rules: dict[str, list[Any]] = {}

    def register(self, engine: str, compiled: Any) -> None:
        self._rules.setdefault(engine, []).append(compiled)

    def get(self, engine: str) -> list[Any]:
        return list(self._rules.get(engine, []))

    def engines(self) -> list[str]:
        return list(self._rules.keys())


def discover_rule_files(dirs: list[str], extensions: tuple[str, ...]) -> list[Path]:
    """Recursively discover rule files in the given directories."""

    found: list[Path] = []
    for directory in dirs:
        base = Path(directory).expanduser()
        if not base.exists():
            continue
        if base.is_file():
            if base.suffix.lower() in extensions:
                found.append(base)
        else:
            for ext in extensions:
                found.extend(base.rglob(f"*{ext}"))
    return sorted(found)

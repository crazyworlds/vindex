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


def discover_rule_files(
    dirs: list[str],
    extensions: tuple[str, ...],
    exclude: list[str] | None = None,
) -> list[Path]:
    """Recursively discover rule files in the given directories.

    ``exclude`` accepts glob patterns matched against the path relative to the
    scanned directory and against the file name, so companion files such as
    ``utils/*.yar`` or ``*_index.yar`` can be skipped without hiding a whole
    directory tree.
    """

    import fnmatch

    found: list[Path] = []
    for directory in dirs:
        base = Path(directory).expanduser()
        if not base.exists():
            continue
        if base.is_file():
            candidates = [base] if base.suffix.lower() in extensions else []
        else:
            candidates = []
            for ext in extensions:
                candidates.extend(base.rglob(f"*{ext}"))

        for path in candidates:
            if exclude:
                try:
                    relative = path.relative_to(base).as_posix()
                except ValueError:
                    relative = path.name
                if any(
                    fnmatch.fnmatch(relative, pattern)
                    or fnmatch.fnmatch(path.name, pattern)
                    or fnmatch.fnmatch(path.as_posix(), pattern)
                    for pattern in exclude
                ):
                    continue
            found.append(path)
    return sorted(found)

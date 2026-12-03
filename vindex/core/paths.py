"""Path expansion helpers shared by the file and log scanners."""

from __future__ import annotations

import fnmatch
import glob
import os
from collections.abc import Iterator
from pathlib import Path


def expand_paths(
    patterns: list[str],
    exclude: list[str] | tuple[str, ...] = (),
    follow_symlinks: bool = False,
) -> Iterator[Path]:
    """Yield regular files from paths, directories and shell-style globs.

    Exclude patterns are matched against the absolute path and the file name,
    so ``**/node_modules/**`` and ``*.min.js`` both work. Symlinked directories
    are only descended when ``follow_symlinks`` is true.
    """

    seen: set[str] = set()
    for pattern in patterns:
        raw = os.path.expanduser(pattern)
        matches = glob.glob(raw, recursive=True) if glob.has_magic(raw) else [raw]
        for match in matches:
            path = Path(match)
            if path.is_dir():
                for root, dirs, files in os.walk(path, followlinks=follow_symlinks):
                    if not follow_symlinks:
                        dirs[:] = [
                            d
                            for d in dirs
                            if not Path(root, d).is_symlink()
                            and not _excluded_dir(Path(root, d), exclude)
                        ]
                    elif exclude:
                        dirs[:] = [
                            d for d in dirs if not _excluded_dir(Path(root, d), exclude)
                        ]
                    for name in files:
                        candidate = Path(root, name)
                        if _excluded(candidate, exclude):
                            continue
                        if _emit(candidate, seen):
                            yield candidate
            elif path.is_file():
                if _excluded(path, exclude):
                    continue
                if _emit(path, seen):
                    yield path


def _emit(path: Path, seen: set[str]) -> bool:
    try:
        key = str(path.resolve())
    except OSError:
        key = str(path)
    if key in seen:
        return False
    seen.add(key)
    return True


def _excluded_dir(path: Path, patterns: list[str] | tuple[str, ...]) -> bool:
    if not patterns:
        return False
    text = path.as_posix()
    text_slash = f"{text}/"
    name = path.name
    return any(
        fnmatch.fnmatch(text, pattern)
        or (pattern.endswith(("/**", "/*")) and fnmatch.fnmatch(text_slash, pattern))
        or fnmatch.fnmatch(name, pattern)
        for pattern in patterns
    )


def _excluded(path: Path, patterns: list[str] | tuple[str, ...]) -> bool:
    if not patterns:
        return False
    text = path.as_posix()
    name = path.name
    return any(
        fnmatch.fnmatch(text, pattern) or fnmatch.fnmatch(name, pattern)
        for pattern in patterns
    )

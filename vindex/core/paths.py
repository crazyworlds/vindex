"""Path expansion helpers shared by the file and log scanners."""

from __future__ import annotations

import fnmatch
import glob
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path

PathErrorHandler = Callable[[OSError], None]


def _report_error(on_error: PathErrorHandler | None, exc: OSError) -> None:
    if on_error is not None:
        on_error(exc)


def _static_glob_prefix(pattern: str) -> str:
    """Directory part of ``pattern`` before the first glob wildcard."""

    indexes = [pattern.find(char) for char in "*?[" if char in pattern]
    if not indexes:
        return ""
    head = pattern[: min(indexes)]
    if os.sep not in head:
        return "."
    base = head.rsplit(os.sep, 1)[0]
    return base or os.sep


def expand_paths(
    patterns: list[str],
    exclude: list[str] | tuple[str, ...] = (),
    follow_symlinks: bool = False,
    on_error: PathErrorHandler | None = None,
) -> Iterator[Path]:
    """Yield regular files from paths, directories and shell-style globs.

    Exclude patterns are matched against the absolute path and the file name,
    so ``**/node_modules/**`` and ``*.min.js`` both work. Symlinked directories
    are only descended when ``follow_symlinks`` is true.

    Filesystem errors (a directory on a failing disk, an unreadable
    subdirectory, a path that vanished, ...) are passed to ``on_error`` so
    callers can report them instead of silently scanning fewer files. Enumeration
    continues with the remaining paths.
    """

    seen: set[str] = set()
    for pattern in patterns:
        raw = os.path.expanduser(pattern)
        if glob.has_magic(raw):
            matches = glob.glob(raw, recursive=True)
            if not matches:
                # glob silently swallows OSError while expanding wildcards;
                # probe the static base directory so an unreadable filesystem
                # is reported instead of looking like an empty match.
                base = _static_glob_prefix(raw)
                if base:
                    try:
                        with os.scandir(base) as entries:
                            next(entries, None)
                    except OSError as exc:
                        _report_error(on_error, exc)
        else:
            matches = [raw]
        for match in matches:
            path = Path(match)
            try:
                mode = path.stat().st_mode
            except OSError as exc:
                _report_error(on_error, exc)
                continue
            if stat.S_ISDIR(mode):
                def _walk_error(exc: OSError) -> None:
                    _report_error(on_error, exc)

                for root, dirs, files in os.walk(
                    path, followlinks=follow_symlinks, onerror=_walk_error
                ):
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
            elif stat.S_ISREG(mode):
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

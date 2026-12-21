"""Helpers for spawning worker processes from arbitrary working directories."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager


def _package_root() -> str | None:
    """Directory containing the ``vindex`` package, if it is importable."""

    package = sys.modules.get("vindex")
    filename = getattr(package, "__file__", None)
    if not isinstance(filename, str) or not filename:
        return None
    try:
        return os.path.realpath(os.path.dirname(os.path.dirname(filename)))
    except OSError:  # pragma: no cover - defensive
        return None


def child_sys_path(entries: list[str] | None = None) -> list[str]:
    """Return the ``sys.path`` entries safe to hand to a spawned worker.

    The current working directory is dropped unless it is where the ``vindex``
    package itself lives (development checkouts). Directories whose listing fails
    (for example an evidence directory on a disk returning ``EIO``) are dropped
    too, so importlib never tries to cache them.
    """

    if entries is None:
        entries = list(sys.path)
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        cwd = None
    package_root = _package_root()
    cleaned: list[str] = []
    for entry in entries:
        if entry == "":
            if package_root is not None and package_root == cwd:
                cleaned.append(entry)
            continue
        try:
            resolved = os.path.realpath(entry)
        except OSError:
            resolved = entry
        if cwd is not None and resolved == cwd and resolved != package_root:
            continue
        if os.path.isdir(resolved):
            try:
                with os.scandir(resolved) as scan:
                    next(scan, None)
            except OSError:
                continue
        cleaned.append(entry)
    return cleaned


@contextmanager
def safe_worker_spawn() -> Iterator[None]:
    """Prepare the environment for ``multiprocessing`` spawn workers.

    Spawned workers start as ``python -c "from multiprocessing.spawn import ...``:
    a ``-c`` interpreter prepends the current directory to ``sys.path`` and
    importlib lists it before any user code runs. When that directory is an
    unreadable evidence path, every worker dies with an importlib traceback.
    ``PYTHONSAFEPATH`` (Python 3.11+) suppresses the implicit path entry, and
    the temporarily filtered ``sys.path`` keeps the current directory. Both are
    restored once the workers have been started (workers receive a copy).
    """

    previous_env = os.environ.get("PYTHONSAFEPATH")
    os.environ["PYTHONSAFEPATH"] = "1"
    original_path = list(sys.path)
    sys.path[:] = child_sys_path(original_path)
    try:
        yield
    finally:
        sys.path[:] = original_path
        if previous_env is None:
            os.environ.pop("PYTHONSAFEPATH", None)
        else:
            os.environ["PYTHONSAFEPATH"] = previous_env

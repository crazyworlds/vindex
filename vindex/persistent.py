"""Persistent rules/IOC install under ``~/.local/vindex``.

Vindex can install the official YARA/Sigma rule sets and the IOC feeds into a
persistent user directory (``~/.local/vindex`` by default) so that ``vindex scan``
picks them up without re-downloading on every run.

At scan startup Vindex checks whether the persistent install exists and is fresh
(less than ``update.freshness_days`` days old, default one week); when it is
missing or stale it proposes a download, without blocking the scan.
"""

from __future__ import annotations

import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

from vindex.config import INTERNAL_RULES_ROOT, VindexSettings
from vindex.exceptions import VindexError
from vindex.updater import UpdateResult, UpdateRunner

MARKER_FILE = ".vindex-installed"

# Sub-directories created under the persistent root.
PERSISTENT_YARA = "rules/yara"
PERSISTENT_SIGMA = "rules/sigma"
PERSISTENT_HAYABUSA = "rules/hayabusa"
PERSISTENT_EXTRA = "rules/extra"
PERSISTENT_IOCS = "iocs"
PERSISTENT_WHITELIST = "whitelist"
PERSISTENT_INTERNAL = "internal"

YARA_SUFFIXES = (".yar", ".yara")
SIGMA_SUFFIXES = (".yml", ".yaml")


def persistent_root(settings: VindexSettings) -> Path:
    """Return the persistent install root (``~`` expanded)."""
    return Path(settings.update.persistent_dir).expanduser()


def yara_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_YARA


def sigma_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_SIGMA


def hayabusa_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_HAYABUSA


def ioc_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_IOCS


def whitelist_dir(settings: VindexSettings) -> Path:
    """User-maintained reverse IOCs (allowlist), never downloaded."""

    return persistent_root(settings) / PERSISTENT_WHITELIST


def extra_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_EXTRA


def internal_dir(settings: VindexSettings) -> Path:
    """Copy of the bundled internal rules, refreshed on every install."""

    return persistent_root(settings) / PERSISTENT_INTERNAL


def _has_any_file(path: Path) -> bool:
    if not path.exists():
        return False
    return any(item.is_file() for item in path.rglob("*"))


def remap_internal_paths(paths: list[str], settings: VindexSettings) -> list[str]:
    """Rewrite paths that point into the package-bundled internal rules so
    they point at the persistent copy (``~/.local/vindex/internal``) when it
    exists. Other paths are returned unchanged."""

    target = internal_dir(settings)
    if not target.is_dir():
        return list(paths)
    root = str(INTERNAL_RULES_ROOT).replace("\\", "/")
    out: list[str] = []
    for path in paths:
        sp = str(path).replace("\\", "/")
        if sp == root or sp.startswith(root + "/"):
            rel = sp[len(root):].lstrip("/")
            out.append(str(target / rel) if rel else str(target))
        elif sp == "rules/internal" or sp.startswith("rules/internal/"):
            rel = sp[len("rules/internal"):].lstrip("/")
            out.append(str(target / rel) if rel else str(target))
        else:
            out.append(str(path))
    return out


def install_internal(settings: VindexSettings) -> UpdateResult:
    """Copy the bundled internal rule packs into the persistent directory.

    The bundle ships with the package, so this is a local copy (no network).
    The destination is replaced wholesale on every install so upgrades to the
    package always refresh the persistent copy.
    """

    target = internal_dir(settings)
    if not INTERNAL_RULES_ROOT.is_dir():
        return UpdateResult("internal", "internal", error="bundled internal rules not found")
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        INTERNAL_RULES_ROOT,
        target,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    count = sum(1 for p in target.rglob("*") if p.is_file())
    return UpdateResult("internal", "internal", target, count)


def installed_at(root: Path) -> datetime | None:
    """Return the timestamp of the last successful install, or ``None``."""
    marker = root / MARKER_FILE
    if not marker.exists():
        return None
    try:
        stamp = datetime.fromisoformat(marker.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return stamp


def mark_installed(root: Path) -> None:
    """Record that a persistent install just completed successfully."""
    root.mkdir(parents=True, exist_ok=True)
    (root / MARKER_FILE).write_text(datetime.now(UTC).isoformat(), encoding="utf-8")


def is_fresh(root: Path, days: int) -> bool:
    """True if a successful install happened within ``days`` days."""
    stamp = installed_at(root)
    if stamp is None:
        return False
    return datetime.now(UTC) - stamp <= timedelta(days=days)


def _has_files(path: Path, suffixes: tuple[str, ...]) -> bool:
    if not path.exists():
        return False
    return any(
        item.is_file() and item.suffix.lower() in suffixes for item in path.rglob("*")
    )


def _has_iocs(path: Path) -> bool:
    if not path.exists():
        return False
    return any(item.is_file() and item.suffix.lower() == ".csv" for item in path.rglob("*"))


def component_status(settings: VindexSettings) -> dict[str, str]:
    """Status of each persistent component: ``ok``, ``stale`` or ``missing``.

    - ``ok``: content present and the install marker is within freshness days.
    - ``stale``: content present but the marker is missing or too old.
    - ``missing``: directory absent or without usable content.
    """

    days = settings.update.freshness_days
    fresh = is_fresh(persistent_root(settings), days)

    def status(has_content: bool, exists: bool) -> str:
        if not exists or not has_content:
            return "missing"
        return "ok" if fresh else "stale"

    return {
        "yara": status(
            _has_files(yara_dir(settings), YARA_SUFFIXES),
            yara_dir(settings).exists(),
        ),
        "sigma": status(
            _has_files(sigma_dir(settings), SIGMA_SUFFIXES),
            sigma_dir(settings).exists(),
        ),
        "hayabusa": status(
            _has_files(hayabusa_dir(settings), SIGMA_SUFFIXES),
            hayabusa_dir(settings).exists(),
        ),
        "iocs": status(_has_iocs(ioc_dir(settings)), ioc_dir(settings).exists()),
        # The internal bundle is copied from the package on every install; it
        # is never "stale", it is either present or missing.
        "internal": "ok" if _has_any_file(internal_dir(settings)) else "missing",
    }


def install_persistent(
    settings: VindexSettings,
    only: str = "all",
    auth_key: str | None = None,
) -> list[UpdateResult]:
    """Install rule sets, sources, IOC feeds and the internal bundle under
    the persistent directory (``~/.local/vindex`` by default).

    ``only`` selects what to install: ``base`` (YARA+Sigma), ``sources``
    (standard and configured extra repositories), ``feeds`` (IOC feeds),
    ``emergency`` (sources + feeds) or ``all`` (default, everything).
    The bundled internal rule packs are always (re)copied, regardless of
    ``only``. Returns one :class:`UpdateResult` per component.
    """

    if only not in ("all", "base", "sources", "feeds", "emergency"):
        raise VindexError("--only must be one of: base, sources, feeds, emergency, all")

    # Reuse the standard updater with destinations pointed at the persistent
    # directory so persistent installs get exactly the same content as a
    # repo-local `vindex update`, including extra sources.
    persistent_settings = settings.model_copy(deep=True)
    persistent_settings.update.yara_dest = str(yara_dir(settings))
    persistent_settings.update.sigma_dest = str(sigma_dir(settings))
    persistent_settings.update.hayabusa_dest = str(hayabusa_dir(settings))
    persistent_settings.update.extra_rules_dir = str(extra_dir(settings))
    persistent_settings.update.ioc_dir = str(ioc_dir(settings))

    results = UpdateRunner(persistent_settings).run(only=only, auth_key=auth_key)
    results.append(install_internal(settings))
    # Keep the local reverse-IOC directory available; its content is
    # user-maintained and is never touched by updates.
    whitelist_dir(settings).mkdir(parents=True, exist_ok=True)

    # Mark the install only when every requested component succeeded, so a
    # partial failure keeps proposing a re-download at the next startup.
    if results and all(result.ok for result in results):
        mark_installed(persistent_root(settings))

    return results

"""Persistent rules/IOC install under ``~/.local/vindex``.

Vindex can install the official YARA/Sigma rule sets and the IOC feeds into a
persistent user directory (``~/.local/vindex`` by default) so that ``vindex scan``
picks them up without re-downloading on every run.

At scan startup Vindex checks whether the persistent install exists and is fresh
(less than ``update.freshness_days`` days old, default one week); when it is
missing or stale it proposes a download, without blocking the scan.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from vindex.config import VindexSettings
from vindex.exceptions import VindexError
from vindex.ioc.feeds import FEEDS, update_feed
from vindex.rules.updater import RuleUpdater
from vindex.updater import UpdateResult, _count_rules

MARKER_FILE = ".vindex-installed"

# Sub-directories created under the persistent root.
PERSISTENT_YARA = "rules/yara"
PERSISTENT_SIGMA = "rules/sigma"
PERSISTENT_IOCS = "iocs"

YARA_SUFFIXES = (".yar", ".yara")
SIGMA_SUFFIXES = (".yml", ".yaml")


def persistent_root(settings: VindexSettings) -> Path:
    """Return the persistent install root (``~`` expanded)."""
    return Path(settings.update.persistent_dir).expanduser()


def yara_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_YARA


def sigma_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_SIGMA


def ioc_dir(settings: VindexSettings) -> Path:
    return persistent_root(settings) / PERSISTENT_IOCS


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

    root = persistent_root(settings)
    days = settings.update.freshness_days
    fresh = is_fresh(root, days)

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
        "iocs": status(_has_iocs(ioc_dir(settings)), ioc_dir(settings).exists()),
    }


def install_persistent(
    settings: VindexSettings,
    only: str = "all",
    auth_key: str | None = None,
) -> list[UpdateResult]:
    """Install base rules and IOC feeds into the persistent directory.

    ``only`` selects what to install: ``base`` (YARA+Sigma), ``feeds`` (IOC
    feeds) or ``all`` (both). Returns one :class:`UpdateResult` per component.
    """

    if only not in ("all", "base", "feeds"):
        raise VindexError("--only must be one of: base, feeds, all")

    results: list[UpdateResult] = []
    rule_updater = RuleUpdater()

    if only in ("all", "base"):
        yara_url = settings.update.yara_url or RuleUpdater.DEFAULT_YARA_URL
        sigma_url = settings.update.sigma_url or RuleUpdater.DEFAULT_SIGMA_URL

        try:
            path = rule_updater.update_yara(
                source_url=yara_url, dest_dir=yara_dir(settings)
            )
            results.append(
                UpdateResult("yara-base", "yara", path, _count_rules(path, "yara"))
            )
        except Exception as exc:  # report per component, keep going
            results.append(UpdateResult("yara-base", "yara", error=str(exc)))

        try:
            path = rule_updater.update_sigma(
                source_url=sigma_url, dest_dir=sigma_dir(settings)
            )
            results.append(
                UpdateResult("sigma-base", "sigma", path, _count_rules(path, "sigma"))
            )
        except Exception as exc:
            results.append(UpdateResult("sigma-base", "sigma", error=str(exc)))

    if only in ("all", "feeds"):
        target = ioc_dir(settings)
        target.mkdir(parents=True, exist_ok=True)
        for name in settings.update.feeds:
            if name not in FEEDS:
                results.append(
                    UpdateResult(
                        name,
                        "feed",
                        error=f"Feed sconosciuta {name!r}; usa `vindex update --list`",
                    )
                )
                continue
            try:
                path, count = update_feed(name, target, auth_key=auth_key)
                results.append(UpdateResult(name, "feed", path, count))
            except Exception as exc:
                results.append(UpdateResult(name, "feed", error=str(exc)))

    # Mark the install only when every requested component succeeded, so a
    # partial failure keeps proposing a re-download at the next startup.
    if results and all(result.ok for result in results):
        mark_installed(persistent_root(settings))

    return results

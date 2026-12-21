"""Automatic fingerprint of the scan engine used to key per-file caches.

``engine_version`` is deliberately not the application release version. It is
a deterministic content fingerprint of everything in the scanning engine that
can change findings for identical input:

* the Python source files of the scanning engine (``core``, ``rules``,
  ``ioc``, ``db`` plus the shared models and Sigma field mapping);
* the versions of the parsing/matching libraries (YARA, EVTX, Sigma, STIX2,
  pyahocorasick, YAML);
* the Python major/minor version;
* the cached raw-match payload format version.

Editing the engine code therefore invalidates cached file results
automatically. Changes to CLI, reports, docs, branding or the application
version do not; the release version is recorded separately as ``app_version``.
"""

from __future__ import annotations

import functools
import hashlib
import json
import sys
from importlib import metadata
from pathlib import Path

from vindex.core.scan_cache import CACHE_PAYLOAD_VERSION

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
_ENGINE_DIRS = ("core", "rules", "ioc", "db")
_ENGINE_FILES = ("models.py", "utils/mapping.py")
_PARSER_DISTRIBUTIONS = (
    "yara-python",
    "yara-x",
    "python-evtx",
    "pysigma",
    "stix2",
    "pyahocorasick",
    "PyYAML",
)
_HASH_DOMAIN = b"vindex-scan-engine-v1\0"


def _dependency_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for name in _PARSER_DISTRIBUTIONS:
        try:
            versions[name.lower()] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name.lower()] = "<absent>"
        except Exception:  # pragma: no cover - broken package metadata
            versions[name.lower()] = "<unknown>"
    versions["python"] = (
        f"{sys.implementation.name}-{sys.version_info.major}.{sys.version_info.minor}"
    )
    return versions


def _engine_sources(root: Path) -> list[Path]:
    sources: list[Path] = []
    for directory in _ENGINE_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            sources.append(path)
    for relative in _ENGINE_FILES:
        path = root / relative
        if path.is_file():
            sources.append(path)
    # Deterministic order independent of directory enumeration details.
    return sorted(set(sources), key=lambda path: path.relative_to(root).as_posix())


def engine_fingerprint(package_root: Path | None = None) -> str:
    """Compute the scan-engine fingerprint (SHA-256 hex digest)."""

    root = Path(package_root or _PACKAGE_ROOT)
    digest = hashlib.sha256()
    digest.update(_HASH_DOMAIN)
    digest.update(f"cache-payload:{CACHE_PAYLOAD_VERSION}\0".encode("utf-8"))
    deps = _dependency_versions()
    digest.update(
        json.dumps(deps, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    digest.update(b"\0sources\0")
    for path in _engine_sources(root):
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        try:
            data = path.read_bytes()
        except OSError:
            data = b"<missing>"
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
        digest.update(b"\0")
    return digest.hexdigest()


@functools.lru_cache(maxsize=1)
def compute_engine_version() -> str:
    """Return the cached scan-engine fingerprint for the running process."""

    return engine_fingerprint()


def clear_engine_version_cache() -> None:
    """Clear the memoized fingerprint (used by tests)."""

    compute_engine_version.cache_clear()

"""Chain-of-custody records: input manifest, run record and output digests.

Every input inventoried by a scan gets one manifest row (path, size, mtime,
SHA-256) with the action the scan took on it: ``scanned``, ``duplicate`` (byte
identical to an earlier input), ``skipped`` (not of the module's format) or
``error``. The run record (JSON) ties the manifest to the tool version, host,
command line, a digest of the effective configuration and the SHA-256 of every
output file the run produced, so a reviewer can verify the artifacts later.
"""

from __future__ import annotations

import csv
import getpass
import hashlib
import json
import platform
import socket
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.branding import __version__

MANIFEST_COLUMNS = [
    "path",
    "role",
    "module",
    "status",
    "size_bytes",
    "mtime_utc",
    "sha256",
    "duplicate_of",
    "detail",
]

_BLOCK = 1 << 20


def hash_file(path: Path) -> str | None:
    """SHA-256 of a file, read in 1 MiB blocks. ``None`` when unreadable."""

    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(_BLOCK), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


def _file_facts(path: Path) -> tuple[int | None, str | None]:
    try:
        stat = path.stat()
    except OSError:
        return None, None
    mtime = datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(timespec="seconds")
    return stat.st_size, mtime


@dataclass
class ManifestEntry:
    path: str
    role: str  # evidence | external_source | output
    module: str
    status: str  # scanned | duplicate | skipped | error | unreadable
    size_bytes: int | None = None
    mtime_utc: str | None = None
    sha256: str | None = None
    duplicate_of: str = ""
    detail: str = ""


class EvidenceManifest:
    """Collects manifest entries during a run and writes the custody files."""

    def __init__(self) -> None:
        self.entries: list[ManifestEntry] = []

    def add_file(
        self,
        path: Path,
        *,
        module: str,
        status: str = "scanned",
        role: str = "evidence",
        digest: str | None = None,
        duplicate_of: Path | None = None,
        detail: str = "",
        hash_it: bool = True,
    ) -> ManifestEntry:
        """Record one input file. Hashes it unless a digest is already known."""

        size, mtime = _file_facts(path)
        if digest is None and hash_it:
            digest = hash_file(path)
        entry = ManifestEntry(
            path=str(path),
            role=role,
            module=module,
            status=status if digest is not None or not hash_it else "unreadable",
            size_bytes=size,
            mtime_utc=mtime,
            sha256=digest,
            duplicate_of=str(duplicate_of) if duplicate_of is not None else "",
            detail=detail,
        )
        self.entries.append(entry)
        return entry

    def counts(self) -> dict[str, int]:
        return dict(Counter(entry.status for entry in self.entries))

    def write(
        self,
        directory: Path,
        stamp: str,
        *,
        run: dict[str, Any],
        artifacts: list[Path],
    ) -> dict[str, Path]:
        """Write ``scan_<stamp>.manifest.csv`` and ``scan_<stamp>.custody.json``.

        ``artifacts`` are the output files of the run; each is hashed and listed
        in the run record. The manifest CSV's own digest is stored there too.
        """

        directory.mkdir(parents=True, exist_ok=True)
        manifest_path = directory / f"scan_{stamp}.manifest.csv"
        record_path = directory / f"scan_{stamp}.custody.json"
        with manifest_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=MANIFEST_COLUMNS)
            writer.writeheader()
            for entry in self.entries:
                row = asdict(entry)
                writer.writerow({key: row.get(key, "") for key in MANIFEST_COLUMNS})

        outputs = []
        for artifact in artifacts:
            if artifact.exists():
                outputs.append(
                    {
                        "path": str(artifact),
                        "sha256": hash_file(artifact),
                        "size_bytes": artifact.stat().st_size,
                    }
                )

        record = {
            "tool": "vindex",
            "version": __version__,
            "host": socket.gethostname(),
            "operator": _operator(),
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "command": sys.argv,
            "generated_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            **run,
            "counts": self.counts(),
            "manifest": {
                "path": str(manifest_path),
                "sha256": hash_file(manifest_path),
                "entries": len(self.entries),
            },
            "artifacts": outputs,
        }
        record_path.write_text(
            json.dumps(record, indent=2, ensure_ascii=False, default=str) + "\n",
            encoding="utf-8",
        )
        return {"manifest": manifest_path, "record": record_path}


def _operator() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - no login name in some containers
        return ""


def config_digest(payload: dict[str, Any]) -> str:
    """Digest of the effective configuration (secrets are never written out)."""

    text = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

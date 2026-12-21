"""Per-file scan result cache shared by file, log and EVTX scanners.

The cache lives in the unified output database. A file is reused when its
module, path, SHA-256, executable version and rule-set version all match a row
from a completed scan; the raw per-file matches are stored compressed in that
row so the new scan can emit them without parsing or matching the file again.
"""

from __future__ import annotations

import hashlib
import json
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.models import RuleMatch

# Version of the compressed raw-match payload stored in ``file_scans``. Bump it
# (together with the decoder) whenever the payload layout changes; the scan
# engine fingerprint includes it so old cache rows stop matching.
CACHE_PAYLOAD_VERSION = 1


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: Path) -> str | None:
    """SHA-256 of a file in 1 MiB blocks, or None when unreadable."""

    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError:
        return None
    return digest.hexdigest()


def encode_matches(matches: list[RuleMatch]) -> bytes:
    payload = [
        {
            "rule_id": match.rule_id,
            "rule_type": match.rule_type,
            "rule_name": match.rule_name,
            "severity": match.severity,
            "tags": list(match.tags or []),
            "meta": match.meta,
            "matched_data": match.matched_data,
            "row_pk": match.row_pk,
            "row_index": match.row_index,
            "table": match.table,
            "origin": match.origin,
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
        }
        for match in matches
    ]
    raw = json.dumps(payload, default=str, separators=(",", ":")).encode("utf-8")
    return zlib.compress(raw)


def _parse_timestamp(value: Any) -> datetime:
    try:
        when = datetime.fromisoformat(value) if value else datetime.now(UTC)
    except (TypeError, ValueError):
        when = datetime.now(UTC)
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when


def decode_matches(blob: bytes, *, reused_from_scan: str | None = None) -> list[RuleMatch]:
    try:
        payload = json.loads(zlib.decompress(blob).decode("utf-8"))
    except (zlib.error, json.JSONDecodeError, UnicodeDecodeError):
        return []
    if not isinstance(payload, list):
        return []
    matches: list[RuleMatch] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        meta = item.get("meta")
        meta = dict(meta) if isinstance(meta, dict) else {}
        if reused_from_scan:
            meta["reused_from_scan"] = reused_from_scan
        matched = item.get("matched_data")
        tags = item.get("tags")
        matches.append(
            RuleMatch(
                rule_id=str(item.get("rule_id") or ""),
                rule_type=str(item.get("rule_type") or ""),
                rule_name=str(item.get("rule_name") or ""),
                severity=str(item.get("severity") or "INFO"),
                tags=[str(tag) for tag in tags] if isinstance(tags, list) else [],
                meta=meta,
                matched_data=matched if isinstance(matched, dict) else {},
                row_pk=item.get("row_pk"),
                row_index=item.get("row_index"),
                table=str(item.get("table") or ""),
                origin=str(item.get("origin") or ""),
                timestamp=_parse_timestamp(item.get("timestamp")),
            )
        )
    return matches


def match_from_finding_row(row: dict[str, Any], origin_scan_id: str) -> RuleMatch:
    """Convert a stored findings row (legacy cache fallback) back to a match."""

    def _loads(value: Any, default: Any) -> Any:
        if isinstance(value, (dict, list)):
            return value
        if not value:
            return default
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return default

    tags = _loads(row.get("tags"), [])
    meta = _loads(row.get("meta"), {})
    matched = _loads(row.get("matched_data"), {})
    if not isinstance(tags, list):
        tags = [tags]
    if not isinstance(meta, dict):
        meta = {}
    if not isinstance(matched, dict):
        matched = {}
    meta = dict(meta)
    if origin_scan_id:
        meta["reused_from_scan"] = origin_scan_id
    return RuleMatch(
        rule_id=str(row.get("rule_id") or ""),
        rule_type=str(row.get("rule_type") or ""),
        rule_name=str(row.get("rule_name") or ""),
        severity=str(row.get("severity") or "INFO"),
        tags=[str(tag) for tag in tags],
        meta=meta,
        matched_data=matched,
        row_pk=row.get("row_pk"),
        table=str(row.get("table_name") or ""),
        origin=str(row.get("origin") or "files"),
        timestamp=_parse_timestamp(row.get("timestamp")),
    )


class FileScanCache:
    """Cache façade for one scan/module against the unified output DB."""

    def __init__(
        self,
        db: Any | None,
        scan_id: str,
        module: str,
        engine_version: str,
        rules_version: str,
    ) -> None:
        self.db = db
        self.scan_id = scan_id
        self.module = module
        self.engine_version = engine_version
        self.rules_version = rules_version
        self.hits = 0

    @property
    def enabled(self) -> bool:
        return (
            self.db is not None
            and bool(self.scan_id)
            and bool(self.engine_version)
            and bool(self.rules_version)
        )

    def lookup(self, path: Path, sha256: str) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        try:
            return self.db.lookup_file_scan(
                str(path),
                sha256,
                self.engine_version,
                self.rules_version,
                module=self.module,
            )
        except Exception:  # pragma: no cover - cache is best effort
            return None

    def reuse(self, path: Path, sha256: str) -> tuple[list[RuleMatch], int] | None:
        """Load and record a cache hit, or return None when it cannot be reused."""

        cached = self.lookup(path, sha256)
        if cached is None:
            return None
        matches = self._load_matches(path, cached)
        if matches is None:
            return None
        rows_scanned = int(cached.get("rows_scanned") or 0)
        origin_scan = str(cached.get("scan_id") or "")
        self.record(
            path,
            sha256,
            matches,
            rows_scanned=rows_scanned,
            reused_from_scan=origin_scan or None,
        )
        self.hits += 1
        return matches, rows_scanned

    def record(
        self,
        path: Path,
        sha256: str,
        matches: list[RuleMatch],
        *,
        rows_scanned: int,
        reused_from_scan: str | None = None,
    ) -> None:
        if not self.enabled:
            return
        blob = None if reused_from_scan else encode_matches(matches)
        try:
            self.db.record_file_scan(
                self.scan_id,
                str(path),
                sha256,
                self.engine_version,
                self.rules_version,
                module=self.module,
                reused_from_scan=reused_from_scan,
                findings_count=len(matches),
                rows_scanned=rows_scanned,
                matches_blob=blob,
            )
        except Exception:  # pragma: no cover - cache is best effort
            return

    def _load_matches(
        self, path: Path, cached: dict[str, Any]
    ) -> list[RuleMatch] | None:
        scan_id = str(cached.get("scan_id") or "")
        path_text = str(path)
        visited: set[str] = set()
        while scan_id and scan_id not in visited:
            visited.add(scan_id)
            try:
                blob = self.db.get_file_scan_matches(scan_id, self.module, path_text)
            except Exception:  # pragma: no cover - cache is best effort
                blob = None
            if blob is not None:
                return decode_matches(blob, reused_from_scan=scan_id)
            if self.module == "files":
                try:
                    rows = self.db.get_file_findings(
                        scan_id, path_text, module="files"
                    )
                except Exception:  # pragma: no cover - cache is best effort
                    rows = []
                return [match_from_finding_row(row, scan_id) for row in rows]
            try:
                row = self.db.get_file_scan(scan_id, self.module, path_text)
            except Exception:  # pragma: no cover - cache is best effort
                row = None
            if row is None:
                return None
            scan_id = str(row.get("reused_from_scan") or "")
        return None

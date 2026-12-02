"""IOC loader: CSV, MISP JSON, STIX2 bundles, and directory scans."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from vindex.exceptions import IOCError
from vindex.ioc.models import IOCEntry, IOCType


class IOCLoader:
    """Loads IOCs from CSV, MISP JSON exports, and STIX2 bundles."""

    @staticmethod
    def load_csv(path: str | Path) -> list[IOCEntry]:
        """Load IOCs from CSV: type,value,source,tags,severity,meta_json."""

        entries: list[IOCEntry] = []
        with open(path, encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                entries.append(
                    IOCEntry(
                        type=str(row.get("type", "")).strip(),
                        value=str(row.get("value", "")).strip(),
                        source=str(row.get("source", str(path))),
                        tags=[t.strip() for t in str(row.get("tags", "")).split(",") if t.strip()],
                        severity=str(row.get("severity", "MEDIUM")).upper(),
                        meta=json.loads(row.get("meta_json") or "{}"),
                    )
                )
        return entries

    @staticmethod
    def load_misp_json(path: str | Path) -> list[IOCEntry]:
        """Load IOCs from a MISP events JSON export."""

        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)

        entries: list[IOCEntry] = []
        events = data if isinstance(data, list) else data.get("Event", data.get("events", []))
        if isinstance(events, dict):
            events = [events]

        for event in events:
            event_id = str(event.get("id", event.get("uuid", "unknown")))
            source = f"misp:/event/{event_id}"
            for attr in event.get("Attribute", []) or []:
                attr_type = str(attr.get("type", "")).lower()
                value = str(attr.get("value", ""))
                if not value:
                    continue
                ioc_type = _misp_type_to_ioc(attr_type)
                entries.append(
                    IOCEntry(
                        type=ioc_type,
                        value=value,
                        source=source,
                        tags=[t.strip() for t in str(attr.get("tags", "")).split(",") if t.strip()],
                        severity="MEDIUM",
                        meta={"misp_attribute": attr},
                    )
                )
        return entries

    @staticmethod
    def load_stix2(path: str | Path) -> list[IOCEntry]:
        """Load IOCs from a STIX2 bundle (indicator objects)."""

        try:
            import stix2  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise IOCError("stix2 is not installed. Install it with `pip install stix2`.") from exc

        with open(path, encoding="utf-8") as fh:
            bundle = stix2.parse(fh.read(), version="2.1")

        entries: list[IOCEntry] = []
        for obj in bundle.objects:
            if getattr(obj, "type", None) != "indicator":
                continue
            pattern = str(getattr(obj, "pattern", "") or "")
            if not pattern:
                continue
            ioc_type = _stix_pattern_type(pattern)
            entries.append(
                IOCEntry(
                    type=ioc_type,
                    value=pattern,
                    source=f"stix2:{getattr(obj, 'id', 'unknown')}",
                    tags=list(getattr(obj, "labels", []) or []),
                    severity="MEDIUM",
                    meta={"stix_id": getattr(obj, "id", "")},
                )
            )
        return entries

    @staticmethod
    def load_directory(directory: str | Path) -> list[IOCEntry]:
        """Load all IOC files found in a directory (csv/json)."""

        entries: list[IOCEntry] = []
        base = Path(directory)
        if not base.exists():
            return entries
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            suffix = path.suffix.lower()
            try:
                if suffix == ".csv":
                    entries.extend(IOCLoader.load_csv(path))
                elif suffix in (".json", ".misp"):
                    entries.extend(IOCLoader.load_misp_json(path))
                elif suffix == ".stix":
                    entries.extend(IOCLoader.load_stix2(path))
            except Exception:
                # best-effort: skip malformed files
                continue
        return entries


def _misp_type_to_ioc(misp_type: str) -> str:
    mapping = {
        "md5": IOCType.HASH_MD5,
        "sha1": IOCType.HASH_SHA1,
        "sha256": IOCType.HASH_SHA256,
        "ip-src": IOCType.IPV4,
        "ip-dst": IOCType.IPV4,
        "ipv6": IOCType.IPV6,
        "domain": IOCType.DOMAIN,
        "hostname": IOCType.DOMAIN,
        "url": IOCType.URL,
        "filename": IOCType.FILENAME,
        "email": IOCType.EMAIL,
        "user-agent": IOCType.USER_AGENT,
        "user_agent": IOCType.USER_AGENT,
        "useragent": IOCType.USER_AGENT,
        "regex": IOCType.REGEX,
    }
    return mapping.get(misp_type, IOCType.REGEX)


def _stix_pattern_type(pattern: str) -> str:
    p = pattern.lower()
    if "file:hashes.'MD5'" in p:
        return IOCType.HASH_MD5
    if "file:hashes.'SHA-256'" in p or "file:hashes.'SHA256'" in p:
        return IOCType.HASH_SHA256
    if "ipv4-addr:value" in p:
        return IOCType.IPV4
    if "ipv6-addr:value" in p:
        return IOCType.IPV6
    if "domain-name:value" in p:
        return IOCType.DOMAIN
    if "url:value" in p:
        return IOCType.URL
    return IOCType.REGEX


def load_configured(config: object) -> list[IOCEntry]:
    """Load every IOC source declared in an ``iocs`` configuration block.

    Used by the main scanner and by log-scan worker processes, so both build
    the same matcher without duplicating the source list.
    """

    entries: list[IOCEntry] = []
    for directory in getattr(config, "dirs", []) or []:
        entries.extend(IOCLoader.load_directory(directory))
    sources = (
        (getattr(config, "csv_files", []) or [], IOCLoader.load_csv),
        (getattr(config, "misp_files", []) or [], IOCLoader.load_misp_json),
        (getattr(config, "stix_files", []) or [], IOCLoader.load_stix2),
    )
    for files, loader in sources:
        for file_path in files:
            if Path(file_path).expanduser().exists():
                entries.extend(loader(file_path))
    return entries

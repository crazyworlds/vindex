"""IOC loader: CSV, MISP JSON, STIX2 bundles, and directory scans."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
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


# -- reverse IOCs (allowlist) ------------------------------------------------

_WHITELIST_TYPES = frozenset(
    {
        IOCType.HASH_MD5,
        IOCType.HASH_SHA1,
        IOCType.HASH_SHA256,
        IOCType.IPV4,
        IOCType.IPV6,
        IOCType.DOMAIN,
        IOCType.URL,
        IOCType.FILENAME,
        IOCType.EMAIL,
        IOCType.USER_AGENT,
        IOCType.CIDR,
        IOCType.REGEX,
    }
)
_WHITELIST_TYPE_ALIASES = {
    "md5": IOCType.HASH_MD5,
    "sha1": IOCType.HASH_SHA1,
    "sha256": IOCType.HASH_SHA256,
    "ip": IOCType.IPV4,
    "ipv4": IOCType.IPV4,
    "ipv6": IOCType.IPV6,
    "cidr": IOCType.CIDR,
    "domain": IOCType.DOMAIN,
    "hostname": IOCType.DOMAIN,
    "url": IOCType.URL,
    "filename": IOCType.FILENAME,
    "email": IOCType.EMAIL,
    "user_agent": IOCType.USER_AGENT,
    "user-agent": IOCType.USER_AGENT,
    "useragent": IOCType.USER_AGENT,
    "regex": IOCType.REGEX,
}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_PLAIN_WHITELIST_SUFFIXES = frozenset(
    {"", ".txt", ".lst", ".list", ".allow", ".whitelist"}
)


def _infer_ioc_type(value: str) -> str:
    """Best-effort IOC type for a plain allowlist value."""

    text = value.strip()
    try:
        address = ipaddress.ip_address(text)
        return IOCType.IPV4 if address.version == 4 else IOCType.IPV6
    except ValueError:
        pass
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=False)
            return IOCType.CIDR
        except ValueError:
            pass
    lowered = text.lower()
    if lowered.startswith(("http://", "https://")):
        return IOCType.URL
    if _HEX_RE.match(text):
        if len(text) == 32:
            return IOCType.HASH_MD5
        if len(text) == 40:
            return IOCType.HASH_SHA1
        if len(text) == 64:
            return IOCType.HASH_SHA256
    if "@" in text and " " not in text:
        return IOCType.EMAIL
    return IOCType.DOMAIN


def _split_typed_value(text: str) -> tuple[str | None, str]:
    """Split an optional ``type:value`` prefix from an allowlist entry."""

    if ":" in text:
        prefix, rest = text.split(":", 1)
        key = prefix.strip().lower()
        if key in _WHITELIST_TYPES:
            return key, rest.strip()
        canonical = _WHITELIST_TYPE_ALIASES.get(key)
        if canonical:
            return canonical, rest.strip()
    return None, text.strip()


def _whitelist_entry(value: str, ioc_type: str | None, source: str) -> IOCEntry | None:
    text = value.strip()
    if not text:
        return None
    return IOCEntry(
        type=ioc_type or _infer_ioc_type(text),
        value=text,
        source=source,
        tags=["whitelist"],
        severity="INFO",
    )


def _normalize_csv_entries(entries: list[IOCEntry], path: Path) -> list[IOCEntry]:
    normalized: list[IOCEntry] = []
    for entry in entries:
        if not entry.value:
            continue
        if not entry.type:
            entry.type = _infer_ioc_type(entry.value)
        if not entry.source or entry.source == str(path):
            entry.source = f"whitelist:{path}"
        entry.tags = [*entry.tags, "whitelist"] if "whitelist" not in entry.tags else entry.tags
        entry.severity = "INFO"
        normalized.append(entry)
    return normalized


class WhitelistLoader:
    """Loads reverse IOCs (allowlist entries) from files, directories and inline values.

    Accepted formats mirror the IOC feeds: CSV with the same
    ``type,value,...`` schema, MISP JSON, STIX2, and plain-text files with one
    indicator per line (optional ``type:value`` prefix, ``#`` comments).
    """

    @staticmethod
    def load_plain(path: str | Path) -> list[IOCEntry]:
        entries: list[IOCEntry] = []
        source = f"whitelist:{path}"
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    ioc_type, value = _split_typed_value(line)
                    entry = _whitelist_entry(value, ioc_type, source)
                    if entry is not None:
                        entries.append(entry)
        except OSError:
            return entries
        return entries

    @staticmethod
    def load_file(path: str | Path) -> list[IOCEntry]:
        p = Path(path).expanduser()
        suffix = p.suffix.lower()
        try:
            if suffix == ".csv":
                return _normalize_csv_entries(IOCLoader.load_csv(p), p)
            if suffix in (".json", ".misp"):
                return _normalize_csv_entries(IOCLoader.load_misp_json(p), p)
            if suffix == ".stix":
                return _normalize_csv_entries(IOCLoader.load_stix2(p), p)
        except Exception:
            return []
        return WhitelistLoader.load_plain(p)

    @staticmethod
    def load_directory(directory: str | Path) -> list[IOCEntry]:
        entries: list[IOCEntry] = []
        base = Path(directory).expanduser()
        if not base.exists():
            return entries
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            suffix = path.suffix.lower()
            if suffix in (".csv", ".json", ".misp", ".stix"):
                entries.extend(WhitelistLoader.load_file(path))
            elif suffix in _PLAIN_WHITELIST_SUFFIXES:
                entries.extend(WhitelistLoader.load_plain(path))
        return entries


def load_configured_whitelist(config: object) -> list[IOCEntry]:
    """Load reverse IOCs (allowlist) from the ``iocs`` configuration block."""

    entries: list[IOCEntry] = []
    for directory in getattr(config, "whitelist_dirs", []) or []:
        entries.extend(WhitelistLoader.load_directory(directory))
    for file_path in getattr(config, "whitelist_files", []) or []:
        path = Path(file_path).expanduser()
        if path.is_dir():
            entries.extend(WhitelistLoader.load_directory(path))
        elif path.exists():
            entries.extend(WhitelistLoader.load_file(path))
    for item in getattr(config, "whitelist", []) or []:
        text = str(item).strip()
        if not text:
            continue
        ioc_type, value = _split_typed_value(text)
        entry = _whitelist_entry(value, ioc_type, "whitelist")
        if entry is not None:
            entries.append(entry)
    return entries

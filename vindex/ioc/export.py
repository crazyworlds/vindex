"""Export indicators of compromise extracted from scan findings.

The exporter consumes the findings produced by a Vindex scan (JSONL/JSON or
:class:`~vindex.models.RuleMatch` objects) and turns them into a de-duplicated
set of :class:`~vindex.ioc.models.IOCEntry` values that can be fed to
containment tooling:

* ``csv`` — the normalized IOC schema understood by
  :class:`~vindex.ioc.loader.IOCLoader` (``type,value,source,tags,severity,
  meta_json``), usable as an IOC feed in a follow-up scan;
* ``stix2`` — a STIX 2.1 bundle of indicator objects (no external dependency);
* ``firewall`` — a plain blocklist (IPs/CIDRs/domains, one per line) for
  firewall, DNS or proxy blocklists.

Indicators are collected from dedicated IOC findings and from structured
fields commonly populated by file, log, EVTX and database modules (attacker
source addresses, C2 domains/hosts and file hashes such as webshell SHA-256s).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from vindex.ioc.feeds import write_csv
from vindex.ioc.models import IOCEntry, IOCType

__all__ = [
    "EXPORT_FORMATS",
    "classify_indicator",
    "extract_iocs",
    "extract_iocs_from_findings",
    "export_csv",
    "export_firewall",
    "export_stix2",
    "load_findings",
    "render_csv",
    "render_firewall_blocklist",
    "render_stix2",
    "write_export",
]

EXPORT_FORMATS = ("csv", "stix2", "firewall")

_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Type aliases used by feeds, MISP, rules and hand-written reports.
_TYPE_ALIASES: dict[str, str] = {
    "ip": IOCType.IPV4,
    "ipv4": IOCType.IPV4,
    "ipv4-addr": IOCType.IPV4,
    "ip:port": IOCType.IPV4,
    "ipv6": IOCType.IPV6,
    "ipv6-addr": IOCType.IPV6,
    "cidr": IOCType.CIDR,
    "network": IOCType.CIDR,
    "domain": IOCType.DOMAIN,
    "hostname": IOCType.DOMAIN,
    "fqdn": IOCType.DOMAIN,
    "domain-name": IOCType.DOMAIN,
    "url": IOCType.URL,
    "uri": IOCType.URL,
    "md5": IOCType.HASH_MD5,
    "hash_md5": IOCType.HASH_MD5,
    "sha1": IOCType.HASH_SHA1,
    "hash_sha1": IOCType.HASH_SHA1,
    "sha-1": IOCType.HASH_SHA1,
    "sha256": IOCType.HASH_SHA256,
    "hash_sha256": IOCType.HASH_SHA256,
    "sha-256": IOCType.HASH_SHA256,
    "filename": IOCType.FILENAME,
    "file": IOCType.FILENAME,
    "email": IOCType.EMAIL,
    "email-addr": IOCType.EMAIL,
    "user_agent": IOCType.USER_AGENT,
    "user-agent": IOCType.USER_AGENT,
    "regex": IOCType.REGEX,
}

# Normalized key sets (see ``_norm_key``): keys whose value is an IP/CIDR,
# domain/host, URL or hash respectively. Only structured fields are inspected,
# so arbitrary file paths are never mistaken for domains.
_IP_KEYS = frozenset(
    {
        "ip",
        "ipaddress",
        "ipaddr",
        "ipv4",
        "ipv6",
        "cidr",
        "network",
        "remoteaddr",
        "remoteip",
        "remoteaddress",
        "remotehost",
        "clientip",
        "clientaddr",
        "clientaddress",
        "srcip",
        "sourceip",
        "srcaddr",
        "saddr",
        "sourceaddress",
        "attackerip",
        "attackeraddr",
        "attacker",
        "dstip",
        "destip",
        "destinationip",
        "dstaddr",
        "daddr",
        "destinationaddress",
        "serverip",
        "peerip",
        "hostip",
        "ipdst",
        "ipsrc",
        "endpointip",
    }
)
_DOMAIN_KEYS = frozenset(
    {
        "domain",
        "domainname",
        "fqdn",
        "hostname",
        "host",
        "hostnamed",
        "c2",
        "c2domain",
        "c2host",
        "query",
        "dnsquery",
        "dnsquestion",
        "sni",
        "tlssni",
        "servername",
        "site",
        "remotehostname",
    }
)
_URL_KEYS = frozenset(
    {
        "url",
        "uri",
        "link",
        "requesturl",
        "requesturi",
        "fullurl",
        "urlhost",
    }
)
_HASH_KEYS = frozenset(
    {
        "md5",
        "sha1",
        "sha256",
        "hash",
        "hashmd5",
        "hashsha1",
        "hashsha256",
        "filehash",
        "filehashes",
        "checksum",
        "digest",
    }
)

_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])"
)
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![\w:])")
_HASH_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,64}(?![0-9a-fA-F])")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(key).lower())


def _strip_value(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().strip("\"'").strip()


def _extract_ip(value: Any) -> tuple[str, str] | None:
    """Return ``(ioc_type, canonical_ip)`` for an IP value (ports stripped)."""

    text = _strip_value(value)
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.is_unspecified or address == ipaddress.ip_address("255.255.255.255"):
        return None
    ioc_type = IOCType.IPV4 if address.version == 4 else IOCType.IPV6
    return ioc_type, str(address)


def _extract_cidr(value: Any) -> str | None:
    text = _strip_value(value)
    if not text or "/" not in text:
        return None
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if network.num_addresses <= 1:
        return None
    return str(network)


def _extract_domain(value: Any) -> str | None:
    text = _strip_value(value)
    if not text:
        return None
    if "://" in text:
        try:
            host = urlsplit(text).hostname
        except ValueError:
            return None
        if not host:
            return None
        text = host
    if "@" in text:
        # Do not treat a full e-mail address as a domain field.
        return None
    text = text.rstrip(".").lower()
    if text.startswith("[") and "]" in text:
        return None
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    if not _DOMAIN_RE.match(text):
        return None
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    return None


def _extract_url(value: Any) -> str | None:
    text = _strip_value(value)
    if not text:
        return None
    match = _URL_RE.match(text)
    return match.group(0) if match else None


def _extract_hash(value: Any) -> tuple[str, str] | None:
    text = _strip_value(value).lower()
    if not re.fullmatch(r"[0-9a-f]+", text):
        return None
    if len(text) == 32:
        return IOCType.HASH_MD5, text
    if len(text) == 40:
        return IOCType.HASH_SHA1, text
    if len(text) == 64:
        return IOCType.HASH_SHA256, text
    return None


def classify_indicator(value: Any) -> tuple[str, str] | None:
    """Best-effort ``(ioc_type, normalized_value)`` for a free-form indicator."""

    text = _strip_value(value)
    if not text:
        return None
    url = _extract_url(text)
    if url:
        return IOCType.URL, url
    host = _extract_ip(text)
    if host:
        return host
    cidr = _extract_cidr(text)
    if cidr:
        return IOCType.CIDR, cidr
    hashed = _extract_hash(text)
    if hashed:
        return hashed
    if _EMAIL_RE.match(text):
        return IOCType.EMAIL, text.lower()
    domain = _extract_domain(text)
    if domain:
        return IOCType.DOMAIN, domain
    return None


def _normalize_ioc_type(raw: Any) -> str | None:
    key = str(raw or "").strip().lower()
    if not key:
        return None
    if key in _TYPE_ALIASES:
        return _TYPE_ALIASES[key]
    return _TYPE_ALIASES.get(key.replace(" ", "_"))


def _severity_max(current: str, candidate: str) -> str:
    a = current.upper() if current else "MEDIUM"
    b = candidate.upper() if candidate else "MEDIUM"
    return b if _SEVERITY_RANK.get(b, 2) > _SEVERITY_RANK.get(a, 2) else a


class _Collector:
    """De-duplicates extracted indicators, merging tags and severity."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], IOCEntry] = {}
        self._order: list[tuple[str, str]] = []

    def add(
        self,
        ioc_type: str,
        value: str,
        *,
        source: str,
        tags: Iterable[str] = (),
        severity: str = "MEDIUM",
        meta: Mapping[str, Any] | None = None,
    ) -> None:
        if not ioc_type or not value:
            return
        key = (ioc_type, value.lower())
        entry = self._entries.get(key)
        clean_tags = [str(tag) for tag in tags if tag not in (None, "")]
        if entry is None:
            entry = IOCEntry(
                type=ioc_type,
                value=value,
                source=source or "vindex",
                tags=list(dict.fromkeys(clean_tags)),
                severity=(severity or "MEDIUM").upper(),
                meta=dict(meta or {}),
            )
            self._entries[key] = entry
            self._order.append(key)
            return
        for tag in clean_tags:
            if tag not in entry.tags:
                entry.tags.append(tag)
        entry.severity = _severity_max(entry.severity, severity)
        if not entry.source and source:
            entry.source = source
        if meta:
            for meta_key, meta_value in meta.items():
                if entry.meta.get(meta_key) in (None, "", [], {}):
                    entry.meta[meta_key] = meta_value

    def entries(self) -> list[IOCEntry]:
        return [self._entries[key] for key in self._order]


def _field_value(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _finding_payload(finding: Any) -> dict[str, Any]:
    """Normalize a ``RuleMatch`` or JSON finding dict into a plain dict."""

    meta = _field_value(finding, "meta", None) or {}
    if not isinstance(meta, Mapping):
        meta = {}
    matched = _field_value(finding, "matched_data", None) or {}
    if not isinstance(matched, Mapping):
        matched = {"value": matched}
    row_data = _field_value(finding, "row_data", None)
    if row_data is None:
        row_data = meta.get("row_data")
    return {
        "rule_id": str(_field_value(finding, "rule_id", "") or ""),
        "rule_type": str(_field_value(finding, "rule_type", "") or ""),
        "rule_name": str(_field_value(finding, "rule_name", "") or ""),
        "severity": str(_field_value(finding, "severity", "") or "MEDIUM").upper(),
        "tags": list(_field_value(finding, "tags", []) or []),
        "meta": dict(meta),
        "matched_data": dict(matched) if isinstance(matched, Mapping) else {},
        "row_data": row_data if isinstance(row_data, Mapping) else None,
        "origin": str(_field_value(finding, "origin", "") or ""),
        "table": str(_field_value(finding, "table", "") or ""),
        "timestamp": str(_field_value(finding, "timestamp", "") or ""),
        "row_pk": _field_value(finding, "row_pk", None),
    }


def _add_indicator(
    collector: _Collector,
    ioc_type: str,
    value: Any,
    *,
    source: str,
    tags: Iterable[str],
    severity: str,
    meta: Mapping[str, Any],
    matched_field: str = "",
) -> None:
    """Parse ``value`` according to ``ioc_type`` and record it."""

    normalized_type = _normalize_ioc_type(ioc_type) or ioc_type
    text = _strip_value(value)
    if not text:
        return
    entry_meta = dict(meta)
    if matched_field:
        entry_meta.setdefault("matched_field", matched_field)

    if normalized_type == IOCType.IPV4 or normalized_type == IOCType.IPV6:
        parsed = _extract_ip(text)
        if parsed:
            collector.add(
                parsed[0],
                parsed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta=entry_meta,
            )
            return
    if normalized_type == IOCType.CIDR:
        cidr = _extract_cidr(text)
        if cidr:
            collector.add(
                IOCType.CIDR,
                cidr,
                source=source,
                tags=tags,
                severity=severity,
                meta=entry_meta,
            )
            return
    if normalized_type == IOCType.DOMAIN:
        domain = _extract_domain(text)
        if domain:
            collector.add(
                IOCType.DOMAIN,
                domain,
                source=source,
                tags=tags,
                severity=severity,
                meta=entry_meta,
            )
            return
    if normalized_type == IOCType.URL:
        url = _extract_url(text)
        if not url:
            return
        collector.add(
            IOCType.URL,
            url,
            source=source,
            tags=tags,
            severity=severity,
            meta=entry_meta,
        )
        host = _extract_domain(url)
        if host:
            collector.add(
                IOCType.DOMAIN,
                host,
                source=source,
                tags=tags,
                severity=severity,
                meta=entry_meta,
            )
        return
    if normalized_type in (
        IOCType.HASH_MD5,
        IOCType.HASH_SHA1,
        IOCType.HASH_SHA256,
    ):
        hashed = _extract_hash(text)
        if hashed:
            collector.add(
                hashed[0],
                hashed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta=entry_meta,
            )
        return
    if normalized_type == IOCType.EMAIL:
        if _EMAIL_RE.match(text):
            collector.add(
                IOCType.EMAIL,
                text.lower(),
                source=source,
                tags=tags,
                severity=severity,
                meta=entry_meta,
            )
        return
    if normalized_type in (IOCType.FILENAME, IOCType.USER_AGENT, IOCType.REGEX):
        collector.add(
            normalized_type,
            text,
            source=source,
            tags=tags,
            severity=severity,
            meta=entry_meta,
        )
        return
    # Unknown declared type: fall back to free-form classification.
    classified = classify_indicator(text)
    if classified:
        collector.add(
            classified[0],
            classified[1],
            source=source,
            tags=tags,
            severity=severity,
            meta=entry_meta,
        )


def _walk_fields(
    collector: _Collector,
    obj: Any,
    *,
    source: str,
    tags: list[str],
    severity: str,
    meta: Mapping[str, Any],
    context_key: str = "",
) -> None:
    """Recursively inspect structured fields for IP/domain/URL/hash values."""

    if isinstance(obj, Mapping):
        # Nested hash containers like {"hashes": {"SHA256": "..."}} are common.
        for key, value in obj.items():
            _walk_fields(
                collector,
                value,
                source=source,
                tags=tags,
                severity=severity,
                meta=meta,
                context_key=_norm_key(key),
            )
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            _walk_fields(
                collector,
                item,
                source=source,
                tags=tags,
                severity=severity,
                meta=meta,
                context_key=context_key,
            )
        return
    if obj is None or isinstance(obj, (bool, int, float)):
        return
    if not isinstance(obj, str):
        return
    if not obj.strip():
        return
    key = context_key
    if key in _IP_KEYS:
        if "/" in obj:
            cidr = _extract_cidr(obj)
            if cidr:
                collector.add(
                    IOCType.CIDR,
                    cidr,
                    source=source,
                    tags=tags,
                    severity=severity,
                    meta={**meta, "matched_field": key},
                )
                return
        parsed = _extract_ip(obj)
        if parsed:
            collector.add(
                parsed[0],
                parsed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta={**meta, "matched_field": key},
            )
            return
    if key in _DOMAIN_KEYS:
        domain = _extract_domain(obj)
        if domain:
            collector.add(
                IOCType.DOMAIN,
                domain,
                source=source,
                tags=tags,
                severity=severity,
                meta={**meta, "matched_field": key},
            )
            return
    if key in _URL_KEYS:
        url = _extract_url(obj)
        if url:
            collector.add(
                IOCType.URL,
                url,
                source=source,
                tags=tags,
                severity=severity,
                meta={**meta, "matched_field": key},
            )
            host = _extract_domain(url)
            if host:
                collector.add(
                    IOCType.DOMAIN,
                    host,
                    source=source,
                    tags=tags,
                    severity=severity,
                    meta={**meta, "matched_field": key},
                )
            return
    if key in _HASH_KEYS or key.endswith(("md5", "sha1", "sha256", "filehash")):
        hashed = _extract_hash(obj)
        if hashed:
            collector.add(
                hashed[0],
                hashed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta={**meta, "matched_field": key},
            )
            return


def _scan_free_text(
    collector: _Collector,
    text: str,
    *,
    source: str,
    tags: list[str],
    severity: str,
    meta: Mapping[str, Any],
) -> None:
    """Extract network indicators embedded in matched content (log lines)."""

    if not text or len(text) > 8192:
        return
    for match in _URL_RE.finditer(text):
        url = match.group(0)
        collector.add(
            IOCType.URL,
            url,
            source=source,
            tags=tags,
            severity=severity,
            meta=meta,
        )
        host = _extract_domain(url)
        if host:
            collector.add(
                IOCType.DOMAIN,
                host,
                source=source,
                tags=tags,
                severity=severity,
                meta=meta,
            )
    for match in _IPV4_RE.finditer(text):
        parsed = _extract_ip(match.group(0))
        if parsed:
            collector.add(
                parsed[0],
                parsed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta=meta,
            )
    for match in _IPV6_RE.finditer(text):
        parsed = _extract_ip(match.group(0))
        if parsed:
            collector.add(
                parsed[0],
                parsed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta=meta,
            )
    for match in _HASH_RE.finditer(text):
        hashed = _extract_hash(match.group(0))
        if hashed:
            collector.add(
                hashed[0],
                hashed[1],
                source=source,
                tags=tags,
                severity=severity,
                meta=meta,
            )


def extract_iocs_from_findings(findings: Iterable[Any]) -> list[IOCEntry]:
    """Extract de-duplicated indicators from scan findings.

    ``findings`` can be JSONL-style dictionaries or :class:`RuleMatch`
    objects. Dedicated IOC findings contribute their typed indicator; other
    findings contribute structured IP/domain/hash fields and network
    indicators embedded in captured evidence.
    """

    collector = _Collector()
    for finding in findings:
        payload = _finding_payload(finding)
        rule_id = payload["rule_id"]
        rule_type = payload["rule_type"]
        rule_name = payload["rule_name"]
        severity = payload["severity"]
        tags = [str(tag) for tag in payload["tags"] if tag not in (None, "")]
        meta = payload["meta"]
        matched = payload["matched_data"]
        row_data = payload["row_data"]

        finding_meta: dict[str, Any] = {}
        for key in ("rule_id", "rule_type", "rule_name", "origin", "table", "timestamp"):
            if payload.get(key):
                finding_meta[key] = payload[key]
        source = str(meta.get("source") or f"finding:{rule_id or rule_name or 'unknown'}")

        is_ioc = (
            rule_type.upper() == "IOC"
            or rule_id.startswith("ioc:")
            or bool(meta.get("ioc_value"))
        )
        if is_ioc:
            ioc_type = str(meta.get("ioc_type") or "")
            ioc_value = str(meta.get("ioc_value") or "")
            if not ioc_type or not ioc_value:
                pieces = rule_id.split(":", 2)
                if len(pieces) == 3:
                    ioc_type = ioc_type or pieces[1]
                    ioc_value = ioc_value or pieces[2]
            if not ioc_value:
                ioc_value = rule_name
            ioc_tags = meta.get("ioc_tags")
            if isinstance(ioc_tags, (list, tuple)):
                tags = list(dict.fromkeys([*tags, *(str(t) for t in ioc_tags)]))
            entry_meta = dict(finding_meta)
            if meta.get("matched_column"):
                entry_meta["matched_field"] = str(meta["matched_column"])
            if meta.get("ioc_meta"):
                entry_meta["feed_meta"] = meta["ioc_meta"]
            if ioc_value:
                if _normalize_ioc_type(ioc_type):
                    _add_indicator(
                        collector,
                        ioc_type,
                        ioc_value,
                        source=source,
                        tags=tags,
                        severity=severity,
                        meta=entry_meta,
                    )
                else:
                    classified = classify_indicator(ioc_value)
                    if classified:
                        collector.add(
                            classified[0],
                            classified[1],
                            source=source,
                            tags=tags,
                            severity=severity,
                            meta=entry_meta,
                        )

        # File findings use the content hash as primary key (row_pk) so a
        # webshell hash is recoverable even when meta.sha256 is absent.
        pk_hash = _extract_hash(payload.get("row_pk"))
        if pk_hash:
            collector.add(
                pk_hash[0],
                pk_hash[1],
                source=source,
                tags=tags,
                severity=severity,
                meta={**finding_meta, "matched_field": "row_pk"},
            )

        # Structured fields from the finding metadata and captured evidence.
        for container in (meta, matched, row_data):
            if not container:
                continue
            _walk_fields(
                collector,
                container,
                source=source,
                tags=tags,
                severity=severity,
                meta=finding_meta,
            )
        # Network indicators embedded in captured text/evidence.
        for container in (matched, row_data):
            if not isinstance(container, Mapping):
                continue
            for value in container.values():
                if isinstance(value, str):
                    _scan_free_text(
                        collector,
                        value,
                        source=source,
                        tags=tags,
                        severity=severity,
                        meta=finding_meta,
                    )
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, str):
                            _scan_free_text(
                                collector,
                                item,
                                source=source,
                                tags=tags,
                                severity=severity,
                                meta=finding_meta,
                            )

    return collector.entries()


def load_findings(path: str | Path) -> list[dict[str, Any]]:
    """Load findings from a JSONL or JSON scan output file."""

    source = Path(path).expanduser()
    text = source.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if not stripped:
        return []
    if stripped.startswith("["):
        data = json.loads(stripped)
        return [row for row in data if isinstance(row, dict)]
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            for key in ("findings", "matches", "results", "rows"):
                value = data.get(key)
                if isinstance(value, list):
                    return [row for row in value if isinstance(row, dict)]
            return [data]
        if isinstance(data, list):
            return [row for row in data if isinstance(row, dict)]
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def render_csv(entries: list[IOCEntry]) -> str:
    """Render entries in the IOCLoader CSV schema."""

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["type", "value", "source", "tags", "severity", "meta_json"])
    for entry in entries:
        writer.writerow(
            [
                entry.type,
                entry.value,
                entry.source,
                ",".join(entry.tags),
                entry.severity,
                json.dumps(entry.meta, default=str),
            ]
        )
    return buffer.getvalue()


def _stix_pattern(entry: IOCEntry) -> str | None:
    value = entry.value.replace("\\", "\\\\").replace("'", "\\'")
    if entry.type == IOCType.IPV4:
        return f"[ipv4-addr:value = '{value}']"
    if entry.type == IOCType.IPV6:
        return f"[ipv6-addr:value = '{value}']"
    if entry.type == IOCType.CIDR:
        if ":" in entry.value:
            return f"[ipv6-addr:value ISSUBSET '{value}']"
        return f"[ipv4-addr:value ISSUBSET '{value}']"
    if entry.type == IOCType.DOMAIN:
        return f"[domain-name:value = '{value}']"
    if entry.type == IOCType.URL:
        return f"[url:value = '{value}']"
    if entry.type == IOCType.HASH_MD5:
        return f"[file:hashes.'MD5' = '{value}']"
    if entry.type == IOCType.HASH_SHA1:
        return f"[file:hashes.'SHA-1' = '{value}']"
    if entry.type == IOCType.HASH_SHA256:
        return f"[file:hashes.'SHA-256' = '{value}']"
    if entry.type == IOCType.EMAIL:
        return f"[email-addr:value = '{value}']"
    if entry.type == IOCType.FILENAME:
        return f"[file:name = '{value}']"
    if entry.type == IOCType.USER_AGENT:
        return (
            "[network-traffic:extensions.'http-request-ext'."
            f"request_header.'User-Agent' = '{value}']"
        )
    return None


def render_stix2(
    entries: list[IOCEntry],
    *,
    created: datetime | None = None,
) -> str:
    """Render entries as a STIX 2.1 bundle of indicator objects.

    Implemented without the optional ``stix2`` package so export works in a
    minimal install; object ids are deterministic per indicator so re-exporting
    the same scan yields identical ids.
    """

    now = (created or datetime.now(UTC)).astimezone(UTC)
    timestamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    namespace = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
    objects: list[dict[str, Any]] = []
    for entry in entries:
        pattern = _stix_pattern(entry)
        if not pattern:
            continue
        indicator_id = "indicator--" + str(
            uuid.uuid5(namespace, f"vindex:{entry.type}:{entry.value.lower()}")
        )
        labels = [str(tag)[:128] for tag in entry.tags if tag] or ["malicious-activity"]
        obj: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": timestamp,
            "modified": timestamp,
            "name": f"{entry.type}: {entry.value}",
            "description": f"Vindex IOC ({entry.type}, severity {entry.severity})",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": timestamp,
            "labels": labels,
        }
        if entry.source:
            obj["external_references"] = [
                {"source_name": "vindex", "description": entry.source}
            ]
        objects.append(obj)
    bundle_id = "bundle--" + str(
        uuid.uuid5(namespace, f"vindex-bundle:{len(objects)}:{','.join(o['id'] for o in objects)}")
    )
    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


# Network indicators can be enforced by firewall/DNS/proxy blocklists; hashes
# and other file indicators cannot (they belong in CSV/STIX2/EDR rules).
_FIREWALL_TYPES = frozenset(
    {IOCType.IPV4, IOCType.IPV6, IOCType.CIDR, IOCType.DOMAIN}
)


def render_firewall_blocklist(entries: list[IOCEntry]) -> str:
    """Render network indicators as a plain one-per-line blocklist.

    One IP/CIDR/domain per line, with ``#`` header comments. Hashes, URLs and
    other non-network indicators are skipped (use ``csv`` or ``stix2`` export
    for those). URLs contribute their host domain via the extractor.
    """

    lines = [
        "# Vindex IOC blocklist",
        f"# Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}",
    ]
    values: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        if entry.type not in _FIREWALL_TYPES:
            continue
        value = entry.value.strip()
        if not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        values.append(value)
    counts: dict[str, int] = {}
    for entry in entries:
        if entry.type in _FIREWALL_TYPES:
            counts[entry.type] = counts.get(entry.type, 0) + 1
    summary = ", ".join(f"{key}={count}" for key, count in sorted(counts.items()))
    lines.append(f"# Network indicators: {len(values)}" + (f" ({summary})" if summary else ""))
    lines.extend(values)
    return "\n".join(lines) + "\n"


def write_export(
    entries: list[IOCEntry],
    path: str | Path,
    output_format: str = "csv",
) -> Path:
    """Write extracted entries in the requested format; returns the path."""

    fmt = (output_format or "csv").lower()
    destination = Path(path).expanduser()
    if fmt == "csv":
        return write_csv(entries, destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "stix2":
        destination.write_text(render_stix2(entries), encoding="utf-8")
    elif fmt == "firewall":
        destination.write_text(render_firewall_blocklist(entries), encoding="utf-8")
    else:
        raise ValueError(f"Unknown IOC export format: {output_format}")
    return destination


# Convenience aliases for callers that expect per-format export helpers.
extract_iocs = extract_iocs_from_findings
export_csv = write_export


def export_stix2(entries: list[IOCEntry], path: str | Path) -> Path:
    return write_export(entries, path, "stix2")


def export_firewall(entries: list[IOCEntry], path: str | Path) -> Path:
    return write_export(entries, path, "firewall")

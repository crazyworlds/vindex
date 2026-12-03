"""Download and normalize public IOC feeds.

Feeds are converted to the CSV schema understood by :class:`IOCLoader`
(``type,value,source,tags,severity,meta_json``) so they can be dropped into
``rules/external/iocs/`` and used by the scanner without extra configuration.

Since 21 October 2026 the abuse.ch URLhaus and ThreatFox file exports require a
free Auth-Key (``ABUSECH_AUTH_KEY``); the other feeds are public.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from vindex.exceptions import IOCError
from vindex.ioc.models import IOCEntry, IOCType


@dataclass(frozen=True)
class FeedSpec:
    """Description of a downloadable IOC feed."""

    name: str
    url: str
    parser: str
    tags: tuple[str, ...]
    severity: str = "MEDIUM"
    requires_key: bool = False
    description: str = ""


FEEDS: dict[str, FeedSpec] = {
    "urlhaus": FeedSpec(
        name="urlhaus",
        url="https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        parser="urlhaus",
        tags=("urlhaus", "malware-url"),
        severity="HIGH",
        requires_key=True,
        description="Recent malware distribution URLs (abuse.ch, Auth-Key required)",
    ),
    "threatfox": FeedSpec(
        name="threatfox",
        url="https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
        parser="threatfox",
        tags=("threatfox", "c2"),
        severity="HIGH",
        requires_key=True,
        description="C2 and malware IOCs (abuse.ch, Auth-Key required)",
    ),
    "tweetfeed": FeedSpec(
        name="tweetfeed",
        url="https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv",
        parser="tweetfeed",
        tags=("tweetfeed", "osint"),
        severity="MEDIUM",
        description="Daily OSINT IOCs collected from security researchers",
    ),
    "c2intel-domains": FeedSpec(
        name="c2intel-domains",
        url=(
            "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/"
            "master/feeds/domainC2s.csv"
        ),
        parser="c2intel",
        tags=("c2intel", "c2", "domain"),
        severity="HIGH",
        description="C2 domains observed in the wild (C2IntelFeeds)",
    ),
    "c2intel-ips": FeedSpec(
        name="c2intel-ips",
        url=(
            "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/"
            "master/feeds/IPC2s.csv"
        ),
        parser="c2intel",
        tags=("c2intel", "c2", "ip"),
        severity="HIGH",
        description="C2 IP addresses observed in the wild (C2IntelFeeds)",
    ),
    "et-compromised": FeedSpec(
        name="et-compromised",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        parser="plain_ip",
        tags=("emerging-threats", "compromised-host"),
        severity="HIGH",
        description="IPs observed attacking or hosting malicious activity (ET)",
    ),
    "spamhaus-drop": FeedSpec(
        name="spamhaus-drop",
        url="https://www.spamhaus.org/drop/drop.txt",
        parser="spamhaus_drop",
        tags=("spamhaus", "hijacked-netblock"),
        severity="MEDIUM",
        description="Hijacked or leased netblocks (Spamhaus DROP)",
    ),
    "openphish": FeedSpec(
        name="openphish",
        url="https://openphish.com/feed.txt",
        parser="openphish",
        tags=("openphish", "phishing"),
        severity="MEDIUM",
        description="Active phishing URLs (OpenPhish)",
    ),
    "feodo": FeedSpec(
        name="feodo",
        url="https://feodotracker.abuse.ch/rules/external/ipblocklist.csv",
        parser="feodo",
        tags=("feodo", "botnet-c2"),
        severity="HIGH",
        description="Botnet C2 IPs (abuse.ch Feodo Tracker, legacy list)",
    ),
}

KEYLESS_FEEDS = tuple(
    name for name, spec in FEEDS.items() if not spec.requires_key
)


def resolve_url(spec: FeedSpec, auth_key: str | None = None) -> str:
    """Fill the Auth-Key placeholder, raising a clear error when missing."""

    if not spec.requires_key:
        return spec.url
    key = auth_key or os.environ.get("ABUSECH_AUTH_KEY", "")
    if not key:
        raise IOCError(
            f"Feed {spec.name!r} needs a free abuse.ch Auth-Key. "
            "Set ABUSECH_AUTH_KEY or pass --abusech-key."
        )
    return spec.url.replace("{key}", key.strip())


def _entry(
    spec: FeedSpec,
    ioc_type: str,
    value: str,
    *,
    tags: tuple[str, ...] | list[str] = (),
    severity: str | None = None,
    meta: dict | None = None,
) -> IOCEntry | None:
    value = value.strip()
    if not value:
        return None
    return IOCEntry(
        type=ioc_type,
        value=value,
        source=f"feed:{spec.name}",
        tags=[*spec.tags, *tags],
        severity=severity or spec.severity,
        meta=meta or {},
    )


def _data_lines(text: str) -> list[str]:
    return [
        line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _hostname(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def _parse_urlhaus(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    reader = csv.reader(_data_lines(text))
    for row in reader:
        if len(row) < 4:
            continue
        url, status = row[2], row[3]
        threat = row[5] if len(row) > 5 else ""
        tags = row[6] if len(row) > 6 else ""
        tag_list = [tag for tag in tags.split(",") if tag]
        meta = {"status": status, "threat": threat}
        entries.append(_entry(spec, IOCType.URL, url, tags=tag_list, meta=meta))
        host = _hostname(url)
        if host:
            entries.append(_entry(spec, IOCType.DOMAIN, host, tags=tag_list, meta=meta))
    return entries


def _threatfox_type(value: str) -> tuple[str, str] | None:
    lowered = value.lower()
    if lowered == "ip:port":
        return IOCType.IPV4, value
    if lowered in ("domain", "hostname"):
        return IOCType.DOMAIN, value
    if lowered == "url":
        return IOCType.URL, value
    if lowered == "md5_hash":
        return IOCType.HASH_MD5, value
    if lowered == "sha1_hash":
        return IOCType.HASH_SHA1, value
    if lowered == "sha256_hash":
        return IOCType.HASH_SHA256, value
    if lowered == "filename":
        return IOCType.FILENAME, value
    return None


def _parse_threatfox(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    reader = csv.reader(_data_lines(text))
    for row in reader:
        if len(row) < 6:
            continue
        indicator, ioc_type = row[2].strip(), row[3].strip()
        mapped = _threatfox_type(ioc_type)
        if mapped is None or not indicator:
            continue
        if ioc_type.lower() == "ip:port":
            indicator = indicator.rsplit(":", 1)[0]
        tags = [tag for tag in (row[4], row[6]) if tag]
        entry = _entry(spec, mapped[0], indicator, tags=tags, meta={"ioc_type": ioc_type})
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_feodo(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    lines = _data_lines(text)
    if not lines:
        return entries
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if "dst_ip" not in (reader.fieldnames or []):
        return entries
    for row in reader:
        ip = (row.get("dst_ip") or "").strip()
        if not ip:
            continue
        malware = (row.get("malware") or "").strip()
        entry = _entry(
            spec,
            IOCType.IPV4,
            ip,
            tags=[malware] if malware else [],
            meta={"port": row.get("dst_port"), "status": row.get("c2_status")},
        )
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_tweetfeed(text: str, spec: FeedSpec) -> list[IOCEntry]:
    mapping = {
        "domain": IOCType.DOMAIN,
        "url": IOCType.URL,
        "ip": IOCType.IPV4,
        "ipv4": IOCType.IPV4,
        "ipv6": IOCType.IPV6,
        "md5": IOCType.HASH_MD5,
        "sha1": IOCType.HASH_SHA1,
        "sha256": IOCType.HASH_SHA256,
        "email": IOCType.EMAIL,
        "user-agent": IOCType.USER_AGENT,
        "user_agent": IOCType.USER_AGENT,
        "useragent": IOCType.USER_AGENT,
        "ua": IOCType.USER_AGENT,
    }
    entries: list[IOCEntry] = []
    for row in csv.reader(_data_lines(text)):
        if len(row) < 4:
            continue
        ioc_type = mapping.get(row[2].strip().lower())
        if ioc_type is None:
            continue
        tags = [tag.lstrip("#") for tag in row[4].split(",") if tag.strip()] if len(row) > 4 else []
        entry = _entry(
            spec,
            ioc_type,
            row[3],
            tags=tags,
            meta={"reporter": row[1].strip(), "reference": row[5] if len(row) > 5 else ""},
        )
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_c2intel(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    # The header itself starts with '#domain' / '#ip', so keep it for typing.
    rows = [
        row
        for row in csv.reader(text.splitlines())
        if row and any(cell.strip() for cell in row)
    ]
    if not rows:
        return entries
    header = rows[0][0].lstrip("#").strip().lower()
    ioc_type = IOCType.DOMAIN if "domain" in header else IOCType.IPV4
    for row in rows[1:]:
        if not row:
            continue
        tags = [row[1].strip()] if len(row) > 1 and row[1].strip() else []
        entry = _entry(spec, ioc_type, row[0], tags=tags)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_plain_ip(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        value = line.split()[0]
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        ioc_type = IOCType.IPV4 if address.version == 4 else IOCType.IPV6
        entry = _entry(spec, ioc_type, value)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_spamhaus(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        parts = [part.strip() for part in line.split(";")]
        try:
            ipaddress.ip_network(parts[0], strict=False)
        except ValueError:
            continue
        reference = parts[1] if len(parts) > 1 and parts[1] else ""
        entry = _entry(
            spec,
            IOCType.CIDR,
            parts[0],
            tags=[reference] if reference else [],
        )
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_openphish(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        url = line.strip()
        if not url.lower().startswith(("http://", "https://")):
            continue
        entries.append(_entry(spec, IOCType.URL, url))
        host = _hostname(url)
        if host:
            entries.append(_entry(spec, IOCType.DOMAIN, host))
    return entries


def _parse_plain_urls(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        url = line.strip()
        if not url.lower().startswith(("http://", "https://")):
            continue
        entries.append(_entry(spec, IOCType.URL, url))
        host = _hostname(url)
        if host:
            entries.append(_entry(spec, IOCType.DOMAIN, host))
    return entries


def _parse_plain_domains(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        domain = line.strip().lower()
        if not domain or " " in domain or "." not in domain:
            continue
        entries.append(_entry(spec, IOCType.DOMAIN, domain))
    return entries


def _parse_plain_cidr(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        token = line.split(";")[0].split()[0].strip()
        try:
            ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        entry = _entry(spec, IOCType.CIDR, token)
        if entry is not None:
            entries.append(entry)
    return entries


def _classify_token(token: str) -> str | None:
    lowered = token.lower()
    if lowered.startswith(("http://", "https://")):
        return IOCType.URL
    if re.fullmatch(r"[0-9a-f]{32}", lowered):
        return IOCType.HASH_MD5
    if re.fullmatch(r"[0-9a-f]{40}", lowered):
        return IOCType.HASH_SHA1
    if re.fullmatch(r"[0-9a-f]{64}", lowered):
        return IOCType.HASH_SHA256
    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        address = None
    if address is not None:
        return IOCType.IPV4 if address.version == 4 else IOCType.IPV6
    if "/" in token:
        try:
            ipaddress.ip_network(token, strict=False)
        except ValueError:
            return None
        return IOCType.CIDR
    if "." in lowered and not any(char.isspace() for char in token):
        return IOCType.DOMAIN
    return None


def _parse_mixed(text: str, spec: FeedSpec) -> list[IOCEntry]:
    """One indicator per line, type detected line by line (IPs, domains, hashes)."""

    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        token = line.split(";")[0].split()[0].strip()
        ioc_type = _classify_token(token)
        if ioc_type is None:
            continue
        entry = _entry(spec, ioc_type, token)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_regex_list(text: str, spec: FeedSpec) -> list[IOCEntry]:
    """Each line is a regex, optionally followed by ';description'."""

    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        pattern = line.split(";")[0].strip()
        if not pattern:
            continue
        entry = _entry(spec, IOCType.REGEX, pattern)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_user_agents(text: str, spec: FeedSpec) -> list[IOCEntry]:
    """One user-agent string per line (spaces and slashes preserved)."""

    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        value = line.strip()
        if not value:
            continue
        entry = _entry(spec, IOCType.USER_AGENT, value)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_hosts(text: str, spec: FeedSpec) -> list[IOCEntry]:
    """Hosts-style blocklists: ``0.0.0.0 evil.example`` (or 127.0.0.1)."""

    entries: list[IOCEntry] = []
    for line in _data_lines(text):
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            token = parts[1]
        else:
            token = line.split(";")[0].strip()
        ioc_type = _classify_token(token)
        if ioc_type is None:
            continue
        entry = _entry(spec, ioc_type, token)
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_ioc_csv(text: str, spec: FeedSpec) -> list[IOCEntry]:
    entries: list[IOCEntry] = []
    reader = csv.DictReader(io.StringIO(text))
    if "value" not in (reader.fieldnames or []):
        return entries
    for row in reader:
        ioc_type = str(row.get("type", "")).strip()
        value = str(row.get("value", "")).strip()
        if not ioc_type or not value:
            continue
        tags = [tag.strip() for tag in str(row.get("tags", "")).split(",") if tag.strip()]
        entry = _entry(
            spec,
            ioc_type,
            value,
            tags=tags,
            severity=str(row.get("severity") or spec.severity).upper(),
            meta={"original_source": row.get("source", "")},
        )
        if entry is not None:
            entries.append(entry)
    return entries


def _parse_csv_first_column(text: str, spec: FeedSpec) -> list[IOCEntry]:
    """CSV whose first column holds the indicator; the header row is ignored.

    Handles multi-column feeds (e.g. mthcht awesome-lists) where the indicator
    is the first column and the remaining columns are metadata. Rows whose
    first cell is not a recognised indicator (header, blank) are skipped.
    """

    entries: list[IOCEntry] = []
    for row in csv.reader(_data_lines(text)):
        if not row:
            continue
        token = row[0].strip()
        ioc_type = _classify_token(token)
        if ioc_type is None:
            continue
        entry = _entry(spec, ioc_type, token)
        if entry is not None:
            entries.append(entry)
    return entries


_PARSERS: dict[str, Callable[[str, FeedSpec], list[IOCEntry]]] = {
    "urlhaus": _parse_urlhaus,
    "threatfox": _parse_threatfox,
    "feodo": _parse_feodo,
    "tweetfeed": _parse_tweetfeed,
    "c2intel": _parse_c2intel,
    "plain_ip": _parse_plain_ip,
    "spamhaus_drop": _parse_spamhaus,
    "openphish": _parse_openphish,
    "urls": _parse_plain_urls,
    "domains": _parse_plain_domains,
    "cidr": _parse_plain_cidr,
    "mixed": _parse_mixed,
    "hosts": _parse_hosts,
    "user_agents": _parse_user_agents,
    "regex_list": _parse_regex_list,
    "csv": _parse_ioc_csv,
    "csv_first_column": _parse_csv_first_column,
}


def _dedupe(entries: list[IOCEntry]) -> list[IOCEntry]:
    seen: set[tuple[str, str]] = set()
    result: list[IOCEntry] = []
    for entry in entries:
        key = (entry.type, entry.value.lower())
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result


def parse_feed(name: str, text: str) -> list[IOCEntry]:
    """Parse a feed body into de-duplicated IOC entries."""

    spec = FEEDS.get(name)
    if spec is None:
        raise IOCError(f"Unknown feed: {name}")
    parser = _PARSERS.get(spec.parser)
    if parser is None:
        raise IOCError(f"Feed {name!r} has no parser: {spec.parser}")
    return _dedupe(parser(text, spec))


def parse_text(
    parser: str,
    text: str,
    *,
    name: str = "custom",
    tags: tuple[str, ...] | list[str] = (),
    severity: str = "MEDIUM",
) -> list[IOCEntry]:
    """Parse arbitrary text with one of the feed parsers (used by custom sources)."""

    handler = _PARSERS.get(parser)
    if handler is None:
        raise IOCError(
            f"Unknown IOC parser {parser!r}. Available: {', '.join(sorted(_PARSERS))}"
        )
    spec = FeedSpec(
        name=name,
        url="",
        parser=parser,
        tags=tuple(tags) or (name,),
        severity=severity.upper(),
    )
    return _dedupe(handler(text, spec))


def write_csv(entries: list[IOCEntry], path: str | Path) -> Path:
    """Write normalized entries in the IOCLoader CSV schema."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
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
    return destination


def fetch_url_text(url: str, timeout: int = 60, label: str = "URL") -> str:
    """Download a URL and return its decoded text (single-member ZIP supported)."""

    request = urllib.request.Request(
        url, headers={"User-Agent": "vindex/1.0 (+https://github.com/crazyworlds/vindex)"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read()
    except Exception as exc:
        raise IOCError(f"Failed to download {label!r}: {exc}") from exc

    if payload[:2] == b"PK" or url.lower().endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                member = next(
                    (name for name in archive.namelist() if not name.endswith("/")),
                    None,
                )
                if member is None:
                    raise IOCError(f"{label}: empty ZIP archive")
                payload = archive.read(member)
        except zipfile.BadZipFile as exc:
            raise IOCError(f"{label}: invalid ZIP archive: {exc}") from exc

    return payload.decode("utf-8", "replace")


def fetch_feed(name: str, auth_key: str | None = None, timeout: int = 60) -> str:
    """Download a feed and return its decoded text (ZIP archives supported)."""

    spec = FEEDS.get(name)
    if spec is None:
        raise IOCError(f"Unknown feed: {name}")
    return fetch_url_text(resolve_url(spec, auth_key), timeout=timeout, label=name)


def update_feed(
    name: str,
    dest_dir: str | Path,
    auth_key: str | None = None,
    timeout: int = 60,
) -> tuple[Path, int]:
    """Download, parse and store one feed. Returns (path, entry count)."""

    text = fetch_feed(name, auth_key=auth_key, timeout=timeout)
    entries = parse_feed(name, text)
    path = write_csv(entries, Path(dest_dir) / f"{name}.csv")
    return path, len(entries)

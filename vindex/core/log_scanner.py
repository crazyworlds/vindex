"""Log-file scanner: parse lines, evaluate Sigma rules and match IOCs."""

from __future__ import annotations

import asyncio
import csv
import gzip
import ipaddress
import math
import multiprocessing
import os
import pickle
import re
import time
import zlib
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.config import VindexSettings, effective_internal_networks
from vindex.core.custody import EvidenceManifest
from vindex.core.logparse import (
    csv_row_fields,
    parse_event_time,
    parse_line,
    prepare_csv_headers,
)
from vindex.core.logsource import (
    category_required_fields_present,
    channel_matches_service,
)
from vindex.core.paths import expand_paths
from vindex.core.scan_cache import FileScanCache, hash_file
from vindex.exceptions import VindexError
from vindex.ioc.loader import load_configured, load_configured_whitelist
from vindex.ioc.matcher import IOCMatcher
from vindex.log import log
from vindex.models import RuleMatch, ScanResult
from vindex.progress import ScanProgress
from vindex.rules.registry import discover_rule_files
from vindex.rules.sigma_engine import SigmaCompiledRule, SigmaEngine
from vindex.utils.spawn import safe_worker_spawn

_FORMATS = {
    "auto", "apache", "nginx", "combined", "json", "syslog", "kv", "raw", "csv",
    "audit", "mail", "firewall", "dhcp", "dns", "web_error", "nginx_error",
    "samba", "postgres", "mysql", "clamav", "dpkg", "pylog",
    "dnsmasq", "haproxy", "openvpn", "squid", "cups_access", "cups_error",
    "apt", "app", "vpcflow", "aws_alb", "zeek", "xorg", "alternatives",
    "cisco_asa", "pfsense", "paloalto",
}
_EXCERPT = 500
_FIELD_LIMIT = 1000
_MAX_FIELDS = 200
# Fields copied into match metadata (context for grouping/display) when present.
_CONTEXT_KEYS = (
    "remote_addr",
    "method",
    "path",
    "status",
    "http_status",
    "body_bytes_sent",
    "response_size",
    "user_agent",
    "vhost",
    "src_ip",
    "dst_ip",
    "client_ip",
    "proxy_ip",
    "forwarded_for",
    "real_ip",
    "src_port",
    "dst_port",
    "action",
    "host",
    "user",
    "event_id",
    "channel",
    "computer",
    "provider_name",
    "providername",
)
# Minimum seconds between progress lines (keeps output readable on datasets
# that range from a single file to millions).
_PROGRESS_INTERVAL = 3.0
# Plain log files at least this large are split into byte-range chunks so a
# single huge file still uses every worker process.
_LOG_CHUNK_MIN_BYTES = 2 * 1024 * 1024
_LOG_MIN_CHUNK_BYTES = 1 * 1024 * 1024
_SEVERITY_DOWNGRADE = {
    "CRITICAL": "HIGH",
    "HIGH": "MEDIUM",
    "MEDIUM": "LOW",
    "LOW": "INFO",
    "INFO": "INFO",
}


def _csv_logsource_applies(
    logsource: dict[str, object],
    fields: dict[str, Any],
    *,
    field_gated: bool = False,
    keys: set[str] | None = None,
) -> bool:
    """Whether a Sigma log source is compatible with a CSV row's fields.

    CSV files are heterogeneous (Fortigate, Wazuh/Elastic exports, EvtxECmd
    timelines, custom exports), so keyword/negation rules are selected by
    looking at the row fields rather than the file format. For field-gated
    rules, unknown log-source families are accepted because the field gate
    already proves the row carries the rule's fields; known families are still
    checked against ``Channel``/service and category-required fields.
    """

    # Only fields with an actual value count: CSV exports often contain columns
    # that are blank (or a single space) for most rows.
    if keys is None:
        keys = {
            str(key).lower()
            for key, value in fields.items()
            if value is not None and str(value).strip()
        }
    category = str(logsource.get("category") or "").lower()
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()

    if product == "windows" or service in (
        "security",
        "system",
        "application",
        "sysmon",
        "powershell",
        "taskscheduler",
        "windefend",
    ):
        windows_fields = bool(
            keys
            & {
                "eventid",
                "event_id",
                "channel",
                "computer",
                "provider_name",
                "providername",
                "eventrecordid",
            }
        ) or any(key.startswith("_source.data.win") for key in keys)
        if not windows_fields:
            return False
        channel = ""
        for key, value in fields.items():
            if str(key).lower() == "channel" and value is not None and str(value).strip():
                channel = str(value).strip()
                break
        if service and channel and not channel_matches_service(service, channel):
            return False
        if category and not category_required_fields_present(category, fields):
            return False
        return True
    if product in (
        "fortinet",
        "fortigate",
        "firewall",
        "network",
        "paloalto",
        "panos",
        "cisco",
        "cisco_asa",
        "asa",
        "checkpoint",
        "sophos",
        "sonicwall",
        "pfsense",
        "opnsense",
        "iptables",
        "nftables",
        "ufw",
        "zeek",
        "suricata",
        "aws",
        "vpc",
    ) or (
        category in ("firewall", "network") or service in ("firewall", "netflow")
    ):
        # A rule explicitly written for a non-network service (e.g. Cisco AAA
        # CLI logs) must not run on firewall traffic rows just because the
        # vendor prefix matches.
        if service and service not in (
            "firewall",
            "netflow",
            "asa",
            "ios",
            "vpcflow",
            "traffic",
        ):
            return False
        return bool(
            keys
            & {
                "srcip",
                "dstip",
                "dstport",
                "src_ip",
                "dst_ip",
                "action",
                "src_port",
                "dst_port",
                "protocol",
            }
        )
    if (
        product in ("dns", "bind", "named", "unbound", "dnsmasq", "zeek")
        or category == "dns"
        or service in ("dns", "dnsmasq")
    ):
        return bool(
            keys & {"query", "query_type", "qname", "answer", "answers", "rcode", "dns_action"}
        )
    if (
        product in ("web", "apache", "nginx", "httpd", "haproxy", "squid", "aws")
        or category in ("webserver", "proxy")
        or service in ("access-log", "access_log", "alb", "elb", "proxy")
    ):
        # Require an HTTP request/response field: firewall rows have
        # ``remote_addr``/``host`` too, and must not activate web rules.
        return bool(
            keys
            & {
                "method",
                "http_method",
                "cs-method",
                "request_method",
                "path",
                "uri",
                "url",
                "request",
                "request_uri",
                "request_url",
                "cs-uri-stem",
                "cs-uri",
                "status",
                "status_code",
                "sc-status",
                "response_status",
                "user_agent",
                "http_user_agent",
                "cs-user-agent",
                "cs(user-agent)",
                "c-useragent",
                "useragent",
            }
        )
    if field_gated:
        # Unknown CSV schemas (cloud exports, custom timelines) are selected by
        # the field gate only; known families above were already validated.
        return True
    return False


def _logsource_applies(
    logsource: dict[str, object],
    fmt: str,
    fields: dict[str, Any] | None = None,
    *,
    field_gated: bool = False,
    csv_keys: set[str] | None = None,
) -> bool:
    """Whether a rule written for a Sigma log source should run on ``fmt``."""

    if not logsource:
        return True  # curated rules without a log source
    category = str(logsource.get("category") or "").lower()
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()

    if fmt in ("apache", "nginx", "combined", "web_error", "nginx_error"):
        # Webserver access logs are ``category: webserver``; proxy rules
        # (``category: proxy``) are written for Squid/HAProxy fields and must
        # not fire on Apache/Nginx logs (e.g. Googlebot UA heuristics).
        return (
            product in ("web", "apache", "nginx", "httpd")
            or service in ("access-log", "access_log", "apache", "nginx", "httpd")
            or category == "webserver"
        )
    if fmt in ("raw", "json", "kv"):
        if field_gated:
            return True
        # ``raw`` is what the parser returns for PHP errors and for access
        # logs with a leading virtual-host field, so web rules still apply.
        return (
            product in ("web", "apache", "nginx", "httpd")
            or service in ("access-log", "access_log", "apache", "nginx", "httpd")
            or category in ("webserver", "proxy")
        )
    if fmt == "syslog":
        return product in ("linux", "unix") or service in (
            "sshd",
            "auditd",
            "syslog",
            "cron",
            "sudo",
            "systemd",
            "pam",
        )
    if fmt == "audit":
        return product in ("linux", "unix") or service in ("auditd", "audit")
    if fmt == "mail":
        return (
            product in ("mail", "postfix", "exim", "sendmail", "mta")
            or service in ("postfix", "smtp", "exim", "sendmail", "mail")
            or category in ("mail", "email")
        )
    if fmt in ("firewall", "cisco_asa", "pfsense", "paloalto"):
        # A rule explicitly written for a non-network service (e.g. Cisco AAA
        # CLI logs) must not run on firewall traffic.
        if service and service not in (
            "firewall",
            "netflow",
            "asa",
            "ios",
            "vpcflow",
            "traffic",
        ):
            return False
        return (
            product
            in (
                "linux",
                "iptables",
                "nftables",
                "ufw",
                "firewall",
                "fortinet",
                "fortigate",
                "network",
                "paloalto",
                "panos",
                "cisco",
                "cisco_asa",
                "asa",
                "pfsense",
                "opnsense",
                "checkpoint",
                "sophos",
                "sonicwall",
            )
            or category in ("firewall", "network")
            or service in ("firewall", "netflow")
        )
    if fmt == "dhcp":
        return (
            product in ("linux", "isc", "dhcp", "dhcpd", "unix")
            or category in ("dhcp", "network")
            or service in ("dhcp", "dhcpd", "isc-dhcp")
        )
    if fmt == "dns":
        return (
            product in ("linux", "bind", "named", "dns", "unix")
            or category in ("dns", "network")
            or service in ("dns", "named", "bind")
        )
    if fmt in ("postgres", "mysql"):
        return (
            product in ("postgresql", "postgres", "mysql", "mariadb")
            or category == "database"
            or service in ("postgresql", "mysql", "mariadb")
        )
    if fmt == "samba":
        return (
            product in ("samba", "smb", "smbd", "linux", "unix")
            or category in ("file_server", "fileserver", "smb")
            or service in ("samba", "smb", "smbd")
        )
    if fmt == "clamav":
        return (
            product in ("clamav", "freshclam")
            or category in ("antivirus", "av")
            or service in ("clamav", "freshclam")
        )
    if fmt == "dpkg":
        return product in ("linux", "dpkg", "apt", "debian") or category == "package_manager"
    if fmt == "pylog":
        return product in ("linux", "unix", "python", "app") or category in (
            "application",
            "package_manager",
        )
    if fmt == "dnsmasq":
        return (
            product in ("linux", "dnsmasq", "dns", "dhcp", "unix")
            or category in ("dns", "dhcp", "network")
            or service in ("dnsmasq", "dns", "dhcp", "dhcpd")
        )
    if fmt == "haproxy":
        return (
            product in ("haproxy", "proxy", "web", "network")
            or category in ("proxy", "webserver", "network")
            or service in ("haproxy", "proxy", "http")
        )
    if fmt == "openvpn":
        return (
            product in ("openvpn", "vpn", "network")
            or category == "vpn"
            or service == "openvpn"
        )
    if fmt == "squid":
        return (
            product in ("squid", "proxy")
            or category == "proxy"
            or service in ("squid", "proxy")
        )
    if fmt == "aws_alb":
        return (
            product in ("aws", "aws_alb", "elb", "web")
            or category in ("webserver", "proxy", "network")
            or service in ("alb", "elb")
        )
    if fmt == "vpcflow":
        return (
            product in ("aws", "aws_vpc", "vpc", "network")
            or category in ("firewall", "network")
            or service in ("vpcflow", "vpc")
        )
    if fmt in ("cups_access", "cups_error"):
        return product in ("cups", "linux") or category == "printing"
    if fmt == "apt":
        return (
            product in ("linux", "debian", "ubuntu", "apt")
            or category in ("package_manager", "application")
        )
    if fmt == "app":
        if field_gated:
            return True
        return (
            product in ("app", "application", "linux", "unix")
            or category == "application"
        )
    if fmt == "alternatives":
        return product in ("linux", "debian", "ubuntu") or category == "package_manager"
    if fmt == "xorg":
        # Xorg logs are not a SigmaHQ log source; only curated rules (no
        # logsource) or explicit Xorg rules should inspect them.
        if product in ("xorg", "x11") or service in ("xorg", "x11") or category in ("xorg", "x11"):
            return True
        if field_gated:
            return product in ("linux", "unix") or service in ("xorg", "x11")
        return False
    if fmt == "zeek":
        return _csv_logsource_applies(
            logsource, fields or {}, field_gated=field_gated, keys=csv_keys
        )
    if fmt == "csv":
        return _csv_logsource_applies(
            logsource, fields or {}, field_gated=field_gated, keys=csv_keys
        )
    return False


def _bounded_fields(fields: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in list(fields.items())[:_MAX_FIELDS]:
        text = str(value)
        if len(text) > _FIELD_LIMIT:
            text = text[:_FIELD_LIMIT] + "…"
        out[key] = text
    return out


def _is_csv_path(path: Path) -> bool:
    return path.name.lower().endswith((".csv", ".tsv", ".csv.gz", ".tsv.gz"))


_ZEEK_FIELD_MAP = {
    "id.orig_h": "src_ip",
    "id.orig_p": "src_port",
    "id.resp_h": "dst_ip",
    "id.resp_p": "dst_port",
    "proto": "protocol",
    "orig_bytes": "bytes",
    "qtype_name": "query_type",
    "rcode_name": "rcode",
    "host": "host",
    "uri": "path",
    "status_code": "status",
}


def _zeek_separator(value: str) -> str:
    value = value.strip()
    escapes = {"\\x09": "\t", "\\x20": " ", "\\x2c": ",", "\\x7c": "|"}
    return escapes.get(value, value or "\t")


_WORKER: LogScanner | None = None


def _init_worker(
    settings_payload: dict, compiled_payload: bytes | None = None
) -> None:
    """Compile rules and build the IOC matcher once per worker process.

    When the parent can serialize its already-compiled rules and IOC matcher,
    workers reuse them instead of re-parsing every Sigma YAML and IOC feed.
    """

    global _WORKER
    settings = VindexSettings.model_validate(settings_payload)
    engine = SigmaEngine(
        mode="memory", internal_networks=effective_internal_networks(settings)
    )
    rules: list[SigmaCompiledRule] | None = None
    matcher: IOCMatcher | None = None
    if compiled_payload is not None:
        try:
            rules, matcher = pickle.loads(compiled_payload)
        except Exception:
            rules = None
    if rules is None:
        rules = []
        for path in discover_rule_files(settings.logs.sigma_dirs, (".yml", ".yaml")):
            try:
                compiled = engine.compile(path)
            except Exception:
                continue
            if isinstance(compiled, SigmaCompiledRule):
                rules.append(compiled)
        indicators = load_configured(settings.iocs)
        whitelist = load_configured_whitelist(settings.iocs)
        matcher = IOCMatcher(indicators, allowlist=whitelist) if indicators else None
    _WORKER = LogScanner(settings, engine, rules, matcher, quiet=True)


def _scan_path(path: str) -> tuple[list[RuleMatch], int, str | None]:
    if _WORKER is None:  # pragma: no cover - pool initializer always runs
        return [], 0, "log worker was not initialized"
    return _WORKER._scan_file(Path(path))


def _scan_range_task(
    task: tuple[str, int, int]
) -> tuple[list[RuleMatch], int, str | None]:
    """Worker entrypoint for either a whole file or a byte-range chunk."""

    if _WORKER is None:  # pragma: no cover - pool initializer always runs
        return [], 0, "log worker was not initialized"
    path_text, start, end = task
    path = Path(path_text)
    if start < 0 or end < 0:
        return _WORKER._scan_file(path)
    return _WORKER._scan_file_range(path, start, end)


def _shift_match_lines(matches: list[RuleMatch], offset: int) -> None:
    """Translate chunk-relative line numbers to file-relative ones."""

    if offset == 0:
        return
    for match in matches:
        line = match.meta.get("line")
        if isinstance(line, int):
            match.meta["line"] = line + offset
        if isinstance(match.row_pk, int):
            match.row_pk += offset
        matched = match.matched_data
        if isinstance(matched, dict):
            line_number = matched.get("line_number")
            if isinstance(line_number, int):
                matched["line_number"] = line_number + offset


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _int_value(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


class LogScanner:
    """Scans log files line by line with Sigma rules and IOC indicators."""

    def __init__(
        self,
        settings: VindexSettings,
        sigma_engine: SigmaEngine,
        sigma_rules: list[SigmaCompiledRule],
        ioc_matcher: IOCMatcher | None,
        verbose: bool = False,
        progress: ScanProgress | None = None,
        quiet: bool = False,
        custody: EvidenceManifest | None = None,
        *,
        cache_db: Any | None = None,
        scan_id: str = "",
        engine_version: str = "",
        rules_version: str = "",
    ) -> None:
        self.settings = settings
        self.verbose = verbose
        self.progress = progress
        self.custody = custody
        self._cache = FileScanCache(
            cache_db, scan_id, "logs", engine_version, rules_version
        )
        self.cache_hits = 0
        # Worker processes share the parent's terminal but have no progress
        # object: keep them silent so only the parent reports progress.
        self.quiet = quiet
        self.config = settings.logs
        self.sigma_engine = sigma_engine
        self.sigma_rules = sigma_rules
        # Index the rules so a line only visits the ones that can match it:
        # field-gated rules are reached through one of their fields, while
        # keyword/negation rules are filtered by log source at match time.
        self._always: list[tuple[SigmaCompiledRule, dict[str, object]]] = [
            (rule, rule.logsource) for rule in sigma_rules if not rule.gate_enabled
        ]
        self._by_field: dict[str, list[SigmaCompiledRule]] = {}
        for rule in sigma_rules:
            if not rule.gate_enabled:
                continue
            for field in rule.gate_fields:
                self._by_field.setdefault(field.lower(), []).append(rule)
        # Log-source applicability for every format except csv/zeek depends only
        # on the format string, not on the row. Cache the filtered rule lists
        # per format lazily so the per-line loop skips other log sources
        # without calling _logsource_applies repeatedly.
        self._format_index: dict[
            str,
            tuple[
                tuple[SigmaCompiledRule, ...],
                dict[str, tuple[SigmaCompiledRule, ...]],
            ],
        ] = {}
        self.ioc_matcher = ioc_matcher
        self._internal_networks: list[
            ipaddress.IPv4Network | ipaddress.IPv6Network
        ] = []
        for value in effective_internal_networks(settings):
            try:
                self._internal_networks.append(
                    ipaddress.ip_network(value, strict=False)
                )
            except ValueError:
                continue
        fmt = self.config.format.lower()
        if fmt not in _FORMATS:
            raise VindexError(
                f"Unknown logs.format {self.config.format!r}. "
                f"Available: {', '.join(sorted(_FORMATS))}"
            )
        self.format = "apache" if fmt == "combined" else fmt

    async def scan(self) -> list[ScanResult]:
        if not self.config.paths:
            raise VindexError(
                "The logs module is enabled but logs.paths is empty. "
                "Set logs.paths or use --logs PATH."
            )

        enum_errors: list[str] = []
        paths = list(
            expand_paths(
                self.config.paths,
                exclude=self.config.exclude,
                on_error=lambda exc: enum_errors.append(str(exc)),
            )
        )
        started = time.monotonic()
        done = 0
        progress_lines = 0
        progress_matches = 0
        total = len(paths)
        last_emit = started
        total_bytes = sum(_file_size(path) for path in paths)

        cached_results: dict[Path, tuple[list[RuleMatch], int]] = {}
        path_hashes: dict[Path, str | None] = {}
        remaining = paths
        if self._cache.enabled and paths:
            hashes = await asyncio.gather(
                *(asyncio.to_thread(hash_file, path) for path in paths)
            )
            path_hashes = dict(zip(paths, hashes, strict=True))
            remaining = []
            for path, sha256 in zip(paths, hashes, strict=True):
                if sha256:
                    reused = self._cache.reuse(path, sha256)
                    if reused is not None:
                        cached_results[path] = reused
                        continue
                remaining.append(path)
            self.cache_hits = len(cached_results)
        scanned_total = len(remaining)

        work_items: list[tuple[str, int, int]] | None = None
        if self.settings.scan.use_processes and remaining:
            work_items = self._build_work_items(remaining)
        use_processes = work_items is not None and len(work_items) > 1
        progress_total = (
            len(work_items) if use_processes and work_items else scanned_total
        )
        progress_unit = "batch" if progress_total != scanned_total else "files"
        if self.progress is not None:
            self.progress.add("logs", "logs", unit=progress_unit, total=progress_total)

        def record(found: list[RuleMatch], count: int) -> None:
            nonlocal done, progress_lines, progress_matches, last_emit
            done += 1
            progress_lines += count
            progress_matches += len(found)
            if self.progress is not None:
                # Rate and totals are shown by the shared progress display.
                elapsed = max(time.monotonic() - started, 1e-9)
                self.progress.advance(
                    "logs",
                    1,
                    detail=(
                        f"{progress_lines:,} line(s) · {progress_matches:,} match(es) · "
                        f"{progress_lines / elapsed:,.0f} lines/s"
                    ),
                )
                return
            # Time-based throttle: scales from a single file to millions and
            # always reports the final file. ``--verbose`` prints every file.
            now = time.monotonic()
            if (
                not self.verbose
                and done != progress_total
                and now - last_emit < _PROGRESS_INTERVAL
            ):
                return
            last_emit = now
            elapsed = max(now - started, 1e-9)
            log(
                f"logs: {done}/{progress_total} {progress_unit}, "
                f"{progress_lines} line(s), {progress_matches} match(es), "
                f"{progress_lines / elapsed:.0f} lines/s"
            )

        raw: list[tuple[list[RuleMatch], int, str | None]] = []
        if remaining:
            if use_processes:
                assert work_items is not None
                log(
                    f"logs: {scanned_total} file(s), {len(work_items)} task(s), "
                    "worker processes enabled"
                )
                raw = await self._scan_in_processes(remaining, record, work_items)
            else:
                semaphore = asyncio.Semaphore(
                    max(1, self.settings.scan.effective_max_workers)
                )

                async def _one(path: Path) -> tuple[list[RuleMatch], int, str | None]:
                    async with semaphore:
                        try:
                            result = await asyncio.to_thread(self._scan_file, path)
                        except Exception as exc:
                            result = ([], 0, f"{path}: {type(exc).__name__}: {exc}")
                    record(result[0], result[1])
                    return result

                raw = list(await asyncio.gather(*(_one(path) for path in remaining)))

        scanned_by_path = dict(zip(remaining, raw, strict=True))
        if self._cache.enabled:
            for path, (found, count, error) in scanned_by_path.items():
                if error is None:
                    sha256 = path_hashes.get(path)
                    if sha256:
                        self._cache.record(path, sha256, found, rows_scanned=count)

        matches: list[RuleMatch] = []
        errors: list[str] = list(enum_errors)
        lines = 0
        for path in paths:
            if path in cached_results:
                found, count = cached_results[path]
            else:
                found, count, error = scanned_by_path.get(path, ([], 0, None))
                if error:
                    errors.append(error)
            matches.extend(found)
            lines += count

        matches = self._apply_sql_injection_policy(matches)
        matches = self._apply_log_event_deduplication(matches)
        matches = self._apply_http_filter(matches)
        matches = self._apply_http_failure_downgrade(matches)
        matches = self._apply_firewall_filter(matches)

        if self.custody is not None:
            if paths:
                if self._cache.enabled:
                    hashes = [path_hashes.get(path) for path in paths]
                else:
                    hashes = list(
                        await asyncio.gather(
                            *(asyncio.to_thread(hash_file, path) for path in paths)
                        )
                    )
                for path, sha256 in zip(paths, hashes, strict=True):
                    self.custody.add_file(
                        path,
                        module="logs",
                        status="scanned" if sha256 is not None else "unreadable",
                        digest=sha256,
                        hash_it=False,
                    )

        return [
            ScanResult(
                table="logs",
                schema=None,
                rows_scanned=lines,
                matches=matches,
                errors=errors,
                bytes_scanned=total_bytes,
                files_scanned=total,
            )
        ]

    async def _scan_in_processes(
        self,
        paths: list[Path],
        record: Any,
        work_items: list[tuple[str, int, int]] | None = None,
    ) -> list[tuple[list[RuleMatch], int, str | None]]:
        """Scan files across processes: rule evaluation is CPU- and GIL-bound."""

        if work_items is None:
            work_items = self._build_work_items(paths)
        workers = max(
            1,
            min(
                self.settings.scan.effective_max_workers,
                len(work_items),
                os.cpu_count() or 1,
            ),
        )
        payload = self.settings.model_dump(mode="json")
        compiled_payload: bytes | None = None
        try:
            compiled_payload = pickle.dumps((self.sigma_rules, self.ioc_matcher))
        except Exception:
            compiled_payload = None
        context = multiprocessing.get_context("spawn")
        loop = asyncio.get_running_loop()
        indexed: list[tuple[list[RuleMatch], int, str | None] | None] = [
            None
        ] * len(work_items)
        with ProcessPoolExecutor(
            max_workers=workers,
            mp_context=context,
            initializer=_init_worker,
            initargs=(payload, compiled_payload),
        ) as pool:
            with safe_worker_spawn():
                futures = [
                    loop.run_in_executor(pool, _scan_range_task, item)
                    for item in work_items
                ]

            async def _collect(
                index: int, future: asyncio.Future
            ) -> tuple[int, tuple[list[RuleMatch], int, str | None]]:
                try:
                    result = await future
                except Exception as exc:  # pragma: no cover - worker failure
                    result = ([], 0, f"{type(exc).__name__}: {exc}")
                record(result[0], result[1])
                return index, result

            for index, result in await asyncio.gather(
                *(_collect(i, future) for i, future in enumerate(futures))
            ):
                indexed[index] = result

        # Reassemble in work-item order: chunks of the same file are sorted by
        # byte offset so chunk-relative line numbers can be shifted to the
        # file-relative ones.
        per_path: dict[str, tuple[list[RuleMatch], int, str | None]] = {}
        for (path_text, start, _end), result in zip(work_items, indexed, strict=True):
            if result is None:
                continue
            found, count, error = result
            existing = per_path.get(path_text)
            if existing is None:
                per_path[path_text] = (list(found), count, error)
                continue
            prev_found, prev_count, prev_error = existing
            if start >= 0:
                _shift_match_lines(found, prev_count)
            prev_found.extend(found)
            per_path[path_text] = (prev_found, prev_count + count, prev_error or error)
        return [per_path.get(str(path), ([], 0, None)) for path in paths]

    def _can_chunk(self, path: Path) -> bool:
        """Whether an uncompressed log can be split by byte range safely."""

        if path.suffix.lower() == ".gz":
            return False
        if self.format in ("csv", "zeek"):
            return False
        if self.format == "auto":
            if _is_csv_path(path):
                return False
            try:
                with open(path, "rb") as handle:
                    head = handle.read(512)
            except OSError:
                return False
            # Zeek files need their #separator/#fields header; a chunk that
            # starts mid-file would lose it.
            if head.lstrip().startswith((b"#separator", b"#fields")):
                return False
        return True

    @staticmethod
    def _chunk_boundaries(path: Path, size: int, parts: int) -> list[int]:
        """Return byte offsets that always fall at the start of a line."""

        bounds = [0]
        if parts <= 1 or size <= 0:
            return [0, max(size, 0)]
        try:
            with open(path, "rb") as handle:
                for index in range(1, parts):
                    position = (size * index) // parts
                    if position <= bounds[-1]:
                        continue
                    handle.seek(position - 1)
                    if handle.read(1) == b"\n":
                        boundary = position
                    else:
                        handle.seek(position)
                        handle.readline()
                        boundary = handle.tell()
                    if bounds[-1] < boundary < size and boundary != bounds[-1]:
                        bounds.append(boundary)
        except OSError:
            return [0, size]
        bounds.append(size)
        return bounds

    def _build_work_items(self, paths: list[Path]) -> list[tuple[str, int, int]]:
        """Split large plain logs into byte ranges, like EVTX chunk ranges."""

        workers = max(
            1,
            min(self.settings.scan.effective_max_workers, os.cpu_count() or 1),
        )
        items: list[tuple[str, int, int]] = []
        for path in paths:
            size = _file_size(path)
            if (
                workers <= 1
                or size < _LOG_CHUNK_MIN_BYTES
                or not self._can_chunk(path)
            ):
                items.append((str(path), -1, -1))
                continue
            chunk_bytes = max(
                _LOG_MIN_CHUNK_BYTES, math.ceil(size / max(1, workers * 4))
            )
            parts = max(2, math.ceil(size / chunk_bytes))
            bounds = self._chunk_boundaries(path, size, parts)
            if len(bounds) <= 2:
                items.append((str(path), -1, -1))
                continue
            for start, end in zip(bounds, bounds[1:], strict=False):
                items.append((str(path), start, end))
        return items

    def _scan_file(self, path: Path) -> tuple[list[RuleMatch], int, str | None]:
        if self.format == "csv" or (self.format == "auto" and _is_csv_path(path)):
            return self._scan_csv_file(path)
        try:
            opener = gzip.open if path.suffix.lower() == ".gz" else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
                return self._scan_lines(path, handle)
        except (OSError, EOFError, zlib.error) as exc:
            return [], 0, f"{path}: {exc}"

    def _scan_file_range(
        self, path: Path, start: int, end: int
    ) -> tuple[list[RuleMatch], int, str | None]:
        """Scan lines in byte range ``[start, end)`` of an uncompressed log.

        ``start`` and ``end`` come from :meth:`_chunk_boundaries`, so they
        always fall at the beginning of a line. Returned line numbers are
        relative to the chunk; the parent shifts them to file-relative ones.
        """

        try:
            with open(path, "rb") as handle:
                handle.seek(start)

                def _lines() -> Iterator[str]:
                    while handle.tell() < end:
                        raw = handle.readline()
                        if not raw:
                            break
                        yield raw.decode("utf-8", errors="replace")

                return self._scan_lines(path, _lines())
        except (OSError, EOFError) as exc:
            return [], 0, f"{path}: {exc}"

    def _scan_lines(
        self, path: Path, raw_lines: Iterable[str], *, line_offset: int = 0
    ) -> tuple[list[RuleMatch], int, str | None]:
        matches: list[RuleMatch] = []
        lines = 0
        zeek_fields: list[str] | None = None
        zeek_sep = "\t"
        last_report = time.monotonic()
        try:
            for local_no, raw_line in enumerate(raw_lines, start=1):
                lines += 1
                # In-file progress for very large logs (a single file can be
                # huge); time-gated so small files stay silent. With live
                # bars the count is shown on the track instead of scrolling
                # a new line every few seconds and garbling the display.
                if lines % 100_000 == 0 and time.monotonic() - last_report >= 5.0:
                    last_report = time.monotonic()
                    if self.quiet:
                        pass
                    elif self.progress is not None and self.progress.enabled:
                        self.progress.set_detail(
                            "logs", f"{path.name}: {lines:,} line(s)"
                        )
                    else:
                        log(f"logs: {path.name}: {lines} line(s)")
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                if self.config.max_line_length:
                    line = line[: self.config.max_line_length]
                if self.format in ("auto", "zeek") and line.startswith("#"):
                    if line.startswith("#separator"):
                        parts = line.split(None, 1)
                        if len(parts) == 2:
                            zeek_sep = _zeek_separator(parts[1])
                        continue
                    if line.startswith("#fields"):
                        raw_fields = line[len("#fields"):]
                        if raw_fields[:1] in (" ", "\t"):
                            raw_fields = raw_fields[1:]
                        zeek_fields = (
                            raw_fields.split(zeek_sep)
                            if zeek_sep in raw_fields
                            else raw_fields.split("\t")
                        )
                        continue
                    if zeek_fields is not None:
                        continue
                if (
                    zeek_fields is not None
                    and self.format in ("auto", "zeek")
                ):
                    row = line.split(zeek_sep)
                    fields = csv_row_fields(
                        zeek_fields,
                        row,
                        mapping=_ZEEK_FIELD_MAP,
                        flatten_json=False,
                        auto_aliases=True,
                        aliases=self.config.csv_aliases,
                    )
                    fmt = "zeek"
                else:
                    try:
                        fields, fmt = parse_line(line, self.format)
                    except ValueError as exc:
                        return matches, lines, f"{path}: {exc}"
                line_no = line_offset + local_no
                matches.extend(self._match_sigma(path, line_no, line, fields, fmt))
                if self.ioc_matcher is not None:
                    matches.extend(
                        self._match_iocs(path, line_no, line, fmt, fields)
                    )
        except (OSError, EOFError, zlib.error) as exc:
            return matches, lines, f"{path}: {exc}"
        return matches, lines, None

    def _csv_delimiter(self, path: Path, sample: str) -> str:
        configured = (self.config.csv_delimiter or "auto").strip()
        if configured and configured.lower() != "auto":
            if configured in ("\\t", "tab"):
                return "\t"
            return configured
        if path.name.lower().endswith((".tsv", ".tsv.gz")):
            return "\t"
        try:
            return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
        except csv.Error:
            return ","

    def _csv_encoding(self, path: Path) -> str:
        configured = self.config.csv_encoding or "utf-8-sig"
        autodetect = configured.strip().lower() in ("", "auto", "utf-8", "utf-8-sig")
        fallback = "utf-8-sig" if configured.strip().lower() in ("", "auto") else configured
        if not autodetect:
            return configured
        try:
            opener = gzip.open if path.suffix.lower() == ".gz" else open
            with opener(path, "rb") as handle:
                sample = handle.read(4096)
        except OSError:
            return fallback
        # EvtxECmd/Windows exports are sometimes written as UTF-7 (modified
        # base64 runs such as +ACI- for quotes). Decoding with UTF-8 leaves the
        # JSON payload split across unquoted columns and hides all EventData
        # fields from Sigma.
        if sample.startswith((b"+//3//f/9-", b"+/v8-")):
            return "utf-7"
        first_line = sample.split(b"\n", 1)[0]
        if len(re.findall(rb"\+[A-Za-z0-9+/]{2,}-", first_line)) >= 3:
            return "utf-7"
        return fallback

    def _scan_csv_file(self, path: Path) -> tuple[list[RuleMatch], int, str | None]:
        matches: list[RuleMatch] = []
        rows = 0
        try:
            opener = gzip.open if path.suffix.lower() == ".gz" else open
            encoding = self._csv_encoding(path)
            with opener(
                path, "rt", encoding=encoding, errors="replace", newline=""
            ) as handle:
                sample = handle.read(8192)
                handle.seek(0)
                delimiter = self._csv_delimiter(path, sample)
                quotechar = self.config.csv_quotechar or '"'
                reader_kwargs: dict[str, Any] = {
                    "delimiter": delimiter,
                    "quotechar": quotechar,
                }
                if self.config.csv_escapechar:
                    reader_kwargs["escapechar"] = self.config.csv_escapechar
                if self.config.csv_skipinitialspace:
                    reader_kwargs["skipinitialspace"] = True
                reader = csv.reader(handle, **reader_kwargs)
                headers: list[str] = prepare_csv_headers(self.config.csv_columns)
                if self.config.csv_has_header:
                    try:
                        raw_headers = next(reader)
                    except StopIteration:
                        return matches, 0, None
                    if not headers:
                        headers = prepare_csv_headers(raw_headers)
                for row in reader:
                    if not row or all(not (cell or "").strip() for cell in row):
                        continue
                    rows += 1
                    fields = csv_row_fields(
                        headers,
                        row,
                        mapping=self.config.csv_mapping,
                        flatten_json=self.config.csv_flatten_json,
                        auto_aliases=self.config.csv_auto_aliases,
                        aliases=self.config.csv_aliases,
                    )
                    line = delimiter.join(cell or "" for cell in row)
                    if self.config.max_line_length:
                        line = line[: self.config.max_line_length]
                    fields.setdefault("line", line)
                    matches.extend(self._match_sigma(path, rows, line, fields, "csv"))
                    if self.ioc_matcher is not None:
                        matches.extend(
                            self._match_iocs(path, rows, line, "csv", fields)
                        )
        except (OSError, EOFError, zlib.error, csv.Error) as exc:
            return matches, rows, f"{path}: {exc}"
        return matches, rows, None

    def _rules_for_format(
        self, fmt: str
    ) -> tuple[
        tuple[SigmaCompiledRule, ...],
        dict[str, tuple[SigmaCompiledRule, ...]],
    ]:
        """Return the always/by-field rules that can apply to ``fmt``."""

        cached = self._format_index.get(fmt)
        if cached is not None:
            return cached
        if fmt in ("csv", "zeek"):
            # These log sources depend on the parsed fields (web/DNS keys).
            always = tuple(rule for rule, _logsource in self._always)
            by_field = {
                field: tuple(rules) for field, rules in self._by_field.items()
            }
        else:
            always = tuple(
                rule
                for rule, logsource in self._always
                if _logsource_applies(logsource, fmt, fields=None)
            )
            by_field = {}
            for field, rules in self._by_field.items():
                allowed = tuple(
                    rule
                    for rule in rules
                    if _logsource_applies(rule.logsource, fmt, field_gated=True)
                )
                if allowed:
                    by_field[field] = allowed
        result = (always, by_field)
        self._format_index[fmt] = result
        return result

    def _match_sigma(
        self,
        path: Path,
        line_no: int,
        line: str,
        fields: dict[str, object],
        fmt: str,
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        candidates: list[SigmaCompiledRule] = []
        seen: set[int] = set()
        if fmt in ("csv", "zeek"):
            csv_keys = {
                str(key).lower()
                for key, value in fields.items()
                if value is not None and str(value).strip()
            }
            for rule, logsource in self._always:
                # Keyword and negation-only rules can match on text alone; run
                # them only for the log sources they were written for.
                if _logsource_applies(logsource, fmt, fields, csv_keys=csv_keys):
                    candidates.append(rule)
                    seen.add(id(rule))
            for field in fields:
                for rule in self._by_field.get(str(field).lower(), ()):
                    if id(rule) in seen:
                        continue
                    seen.add(id(rule))
                    # Field gating alone is not enough: a Zeek/Sysmon rule can
                    # share a field name (``name``, ``user_agent``) with an audit
                    # or Apache log and otherwise fire on unrelated records.
                    if _logsource_applies(
                        rule.logsource, fmt, fields, field_gated=True, csv_keys=csv_keys
                    ):
                        candidates.append(rule)
        else:
            always, by_field = self._rules_for_format(fmt)
            for rule in always:
                candidates.append(rule)
                seen.add(id(rule))
            for field in fields:
                for rule in by_field.get(str(field).lower(), ()):
                    if id(rule) in seen:
                        continue
                    seen.add(id(rule))
                    candidates.append(rule)

        if not candidates:
            return matches
        eval_fields = self.sigma_engine.prepare_row(fields)
        context: dict[str, Any] = {}
        context_ready = False
        event_time: datetime | None = None
        for rule in candidates:
            if not self.sigma_engine.evaluate(rule, eval_fields, prepared=True):
                continue
            if not context_ready:
                context = {
                    key: fields[key]
                    for key in _CONTEXT_KEYS
                    if fields.get(key) not in (None, "")
                }
                event_time = parse_event_time(fields)
                if event_time is not None:
                    context["event_time"] = event_time.isoformat()
                context_ready = True
            matched: dict[str, Any] = {
                "line": line[:_EXCERPT],
                "log_format": fmt,
            }
            if fmt == "csv":
                matched["fields"] = _bounded_fields(fields)
            matches.append(
                RuleMatch(
                    rule_id=rule.rule_id,
                    rule_type="SIGMA_MEMORY",
                    rule_name=rule.title,
                    severity=rule.level,
                    tags=list(rule.tags),
                    meta={
                        "module": "logs",
                        "source": rule.rule_id.removeprefix("sigma:"),
                        "file": str(path),
                        "line": line_no,
                        "log_format": fmt,
                        **context,
                    },
                    matched_data=matched,
                    row_pk=line_no,
                    table=str(path),
                    origin="logs",
                    timestamp=event_time or datetime.now(UTC),
                )
            )
        return matches

    def _match_iocs(
        self,
        path: Path,
        line_no: int,
        line: str,
        fmt: str,
        fields: dict[str, object] | None = None,
    ) -> list[RuleMatch]:
        assert self.ioc_matcher is not None
        matches: list[RuleMatch] = []
        seen: set[str] = set()
        row: dict[str, str] = {"line": line}
        user_agent = fields.get("user_agent") if fields else None
        if user_agent is not None:
            row["user_agent"] = str(user_agent)
        for match in self.ioc_matcher.match_row(row, list(row)):
            if match.rule_id in seen:
                continue
            seen.add(match.rule_id)
            match.table = str(path)
            match.row_pk = line_no
            match.origin = "logs"
            match.meta["module"] = "logs"
            match.meta["file"] = str(path)
            match.meta["line"] = line_no
            match.meta["log_format"] = fmt
            event_time = parse_event_time(fields) if fields else None
            if event_time is not None:
                match.meta["event_time"] = event_time.isoformat()
                match.timestamp = event_time
            if fields:
                for key in _CONTEXT_KEYS:
                    if fields.get(key) not in (None, ""):
                        match.meta.setdefault(key, fields[key])
            match.matched_data = {
                "file": str(path),
                "line_number": line_no,
                "line": line[:_EXCERPT],
            }
            if fmt == "csv" and fields:
                match.matched_data["fields"] = _bounded_fields(fields)
            matches.append(match)
        return matches

    def _apply_sql_injection_policy(self, matches: list[RuleMatch]) -> list[RuleMatch]:
        """Apply the SQL-injection severity policy to log matches.

        This covers both bundled internal rules and downloaded SigmaHQ rules
        (whose YAML can change independently):

        * HTTP 404 probes are discarded;
        * successful requests (2xx/5xx) are HIGH;
        * a successful GET whose transferred response body is at least
          ``sql_injection_critical_bytes`` is CRITICAL;
        * 403 responses are downgraded one level by the generic HTTP failure
          policy;
        * other failed statuses are capped at MEDIUM.
        """

        threshold = max(0, int(self.config.sql_injection_critical_bytes))
        kept: list[RuleMatch] = []
        for match in matches:
            meta = match.meta or {}
            if meta.get("module") != "logs":
                kept.append(match)
                continue
            if match.rule_type == "IOC":
                kept.append(match)
                continue
            descriptor = f"{match.rule_name} {match.rule_id}".lower()
            if not (
                "sqli" in descriptor
                or ("sql" in descriptor and "injection" in descriptor)
            ):
                kept.append(match)
                continue
            status = _int_value(meta.get("status"))
            if status == 404:
                continue
            original = match.severity
            severity = str(original).upper()
            if status is not None and not (
                200 <= status < 300 or 500 <= status < 600
            ):
                # 403 is handled by _apply_http_failure_downgrade so a
                # CRITICAL/HIGH match is reduced by exactly one level, not
                # capped twice. Other failed statuses keep the SQLi policy.
                if status != 403 and severity in ("CRITICAL", "HIGH"):
                    match.severity = "MEDIUM"
            elif status is not None:
                method = str(meta.get("method") or meta.get("cs-method") or "").upper()
                transferred = None
                for key in ("body_bytes_sent", "bytes", "sc-bytes", "size"):
                    transferred = _int_value(meta.get(key))
                    if transferred is not None:
                        break
                if method == "GET" and transferred is not None and transferred >= threshold:
                    match.severity = "CRITICAL"
                else:
                    match.severity = "HIGH"
            if match.severity != original:
                meta["severity_original"] = original
            kept.append(match)
        return kept

    @staticmethod
    def _rule_family(match: RuleMatch) -> str | None:
        """Return a category key only for findings that express the same thing.

        Different rules may legitimately match the same log line for different
        reasons (for example a scanner User-Agent and a SQLi payload): those
        findings must not be collapsed into one.
        """

        descriptor = f"{match.rule_name} {match.rule_id}".lower()
        if "sqli" in descriptor or (
            "sql" in descriptor and "injection" in descriptor
        ):
            return "sql_injection"
        title = " ".join(str(match.rule_name or "").lower().split())
        return f"title:{title}" if title else None

    def _apply_log_event_deduplication(self, matches: list[RuleMatch]) -> list[RuleMatch]:
        """Drop downloaded findings that duplicate the same bundled detection.

        Deduplication is scoped to the same detection category on the same log
        event (for example the bundled SQLi rule and the downloaded SQLi rule).
        Distinct findings on the same line, such as a scanner User-Agent and an
        SQLi payload, are all preserved.
        """

        internal_events: set[tuple[str, int, str]] = set()
        for match in matches:
            meta = match.meta or {}
            if meta.get("module") != "logs" or match.rule_type == "IOC":
                continue
            source = str(meta.get("source") or "").replace("\\", "/")
            if "/internal/" not in source:
                continue
            family = self._rule_family(match)
            if family is None:
                continue
            file_value = meta.get("file")
            line_no = _int_value(meta.get("line"))
            if file_value and line_no is not None:
                internal_events.add((str(file_value), line_no, family))
        if not internal_events:
            return matches
        kept: list[RuleMatch] = []
        for match in matches:
            meta = match.meta or {}
            if meta.get("module") != "logs" or match.rule_type == "IOC":
                kept.append(match)
                continue
            source = str(meta.get("source") or "").replace("\\", "/")
            file_value = meta.get("file")
            line_no = _int_value(meta.get("line"))
            family = self._rule_family(match)
            if (
                "/internal/" not in source
                and file_value
                and line_no is not None
                and family is not None
                and (str(file_value), line_no, family) in internal_events
            ):
                continue
            kept.append(match)
        return kept

    def _apply_http_filter(self, matches: list[RuleMatch]) -> list[RuleMatch]:
        """Reduce noise from failed web requests.

        A request whose HTTP status means it did *not* succeed (by default the
        4xx client errors: 400/401/403/404/405/501) is treated as noise, the
        same way a 404 is. A few such requests are dropped; many repeated ones
        from the same client for the same rule and status (fuzzing /
        reconnaissance) collapse into a single aggregated finding. Any other
        status is kept unchanged — in particular 5xx, which often signals a
        *successful* exploit that made the server error. Only matches that
        carry an HTTP ``status`` are considered.
        """

        if not self.config.http_filter:
            return matches

        failed = {int(code) for code in self.config.http_failed_statuses}
        if not failed:
            return matches

        threshold = max(1, self.config.http_repeat_threshold)
        kept: list[RuleMatch] = []
        groups: dict[tuple[str, str, int], list[RuleMatch]] = {}

        for match in matches:
            meta = match.meta or {}
            if meta.get("module") != "logs":
                kept.append(match)
                continue
            # IOC hits on a failed request are still evidence (e.g. a known
            # malicious client or user-agent probing a 404): never treat them
            # as HTTP noise.
            if match.rule_type == "IOC":
                kept.append(match)
                continue
            status = meta.get("status")
            if status is None:
                kept.append(match)
                continue
            try:
                status_int = int(status)
            except (TypeError, ValueError):
                kept.append(match)
                continue
            if status_int not in failed:
                kept.append(match)
                continue
            client = str(
                meta.get("client_ip")
                or meta.get("remote_addr")
                or meta.get("client")
                or ""
            )
            groups.setdefault((match.rule_id, client, status_int), []).append(match)

        for (_rule_id, _client, _status), items in groups.items():
            if len(items) < threshold:
                continue  # too few failed requests: discard as noise
            kept.append(self._aggregate_failed(items))

        return kept

    def _apply_http_failure_downgrade(self, matches: list[RuleMatch]) -> list[RuleMatch]:
        """Downgrade web-log findings whose request ended in HTTP 403/404.

        A denied or missing resource is weaker evidence than a successful
        request, so the alert is reduced by one severity level (CRITICAL ->
        HIGH -> MEDIUM -> LOW -> INFO).  This runs after the HTTP noise filter
        so both individual matches and repeated-probe aggregates are scaled.
        """

        kept: list[RuleMatch] = []
        for match in matches:
            meta = match.meta or {}
            if meta.get("module") != "logs":
                kept.append(match)
                continue
            status = _int_value(meta.get("status"))
            if status is None:
                status = _int_value(meta.get("http_status"))
            if status in (403, 404):
                self._downgrade_match(match, meta)
            kept.append(match)
        return kept

    def _apply_firewall_filter(self, matches: list[RuleMatch]) -> list[RuleMatch]:
        """Classify IOC findings on firewall logs by traffic direction.

        * Outbound traffic toward an IOC destination keeps its original
          severity (potential C2/lateral-movement attempts, even when blocked).
        * Inbound traffic from an external IOC source must repeat at least
          ``firewall_inbound_repeat_threshold`` times for the same rule and
          source; below that it is ordinary internet noise and is dropped.
          Above it, allowed traffic keeps its severity while non-allowed
          (blocked/failed/teardown/...) traffic is downgraded one level.
        * Other blocked IOC matches follow the generic rule: isolated hits are
          dropped, persistent single-endpoint hits are downgraded, and
          multi-endpoint hits keep their original severity.

        Only IOC matches carrying at least one network endpoint are affected.
        """

        if not self.config.firewall_filter:
            return matches
        blocked_actions = {
            str(action).strip().lower()
            for action in self.config.firewall_blocked_actions
        }
        allowed_actions = {
            str(action).strip().lower()
            for action in self.config.firewall_allowed_actions
        }
        if not blocked_actions and not allowed_actions:
            return matches
        repeat_threshold = max(1, int(self.config.firewall_repeat_threshold))
        inbound_threshold = max(
            1, int(self.config.firewall_inbound_repeat_threshold)
        )

        counts: dict[tuple[str, str], int] = {}
        inbound_counts: dict[tuple[str, str], int] = {}
        rule_sources: dict[str, set[str]] = {}
        rule_destinations: dict[str, set[str]] = {}
        rule_targets: dict[str, set[tuple[str, str]]] = {}
        source_destinations: dict[str, set[str]] = {}
        source_targets: dict[str, set[tuple[str, str]]] = {}
        # rule_id, src, dst, dst_port, action, internal_src,
        # source_ioc, destination_ioc, inbound_external, outbound
        tracked: dict[
            int, tuple[str, str, str, str, str, bool, bool, bool, bool, bool]
        ] = {}

        for index, match in enumerate(matches):
            if match.rule_type != "IOC":
                continue
            meta = match.meta or {}
            action = str(meta.get("action") or "").strip().lower()
            log_format = str(meta.get("log_format") or "").lower()
            if not action and log_format not in (
                "firewall",
                "cisco_asa",
                "pfsense",
                "paloalto",
            ):
                continue
            src = str(meta.get("src_ip") or meta.get("remote_addr") or "").strip()
            dst = str(meta.get("dst_ip") or "").strip()
            if not src and not dst:
                continue
            rule_id = match.rule_id or match.rule_name
            destination_ioc = self._ioc_matches_address(meta, rule_id, dst)
            source_ioc = self._ioc_matches_address(meta, rule_id, src)
            internal_src = self._is_internal_address(src)
            outbound = destination_ioc and (internal_src or not source_ioc)
            inbound_external = (
                source_ioc and not internal_src and not destination_ioc
            )
            if not inbound_external and action not in blocked_actions:
                continue
            subject = src or dst
            if inbound_external:
                key = (rule_id, subject)
                inbound_counts[key] = inbound_counts.get(key, 0) + 1
            if action in blocked_actions:
                counts[(rule_id, subject)] = counts.get((rule_id, subject), 0) + 1
                dst_port = str(meta.get("dst_port") or "").strip()
                if src:
                    rule_sources.setdefault(rule_id, set()).add(src)
                if dst:
                    rule_destinations.setdefault(rule_id, set()).add(dst)
                    rule_targets.setdefault(rule_id, set()).add((dst, dst_port))
                    if src:
                        source_destinations.setdefault(src, set()).add(dst)
                        source_targets.setdefault(src, set()).add((dst, dst_port))
            tracked[index] = (
                rule_id,
                src,
                dst,
                str(meta.get("dst_port") or "").strip(),
                action,
                internal_src,
                source_ioc,
                destination_ioc,
                inbound_external,
                outbound,
            )

        if not tracked:
            return matches

        kept: list[RuleMatch] = []
        for index, match in enumerate(matches):
            entry = tracked.get(index)
            if entry is None:
                kept.append(match)
                continue
            (
                rule_id,
                src,
                dst,
                _dst_port,
                action,
                internal_src,
                source_ioc,
                destination_ioc,
                inbound_external,
                outbound,
            ) = entry
            subject = src or dst
            meta = match.meta if match.meta is not None else {}

            if inbound_external:
                repeat = inbound_counts.get((rule_id, subject), 0)
                if repeat < inbound_threshold:
                    continue
                meta["firewall_direction"] = "inbound"
                if source_ioc:
                    meta["firewall_source_ioc"] = True
                passed = action in allowed_actions
                if not passed:
                    self._downgrade_match(match, meta)
                    meta["firewall_blocked"] = True
                    meta["firewall_action"] = action
                match.meta = meta
                kept.append(match)
                continue

            if outbound:
                meta["firewall_direction"] = "outbound"
                meta["firewall_destination_ioc"] = True
                if internal_src:
                    meta["firewall_internal_source"] = True
                if action in blocked_actions:
                    meta["firewall_blocked"] = True
                    meta["firewall_action"] = action
                match.meta = meta
                kept.append(match)
                continue

            # Generic fallback for blocked IOC matches whose direction cannot
            # be inferred (non-IP indicators, ambiguous endpoint roles).
            repeated = counts.get((rule_id, subject), 0)
            multiple = (
                len(rule_sources.get(rule_id, ())) > 1
                or len(rule_destinations.get(rule_id, ())) > 1
                or len(rule_targets.get(rule_id, ())) > 1
                or len(source_destinations.get(src, ())) > 1
                or len(source_targets.get(src, ())) > 1
            )
            if repeated < repeat_threshold and not multiple:
                continue
            if not multiple:
                self._downgrade_match(match, meta)
            meta["firewall_blocked"] = True
            meta["firewall_action"] = action
            if multiple:
                meta["firewall_multiple_endpoints"] = True
            if internal_src:
                meta["firewall_internal_source"] = True
            if destination_ioc:
                meta["firewall_destination_ioc"] = True
            match.meta = meta
            kept.append(match)
        return kept

    @staticmethod
    def _downgrade_match(match: RuleMatch, meta: dict[str, Any]) -> None:
        original = match.severity
        downgraded = _SEVERITY_DOWNGRADE.get(str(original).upper(), original)
        if downgraded != original:
            meta["severity_original"] = original
            match.severity = downgraded

    @staticmethod
    def _ioc_matches_address(
        meta: dict[str, Any], rule_id: str, address: str
    ) -> bool:
        """Whether the matched IOC identifies ``address``."""

        if not address:
            return False
        ioc_type = str(meta.get("ioc_type") or "").lower()
        ioc_value = str(meta.get("ioc_value") or "").strip()
        if not ioc_type or not ioc_value:
            parts = str(rule_id or "").split(":", 2)
            if len(parts) == 3 and parts[0] == "ioc":
                ioc_type, ioc_value = parts[1].lower(), parts[2]
        if ioc_type not in ("ipv4", "ipv6", "cidr"):
            return False
        try:
            candidate = ipaddress.ip_address(address)
            if ioc_type == "cidr":
                return candidate in ipaddress.ip_network(ioc_value, strict=False)
            return candidate == ipaddress.ip_address(ioc_value)
        except ValueError:
            return False

    def _is_internal_address(self, value: str) -> bool:
        if not value:
            return False
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        if address.is_private or address.is_loopback or address.is_link_local:
            return True
        return any(
            address.version == network.version and address in network
            for network in self._internal_networks
        )

    @staticmethod
    def _aggregate_failed(items: list[RuleMatch]) -> RuleMatch:
        """Build one recon/fuzzing finding from repeated failed requests."""

        first = items[0]
        status = int((first.meta or {}).get("status"))
        targets = sorted({str(m.meta.get("path") or m.table) for m in items})
        samples: list[dict[str, object]] = []
        for match in items[:5]:
            line = (match.matched_data or {}).get("line")
            if line:
                samples.append(
                    {
                        "file": match.meta.get("file"),
                        "line": match.meta.get("line"),
                        "text": line,
                    }
                )
        meta = dict(first.meta)
        times = [
            match.timestamp
            for match in items
            if isinstance(match.timestamp, datetime)
        ]
        first_time = min(times) if times else first.timestamp
        last_time = max(times) if times else first.timestamp
        meta.update(
            {
                "aggregated": True,
                "occurrences": len(items),
                "http_status": status,
                "client": first.meta.get("remote_addr") or first.meta.get("client"),
                "distinct_targets": len(targets),
                "targets": targets[:20],
                "first_seen": first_time.isoformat() if first_time else None,
                "last_seen": last_time.isoformat() if last_time else None,
                "event_first": first_time.isoformat() if first_time else None,
                "event_last": last_time.isoformat() if last_time else None,
            }
        )
        return RuleMatch(
            rule_id=first.rule_id,
            rule_type=first.rule_type,
            rule_name=f"{first.rule_name} (repeated {status} probes)",
            severity=first.severity,
            tags=list(first.tags),
            meta=meta,
            matched_data={
                "log_format": first.matched_data.get("log_format"),
                "occurrences": len(items),
                "http_status": status,
                "sample_lines": samples,
            },
            row_pk=first.row_pk,
            table=first.table,
            origin=first.origin or "logs",
            timestamp=first_time,
        )

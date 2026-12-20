"""Log-file scanner: parse lines, evaluate Sigma rules and match IOCs."""

from __future__ import annotations

import asyncio
import csv
import gzip
import multiprocessing
import os
import re
import time
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from vindex.config import VindexSettings, effective_internal_networks
from vindex.core.custody import EvidenceManifest
from vindex.core.logparse import csv_row_fields, parse_line, prepare_csv_headers
from vindex.core.logsource import (
    category_required_fields_present,
    channel_matches_service,
)
from vindex.core.paths import expand_paths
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
    "user_agent",
    "vhost",
    "src_ip",
    "dst_ip",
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


def _csv_logsource_applies(
    logsource: dict[str, object],
    fields: dict[str, Any],
    *,
    field_gated: bool = False,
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
        "cisco",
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
        return _csv_logsource_applies(logsource, fields or {}, field_gated=field_gated)
    if fmt == "csv":
        return _csv_logsource_applies(logsource, fields or {}, field_gated=field_gated)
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


def _init_worker(settings_payload: dict) -> None:
    """Compile rules and build the IOC matcher once per worker process."""

    global _WORKER
    settings = VindexSettings.model_validate(settings_payload)
    engine = SigmaEngine(
        mode="memory", internal_networks=effective_internal_networks(settings)
    )
    rules: list[SigmaCompiledRule] = []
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


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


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
    ) -> None:
        self.settings = settings
        self.verbose = verbose
        self.progress = progress
        self.custody = custody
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
        self.ioc_matcher = ioc_matcher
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
        if self.custody is not None:
            for path in paths:
                self.custody.add_file(path, module="logs")
        started = time.monotonic()
        done = 0
        progress_lines = 0
        progress_matches = 0
        total = len(paths)
        last_emit = started
        total_bytes = sum(_file_size(path) for path in paths)
        if self.progress is not None:
            self.progress.add("logs", "logs", unit="files", total=total)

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
                and done != total
                and now - last_emit < _PROGRESS_INTERVAL
            ):
                return
            last_emit = now
            elapsed = max(now - started, 1e-9)
            log(
                f"logs: {done}/{total} file(s), "
                f"{progress_lines} line(s), {progress_matches} match(es), "
                f"{progress_lines / elapsed:.0f} lines/s"
            )

        if self.settings.scan.use_processes and len(paths) > 1:
            log(f"logs: {len(paths)} file(s), worker processes enabled")
            raw = await self._scan_in_processes(paths, record)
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

            raw = await asyncio.gather(*(_one(path) for path in paths))

        matches: list[RuleMatch] = []
        errors: list[str] = list(enum_errors)
        lines = 0
        for found, count, error in raw:
            matches.extend(found)
            lines += count
            if error:
                errors.append(error)

        matches = self._apply_http_filter(matches)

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
        self, paths: list[Path], record: Any
    ) -> list[tuple[list[RuleMatch], int, str | None]]:
        """Scan files across processes: rule evaluation is CPU- and GIL-bound."""

        workers = max(
            1,
            min(
                self.settings.scan.effective_max_workers,
                len(paths),
                os.cpu_count() or 1,
            ),
        )
        payload = self.settings.model_dump(mode="json")
        context = multiprocessing.get_context("spawn")
        loop = asyncio.get_running_loop()
        raw: list[tuple[list[RuleMatch], int, str | None]] = []
        with ProcessPoolExecutor(
            max_workers=workers,
            mp_context=context,
            initializer=_init_worker,
            initargs=(payload,),
        ) as pool:
            with safe_worker_spawn():
                futures = [
                    loop.run_in_executor(pool, _scan_path, str(path)) for path in paths
                ]
            for future in asyncio.as_completed(futures):
                try:
                    result = await future
                except Exception as exc:  # pragma: no cover - worker failure
                    result = ([], 0, f"{type(exc).__name__}: {exc}")
                record(result[0], result[1])
                raw.append(result)
        return raw

    def _scan_file(self, path: Path) -> tuple[list[RuleMatch], int, str | None]:
        if self.format == "csv" or (self.format == "auto" and _is_csv_path(path)):
            return self._scan_csv_file(path)
        matches: list[RuleMatch] = []
        lines = 0
        zeek_fields: list[str] | None = None
        zeek_sep = "\t"
        try:
            opener = gzip.open if path.suffix.lower() == ".gz" else open
            last_report = time.monotonic()
            with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
                for line_no, raw_line in enumerate(handle, start=1):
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
        for rule, logsource in self._always:
            # Keyword and negation-only rules can match on text alone; run
            # them only for the log sources they were written for.
            if _logsource_applies(logsource, fmt, fields):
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
                if _logsource_applies(rule.logsource, fmt, fields, field_gated=True):
                    candidates.append(rule)

        context = {
            key: fields[key]
            for key in _CONTEXT_KEYS
            if fields.get(key) not in (None, "")
        }
        eval_fields = self.sigma_engine.prepare_row(fields) if candidates else fields
        for rule in candidates:
            if not self.sigma_engine.evaluate(rule, eval_fields, prepared=True):
                continue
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
            client = str(meta.get("remote_addr") or meta.get("client") or "")
            groups.setdefault((match.rule_id, client, status_int), []).append(match)

        for (_rule_id, _client, _status), items in groups.items():
            if len(items) < threshold:
                continue  # too few failed requests: discard as noise
            kept.append(self._aggregate_failed(items))

        return kept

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
        meta.update(
            {
                "aggregated": True,
                "occurrences": len(items),
                "http_status": status,
                "client": first.meta.get("remote_addr") or first.meta.get("client"),
                "distinct_targets": len(targets),
                "targets": targets[:20],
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
            timestamp=first.timestamp,
        )

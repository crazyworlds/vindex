"""Log-file scanner: parse lines, evaluate Sigma rules and match IOCs."""

from __future__ import annotations

import asyncio
import gzip
import multiprocessing
import os
import time
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from vindex.config import VindexSettings
from vindex.core.logparse import parse_line
from vindex.core.paths import expand_paths
from vindex.exceptions import VindexError
from vindex.ioc.loader import load_configured
from vindex.ioc.matcher import IOCMatcher
from vindex.log import log
from vindex.models import RuleMatch, ScanResult
from vindex.progress import ScanProgress
from vindex.rules.registry import discover_rule_files
from vindex.rules.sigma_engine import SigmaCompiledRule, SigmaEngine

_FORMATS = {"auto", "apache", "nginx", "combined", "json", "syslog", "kv", "raw"}
_EXCERPT = 500
# Minimum seconds between progress lines (keeps output readable on datasets
# that range from a single file to millions).
_PROGRESS_INTERVAL = 3.0


def _logsource_applies(logsource: dict[str, object], fmt: str) -> bool:
    """Whether a rule written for a Sigma log source should run on ``fmt``."""

    if not logsource:
        return True  # curated rules without a log source
    category = str(logsource.get("category") or "").lower()
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()

    if fmt in ("apache", "nginx", "combined", "raw", "json", "kv"):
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
    return False


_WORKER: LogScanner | None = None


def _init_worker(settings_payload: dict) -> None:
    """Compile rules and build the IOC matcher once per worker process."""

    global _WORKER
    settings = VindexSettings.model_validate(settings_payload)
    engine = SigmaEngine(mode="memory")
    rules: list[SigmaCompiledRule] = []
    for path in discover_rule_files(settings.logs.sigma_dirs, (".yml", ".yaml")):
        try:
            compiled = engine.compile(path)
        except Exception:
            continue
        if isinstance(compiled, SigmaCompiledRule):
            rules.append(compiled)
    indicators = load_configured(settings.iocs)
    matcher = IOCMatcher(indicators) if indicators else None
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
    ) -> None:
        self.settings = settings
        self.verbose = verbose
        self.progress = progress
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
                self._by_field.setdefault(field, []).append(rule)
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

        paths = list(expand_paths(self.config.paths, exclude=self.config.exclude))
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
                    result = await asyncio.to_thread(self._scan_file, path)
                record(result[0], result[1])
                return result

            raw = await asyncio.gather(*(_one(path) for path in paths))

        matches: list[RuleMatch] = []
        errors: list[str] = []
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
        matches: list[RuleMatch] = []
        lines = 0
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
                    try:
                        fields, fmt = parse_line(line, self.format)
                    except ValueError as exc:
                        return matches, lines, f"{path}: {exc}"
                    matches.extend(self._match_sigma(path, line_no, line, fields, fmt))
                    if self.ioc_matcher is not None and self.config.ioc_matching:
                        matches.extend(
                            self._match_iocs(path, line_no, line, fmt, fields)
                        )
        except (OSError, EOFError, zlib.error) as exc:
            return matches, lines, f"{path}: {exc}"
        return matches, lines, None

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
            if _logsource_applies(logsource, fmt):
                candidates.append(rule)
                seen.add(id(rule))
        for field in fields:
            for rule in self._by_field.get(field, ()):
                if id(rule) not in seen:
                    seen.add(id(rule))
                    candidates.append(rule)

        context = {
            key: fields[key]
            for key in ("remote_addr", "method", "path", "status", "user_agent", "vhost")
            if fields.get(key) not in (None, "")
        }
        eval_fields = self.sigma_engine.prepare_row(fields) if candidates else fields
        for rule in candidates:
            if not self.sigma_engine.evaluate(rule, eval_fields, prepared=True):
                continue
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
                    matched_data={"line": line[:_EXCERPT], "log_format": fmt},
                    row_pk=line_no,
                    table=str(path),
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
            match.meta["module"] = "logs"
            match.meta["file"] = str(path)
            match.meta["line"] = line_no
            match.meta["log_format"] = fmt
            match.matched_data = {
                "file": str(path),
                "line_number": line_no,
                "line": line[:_EXCERPT],
            }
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
            timestamp=first.timestamp,
        )

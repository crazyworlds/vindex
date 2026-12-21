"""Windows Event Log (.evtx) scanner: flatten records, evaluate Sigma/YARA/IOC.

Each record is parsed by ``python-evtx`` (lazy optional dependency), converted
from XML to a flat field mapping compatible with Sigma Windows rules
(``EventID``, ``Channel``, ``Computer``, ``EventData``/``UserData`` values) and
evaluated against the configured rule engines:

* Sigma rules (Windows log sources, filtered by ``service``/``channel``);
* YARA rules on the record XML bytes (``evtx.yara_dirs``);
* IOC indicators over every parsed field.
"""

from __future__ import annotations

import asyncio
import math
import multiprocessing
import os
import pickle
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.config import VindexSettings, effective_internal_networks
from vindex.core.custody import EvidenceManifest, hash_file
from vindex.core.evtx_reader import record_xml
from vindex.core.logsource import (
    CATEGORY_REQUIRED_FIELDS as _CATEGORY_REQUIRED_FIELDS,
)
from vindex.core.logsource import (
    channel_matches_service as _channel_matches_service,
)
from vindex.core.paths import expand_paths
from vindex.core.scan_cache import FileScanCache
from vindex.core.timeline import build_row, write_shard
from vindex.core.timewindow import in_window, parse_bound
from vindex.exceptions import VindexError
from vindex.ioc.loader import load_configured, load_configured_whitelist
from vindex.ioc.matcher import IOCMatcher
from vindex.log import log
from vindex.models import RuleMatch, ScanResult
from vindex.progress import ScanProgress
from vindex.rules.registry import discover_rule_files
from vindex.rules.sigma_engine import SigmaCompiledRule, SigmaEngine
from vindex.utils.spawn import safe_worker_spawn

_FIELD_LIMIT = 1000
_MAX_FIELDS = 200
_PROGRESS_INTERVAL = 3.0
_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

# Field aliases: Windows Security events use different EventData names than
# Sysmon, while Sigma process-creation rules normally address Sysmon names.
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "Image": ("NewProcessName",),
    "ParentImage": ("ParentProcessName", "CreatorProcessName"),
}


def evtx_rule_applies_to_evtx(
    logsource: dict[str, Any] | None, *, curated: bool = False
) -> bool:
    """Whether a Sigma rule is intended for Windows event log records.

    Shared Sigma directories (``rules.sigma_dirs``) are filtered to rules with
    ``product: windows`` so database/web/log rules are not applied. Rules
    placed in an EVTX-only extra directory may also omit the logsource
    (curated rules): pass ``curated=True`` for those.
    """

    if not logsource:
        return curated
    product = str(logsource.get("product") or "").lower()
    return product == "windows"


def _path_under_any(path: Any, directories: list[Path]) -> bool:
    if not directories:
        return False
    try:
        resolved = Path(path).resolve()
    except OSError:
        resolved = Path(path)
    return any(resolved == directory or directory in resolved.parents for directory in directories)


_HAYABUSA_RULE_SUBDIRS = (
    "sigma/builtin",
    "sigma/sysmon",
    "hayabusa/builtin",
    "hayabusa/sysmon",
)
_HAYABUSA_SKIP_STATUS = frozenset({"deprecated", "unsupported"})
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _title_key(title: str) -> str:
    return " ".join(title.split()).casefold()


def _hayabusa_excluded_ids(root: Path) -> set[str]:
    """Rule ids retired by Hayabusa's own config (replaced, noisy, etc.)."""

    excluded: set[str] = set()
    config_dir = root / "config"
    if not config_dir.is_dir():
        return excluded
    for name in ("exclude_rules.txt", "noisy_rules.txt"):
        try:
            text = (config_dir / name).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            before_comment = line.split("#", 1)[0].strip()
            for token in before_comment.split():
                token = token.lower()
                if _UUID_RE.match(token):
                    excluded.add(token)
    return excluded


def _hayabusa_rule_paths(root: Path) -> list[Path]:
    paths: list[Path] = []
    for subdir in _HAYABUSA_RULE_SUBDIRS:
        base = root / subdir
        if base.is_dir():
            paths.extend(discover_rule_files([str(base)], (".yml", ".yaml")))
    return paths


def compile_evtx_sigma_rules(
    settings: VindexSettings,
    engine: SigmaEngine,
    *,
    cache: Any | None = None,
    config_hash: str = "",
    on_error: Callable[[Any, Exception], None] | None = None,
) -> list[SigmaCompiledRule]:
    """Compile the EVTX Sigma rule set from Sigma + EVTX-extra + Hayabusa.

    Hayabusa-rules (``evtx.hayabusa_dirs``) are loaded first so their curated
    EVTX rules take precedence: Sigma duplicates matched by normalized title
    are skipped, along with Hayabusa's deprecated, unsupported, noisy and
    explicitly excluded rules.
    """

    extra_dirs = [
        Path(d).expanduser().resolve() for d in settings.evtx.extra_sigma_dirs
    ]
    shared_dirs = list(settings.rules.sigma_dirs)
    hayabusa_dirs = [
        Path(d).expanduser().resolve() for d in settings.evtx.hayabusa_dirs
    ]
    rules: list[SigmaCompiledRule] = []
    hayabusa_titles: set[str] = set()

    def _compile(path: Any) -> SigmaCompiledRule:
        if cache is not None and config_hash:
            cached = cache.get(str(path), config_hash)
            if isinstance(cached, SigmaCompiledRule):
                return cached
        compiled = engine.compile(path)
        if not isinstance(compiled, SigmaCompiledRule):
            raise TypeError("EVTX Sigma rule did not compile to SigmaCompiledRule")
        if cache is not None and config_hash:
            cache.set(str(path), config_hash, compiled)
        return compiled

    for root in hayabusa_dirs:
        if not root.is_dir():
            continue
        excluded = _hayabusa_excluded_ids(root)
        for path in _hayabusa_rule_paths(root):
            try:
                compiled = _compile(path)
            except Exception as exc:
                if on_error is not None:
                    on_error(path, exc)
                continue
            # Every Hayabusa title supersedes the SigmaHQ counterpart, even
            # when the Hayabusa copy is skipped below: Hayabusa has normally
            # replaced it with a builtin rule or intentionally retired it.
            hayabusa_titles.add(_title_key(compiled.title))
            if compiled.status in _HAYABUSA_SKIP_STATUS:
                continue
            if compiled.sigma_id and compiled.sigma_id in excluded:
                continue
            if not evtx_rule_applies_to_evtx(compiled.logsource, curated=True):
                continue
            rules.append(compiled)

    evtx_dirs = list(
        dict.fromkeys([*shared_dirs, *settings.evtx.extra_sigma_dirs])
    )
    for path in discover_rule_files(evtx_dirs, (".yml", ".yaml")):
        try:
            compiled = _compile(path)
        except Exception as exc:
            if on_error is not None:
                on_error(path, exc)
            continue
        if _title_key(compiled.title) in hayabusa_titles:
            continue
        extra = _path_under_any(path, extra_dirs)
        if evtx_rule_applies_to_evtx(compiled.logsource, curated=extra):
            rules.append(compiled)
    return rules


_BINARY_YARA_IMPORT_RE = re.compile(
    r'^\s*import\s+"(?:pe|elf|macho|dotnet)"', re.MULTILINE | re.IGNORECASE
)


def _is_evtx_compatible_yara_rule(path: Any) -> bool:
    """Exclude binary-format YARA files when scanning EVTX XML text.

    Rules that import PE/ELF/Mach-O/dotnet modules inspect executable formats
    and cannot meaningfully match event XML; running them there only wastes CPU
    and creates short-string false positives (e.g. hex MAC fragments inside
    logon IDs).
    """

    try:
        source = Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return True  # let the compiler report unreadable files
    return _BINARY_YARA_IMPORT_RE.search(source) is None


_LOG_YARA_RULE_RE = re.compile(
    r"(?m)^\s*(?:private\s+|global\s+)?rule\s+(?:LOG_|EVTX_)\w*",
    re.IGNORECASE,
)


def _is_log_oriented_yara_file(path: Any) -> bool:
    """Whether a YARA file defines log-oriented rules (``LOG_*``/``EVTX_*``).

    Some rule files mix the log rule with companion detection rules for the
    same intrusion (for example ``LOG_EXPL_NemesIIS...`` plus ``EXPL_NemesIIS...``):
    the whole file is kept when it contains at least one log-oriented rule.
    """

    try:
        source = Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return _LOG_YARA_RULE_RE.search(source) is not None


def evtx_yara_rule_paths(settings: VindexSettings) -> list[Path]:
    """Return the YARA rule files applied to EVTX record XML.

    Explicit ``evtx.yara_dirs`` always win (all compatible rules are loaded).
    Otherwise, when ``evtx.auto_log_yara`` is enabled, log-oriented rules from
    ``rules.yara_dirs`` are selected automatically so IIS/ASP.NET and web-log
    exploit signatures run on EVTX records without loading the binary corpus.
    """

    explicit = list(settings.evtx.yara_dirs)
    if explicit:
        candidates = discover_rule_files(
            explicit,
            (".yar", ".yara"),
            exclude=settings.rules.yara_exclude,
        )
        return [path for path in candidates if _is_evtx_compatible_yara_rule(path)]
    if not getattr(settings.evtx, "auto_log_yara", True):
        return []
    candidates = discover_rule_files(
        settings.rules.yara_dirs,
        (".yar", ".yara"),
        exclude=settings.rules.yara_exclude,
    )
    return [
        path
        for path in candidates
        if _is_evtx_compatible_yara_rule(path) and _is_log_oriented_yara_file(path)
    ]


def compile_evtx_yara_rules(
    settings: VindexSettings,
    yara_engine: Any,
    *,
    cache_dir: str | None = None,
    on_error: Callable[[Any, Exception], None] | None = None,
) -> list[Any]:
    """Compile the YARA rules applied to EVTX record XML."""

    paths = evtx_yara_rule_paths(settings)
    if not paths:
        return []
    return list(
        yara_engine.compile_many(paths, on_error=on_error, cache_dir=cache_dir)
    )


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _read_system(element: Any, fields: dict[str, Any]) -> None:
    for child in element:
        tag = _strip_ns(child.tag)
        attributes = {_strip_ns(key): value for key, value in child.attrib.items()}
        text = (child.text or "").strip()
        if tag == "Provider":
            if attributes.get("Name"):
                fields["Provider_Name"] = attributes["Name"]
            if attributes.get("Guid"):
                fields["Provider_Guid"] = attributes["Guid"]
            continue
        if tag == "TimeCreated" and attributes.get("SystemTime"):
            fields["SystemTime"] = attributes["SystemTime"]
        if text:
            fields[tag] = text
        for key, value in attributes.items():
            if value:
                fields[f"{tag}_{key}"] = value


def _flatten_leaves(element: Any, fields: dict[str, Any]) -> None:
    children = list(element)
    tag = _strip_ns(element.tag)
    if not children:
        text = (element.text or "").strip()
        if text:
            fields[tag] = text
        for key, value in element.attrib.items():
            if value:
                fields[f"{tag}_{_strip_ns(key)}"] = value
        return
    for child in children:
        child_tag = _strip_ns(child.tag)
        if child_tag == "Data":
            name = (child.attrib.get("Name") or "").strip()
            if name:
                fields[name] = (child.text or "").strip()
                continue
        _flatten_leaves(child, fields)


def _read_event_data(element: Any, fields: dict[str, Any]) -> None:
    unnamed_data: list[str] = []
    for index, child in enumerate(element):
        tag = _strip_ns(child.tag)
        if tag == "Data":
            name = (child.attrib.get("Name") or "").strip()
            text = (child.text or "").strip()
            if name:
                fields[name] = text
            else:
                fields[f"Data{index}"] = text
                if text:
                    unnamed_data.append(text)
        elif tag == "Binary":
            fields["Binary"] = (child.text or "").strip()
        else:
            _flatten_leaves(child, fields)
    # Many external Sigma rules address unnamed EventData through the generic
    # ``Data`` field (e.g. MSSQL 18456, PowerShell classic events). Keep the
    # numbered fields for backwards compatibility and expose the joined text.
    if unnamed_data and "Data" not in fields:
        fields["Data"] = "\n".join(unnamed_data)


def flatten_evtx_record(xml: str) -> dict[str, Any]:
    """Flatten one EVTX record XML into a Sigma-friendly field mapping."""

    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return {}
    fields: dict[str, Any] = {}
    for section in root:
        name = _strip_ns(section.tag)
        if name == "System":
            _read_system(section, fields)
        elif name == "EventData":
            _read_event_data(section, fields)
        else:
            _flatten_leaves(section, fields)

    for target, sources in _FIELD_ALIASES.items():
        if fields.get(target):
            continue
        for source in sources:
            value = fields.get(source)
            if value:
                fields[target] = value
                break
    return fields


def _parse_event_time(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _bounded_fields(fields: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in list(fields.items())[:_MAX_FIELDS]:
        text = str(value)
        if len(text) > _FIELD_LIMIT:
            text = text[:_FIELD_LIMIT] + "…"
        out[key] = text
    return out


def _load_evtx_class() -> Any:
    """Return the EVTX reader class after checking python-evtx is installed.

    The reader reads chunks with ordinary file I/O instead of ``mmap`` so an
    I/O error on a damaged disk is raised as ``OSError`` rather than killing
    the process with ``SIGBUS``.
    """

    from vindex.core.evtx_reader import SafeEvtx, ensure_evtx_available

    ensure_evtx_available()
    return SafeEvtx


class _SkippedParse:
    """Counts corrupt EVTX chunks/records skipped while parsing a file."""

    __slots__ = ("records", "chunks", "first_error")

    def __init__(self) -> None:
        self.records = 0
        self.chunks = 0
        self.first_error: str | None = None

    def _remember(self, exc: Exception) -> None:
        if self.first_error is None:
            self.first_error = f"{type(exc).__name__}: {exc}"

    def add_record(self, exc: Exception) -> None:
        self.records += 1
        self._remember(exc)

    def add_chunk(self, exc: Exception) -> None:
        self.chunks += 1
        self._remember(exc)

    @property
    def total(self) -> int:
        return self.records + self.chunks


def _record_item(record: Any) -> tuple[int, str, datetime | None]:
    """Extract the scanner tuple from one python-evtx record."""

    xml = record_xml(record)
    timestamp = record.timestamp()
    if isinstance(timestamp, datetime) and timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return int(record.record_num()), xml, timestamp


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


_EVTX_MAGIC = b"ElfFile\x00"


def _is_evtx_file(path: Path) -> bool:
    """Whether ``path`` is an EVTX file: ``.evtx`` extension or ELF-chunk magic.

    Directory inputs also yield images, archives, memory dumps and Event Viewer
    metadata; only the magic header (checked on the first bytes) is read for
    files without the extension, so large non-EVTX files are never parsed.
    """

    if path.suffix.lower() == ".evtx":
        return True
    try:
        with path.open("rb") as handle:
            return handle.read(len(_EVTX_MAGIC)) == _EVTX_MAGIC
    except OSError:
        return False


_SUMMARY_FIELDS = 15
_USER_FIELDS = ("TargetUserName", "SubjectUserName", "User")
_SUMMARY_SKIP = frozenset(
    {
        "EventID",
        "Channel",
        "Computer",
        "Version",
        "Level",
        "Task",
        "Opcode",
        "Keywords",
        "SystemTime",
        "EventRecordID",
        "Provider_Name",
        "Provider_Guid",
    }
)
_SUMMARY_SKIP_PREFIXES = ("Execution_", "Correlation_", "Security_", "TimeCreated_", "Provider_")


def _event_summary(fields: dict[str, Any]) -> str:
    """Compact ``key=value`` view of the event data for timeline rows."""

    parts: list[str] = []
    for key, value in fields.items():
        if key in _SUMMARY_SKIP or key.startswith(_SUMMARY_SKIP_PREFIXES):
            continue
        text = str(value)
        if not text:
            continue
        parts.append(f"{key}={text}")
        if len(parts) >= _SUMMARY_FIELDS:
            break
    return "; ".join(parts)


def _record_row(
    path: Path,
    record_number: int,
    fields: dict[str, Any],
    event_time: datetime | None,
    found: list[RuleMatch],
) -> dict[str, str]:
    user = next(
        (str(fields[key]) for key in _USER_FIELDS if fields.get(key)),
        "",
    )
    return build_row(
        event_time=event_time,
        host=str(fields.get("Computer") or ""),
        channel=str(fields.get("Channel") or ""),
        event_id=str(fields.get("EventID") or ""),
        provider=str(fields.get("Provider_Name") or ""),
        record_id=fields.get("EventRecordID") or record_number,
        user=user,
        origin="evtx",
        source_file=str(path),
        sigma=[m.rule_name for m in found if m.rule_type == "SIGMA_MEMORY"],
        ioc=[m.rule_name for m in found if m.rule_type == "IOC"],
        yara=[m.rule_name for m in found if m.rule_type == "YARA"],
        summary=_event_summary(fields),
    )


def _count_chunks(path: Path) -> int | None:
    try:
        Evtx = _load_evtx_class()
        with Evtx(str(path)) as log_file:
            return sum(1 for _ in log_file.chunks())
    except VindexError:
        raise
    except Exception:
        return None


_WORKER: EvtxScanner | None = None


def _init_evtx_worker(
    settings_payload: dict,
    compiled_payload: bytes | None = None,
    use_cache: bool = True,
) -> None:
    """Compile EVTX rules and build the IOC matcher once per worker process.

    Sigma rules and the IOC matcher are reused from the parent when their
    serialized form is available; YARA compiled sets are not picklable, so
    workers load them through the shared disk cache instead.
    """

    global _WORKER
    from vindex.rules import create_yara_engine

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
        rules = compile_evtx_sigma_rules(settings, engine)
        indicators = load_configured(settings.iocs)
        whitelist = load_configured_whitelist(settings.iocs)
        matcher = IOCMatcher(indicators, allowlist=whitelist) if indicators else None
    yara_engine = create_yara_engine(settings)
    # Reuse the disk cache produced by the parent (or a previous run): without
    # it every worker recompiles the whole YARA corpus from scratch.
    cache_dir = settings.rules.cache_dir if use_cache else None
    yara_rules = compile_evtx_yara_rules(
        settings, yara_engine, cache_dir=cache_dir
    )
    _WORKER = EvtxScanner(
        settings,
        engine,
        rules,
        yara_rules,
        matcher,
        quiet=True,
    )


def _scan_evtx_task(task: tuple[str, int, int]) -> tuple[list[RuleMatch], int, str | None]:
    if _WORKER is None:  # pragma: no cover - pool initializer always runs
        return [], 0, "evtx worker was not initialized"
    path_text, start_chunk, end_chunk = task
    path = Path(path_text)
    if start_chunk < 0 or end_chunk < 0:
        return _WORKER._scan_file(path)
    return _WORKER._scan_file_range(path, start_chunk, end_chunk)


class EvtxScanner:
    """Scans Windows Event Log files with Sigma rules, YARA and IOCs."""

    def __init__(
        self,
        settings: VindexSettings,
        sigma_engine: SigmaEngine,
        sigma_rules: list[SigmaCompiledRule],
        yara_rules: list[Any] | None = None,
        ioc_matcher: IOCMatcher | None = None,
        verbose: bool = False,
        progress: ScanProgress | None = None,
        quiet: bool = False,
        custody: EvidenceManifest | None = None,
        use_cache: bool = True,
        cache_db: Any | None = None,
        scan_id: str = "",
        engine_version: str = "",
        rules_version: str = "",
    ) -> None:
        self.settings = settings
        self.verbose = verbose
        self.progress = progress
        self.quiet = quiet
        self.custody = custody
        self._use_cache = use_cache
        self._file_cache = FileScanCache(
            cache_db, scan_id, "evtx", engine_version, rules_version
        )
        self.cache_hits = 0
        self._file_digests: dict[Path, str] = {}
        self.config = settings.evtx
        self._since = parse_bound(settings.evtx.since, "evtx.since")
        self._until = parse_bound(settings.evtx.until, "evtx.until")
        # Per-record rows are kept only when something consumes them: the
        # timeline export or the reconciliation with external event exports.
        needs_rows = bool(settings.timeline.enabled or settings.evtx.external_events)
        self._shard_dir: Path | None = (
            Path(settings.timeline.work_dir) if needs_rows and settings.timeline.work_dir else None
        )
        self.sigma_engine = sigma_engine
        self.sigma_rules = sigma_rules
        self.yara_rules = list(yara_rules or [])
        self.ioc_matcher = ioc_matcher
        # Index rules by their gate field (same strategy as the log scanner).
        self._always: list[SigmaCompiledRule] = []
        self._by_field: dict[str, list[SigmaCompiledRule]] = {}
        self._rule_service: dict[int, str] = {}
        self._rule_required: dict[int, tuple[str, ...]] = {}
        for rule in sigma_rules:
            logsource = rule.logsource or {}
            service = str(logsource.get("service") or "").lower()
            category = str(logsource.get("category") or "").lower()
            self._rule_service[id(rule)] = service
            self._rule_required[id(rule)] = tuple(
                _CATEGORY_REQUIRED_FIELDS.get(category) or ()
            )
            if not rule.gate_enabled:
                self._always.append(rule)
                continue
            for field in rule.gate_fields:
                self._by_field.setdefault(field.lower(), []).append(rule)
        # Service/channel filtering only depends on the channel, so cache the
        # candidate lists per channel; category field checks still run per
        # record because they depend on the record's fields.
        self._channel_index: dict[
            str,
            tuple[
                tuple[SigmaCompiledRule, ...],
                dict[str, tuple[SigmaCompiledRule, ...]],
            ],
        ] = {}

    async def scan(self) -> list[ScanResult]:
        if not self.config.paths:
            raise VindexError(
                "The evtx module is enabled but evtx.paths is empty. "
                "Set evtx.paths or use --evtx PATH."
            )
        # Fail once, before touching the files, when the optional parser is
        # missing: otherwise every file fails with the same import error and
        # the progress reports a misleading "N files, 0 records".
        _load_evtx_class()

        enum_errors: list[str] = []
        candidates = list(
            expand_paths(
                self.config.paths,
                exclude=self.config.exclude,
                on_error=lambda exc: enum_errors.append(str(exc)),
            )
        )
        paths, duplicates, skipped = self._select_files(candidates)
        if skipped:
            log(f"evtx: skipped {skipped} non-EVTX file(s)")
        if duplicates:
            log(f"evtx: skipped {len(duplicates)} duplicate file(s) with identical content")
            if self.verbose:
                for duplicate, original in duplicates:
                    log(f"evtx:   {duplicate} == {original}")
        started = time.monotonic()
        done = 0
        progress_records = 0
        progress_matches = 0
        total = len(paths)
        last_emit = started
        total_bytes = sum(_file_size(path) for path in paths)

        cached_results: dict[Path, tuple[list[RuleMatch], int]] = {}
        path_hashes: dict[Path, str | None] = {}
        remaining = paths
        cache_active = self._file_cache.enabled and self._shard_dir is None
        if cache_active and paths:
            path_hashes = {
                path: self._file_digests.get(path) for path in paths
            }
            remaining = []
            for path in paths:
                sha256 = path_hashes.get(path)
                if sha256:
                    reused = self._file_cache.reuse(path, sha256)
                    if reused is not None:
                        cached_results[path] = reused
                        continue
                remaining.append(path)
            self.cache_hits = len(cached_results)
        scanned_total = len(remaining)

        if remaining and self.settings.scan.use_processes:
            raw = await self._scan_in_processes(remaining)
        elif remaining:
            if self.progress is not None:
                self.progress.add("evtx", "evtx", unit="files", total=scanned_total)

            def record(found: list[RuleMatch], count: int) -> None:
                nonlocal done, progress_records, progress_matches, last_emit
                done += 1
                progress_records += count
                progress_matches += len(found)
                if self.progress is not None:
                    self.progress.advance(
                        "evtx",
                        1,
                        detail=(
                            f"{progress_records:,} record(s) · {progress_matches:,} match(es)"
                        ),
                    )
                    return
                now = time.monotonic()
                if (
                    not self.verbose
                    and done != scanned_total
                    and now - last_emit < _PROGRESS_INTERVAL
                ):
                    return
                last_emit = now
                log(
                    f"evtx: {done}/{scanned_total} file(s), "
                    f"{progress_records} record(s), {progress_matches} match(es)"
                )

            semaphore = asyncio.Semaphore(
                max(1, self.settings.scan.effective_max_workers)
            )

            async def _one(path: Path) -> tuple[list[RuleMatch], int, str | None]:
                async with semaphore:
                    try:
                        outcome = await asyncio.to_thread(self._scan_file, path)
                    except Exception as exc:
                        outcome = ([], 0, f"{path}: {type(exc).__name__}: {exc}")
                record(outcome[0], outcome[1])
                return outcome

            raw = list(await asyncio.gather(*(_one(path) for path in remaining)))
        else:
            raw = []

        scanned_by_path = dict(zip(remaining, raw, strict=True))
        if cache_active:
            for path, (found, count, error) in scanned_by_path.items():
                if error is None:
                    sha256 = path_hashes.get(path)
                    if sha256:
                        self._file_cache.record(path, sha256, found, rows_scanned=count)

        matches: list[RuleMatch] = []
        errors: list[str] = list(enum_errors)
        records = 0
        for path in paths:
            if path in cached_results:
                found, count = cached_results[path]
            else:
                found, count, error = scanned_by_path.get(path, ([], 0, None))
                if error:
                    errors.append(error)
            matches.extend(found)
            records += count
        if self.custody is not None:
            for error in errors:
                for entry in self.custody.entries:
                    if error.startswith(f"{entry.path}:"):
                        entry.status = "error"
                        entry.detail = error[:500]
                        break

        return [
            ScanResult(
                table="evtx",
                schema=None,
                rows_scanned=records,
                matches=matches,
                errors=errors,
                bytes_scanned=total_bytes,
                files_scanned=total,
            )
        ]

    def _select_files(
        self, candidates: list[Path]
    ) -> tuple[list[Path], list[tuple[Path, Path]], int]:
        """Keep EVTX files and drop byte-identical copies.

        Returns ``(files_to_scan, [(duplicate, original), ...], skipped_count)``.
        The first path seen for a given content digest is the one scanned.
        """

        originals: dict[str, Path] = {}
        unique: list[Path] = []
        duplicates: list[tuple[Path, Path]] = []
        skipped = 0
        self._file_digests = {}
        for path in candidates:
            # Only inputs this module parses are hashed and recorded in the manifest.
            # Files of other types are not analysed, so they are only counted.
            if not _is_evtx_file(path):
                skipped += 1
                continue
            digest = hash_file(path)
            if digest is None:
                # Unreadable here: keep it so the parser reports the error.
                unique.append(path)
                if self.custody is not None:
                    self.custody.add_file(path, module="evtx", status="error", detail="unreadable")
                continue
            original = originals.setdefault(digest, path)
            if original is path:
                unique.append(path)
                self._file_digests[path] = digest
                if self.custody is not None:
                    self.custody.add_file(path, module="evtx", digest=digest)
            else:
                duplicates.append((path, original))
                if self.custody is not None:
                    self.custody.add_file(
                        path,
                        module="evtx",
                        status="duplicate",
                        digest=digest,
                        duplicate_of=original,
                        detail="byte-identical to an earlier input; not scanned",
                    )
        return unique, duplicates, skipped

    def _build_work_items(self, paths: list[Path]) -> list[tuple[str, int, int]]:
        """Split files into chunk ranges so one large EVTX also scales.

        The EVTX format stores independent 64 KB chunks; each task scans a
        contiguous chunk range, letting worker processes parallelize both many
        files and a single large event log.
        """

        workers = max(
            1,
            min(self.settings.scan.effective_max_workers, os.cpu_count() or 1),
        )
        chunk_counts: dict[Path, int] = {}
        total_chunks = 0
        for path in paths:
            count = _count_chunks(path) or 0
            chunk_counts[path] = count
            total_chunks += count
        if total_chunks <= 0:
            return [(str(path), -1, -1) for path in paths]
        target_tasks = max(workers, workers * 4)
        batch = max(1, math.ceil(total_chunks / target_tasks))
        tasks: list[tuple[str, int, int]] = []
        for path in paths:
            count = chunk_counts[path]
            if count <= 0:
                tasks.append((str(path), -1, -1))
                continue
            for start in range(0, count, batch):
                tasks.append((str(path), start, min(count, start + batch)))
        return tasks

    async def _scan_in_processes(
        self, paths: list[Path]
    ) -> list[tuple[list[RuleMatch], int, str | None]]:
        tasks = self._build_work_items(paths)
        workers = max(
            1,
            min(
                self.settings.scan.effective_max_workers,
                os.cpu_count() or 1,
                len(tasks),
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
        if self.progress is not None:
            self.progress.add("evtx", "evtx", unit="batch", total=len(tasks))
        per_path: dict[str, tuple[list[RuleMatch], int, str | None]] = {
            str(path): ([], 0, None) for path in paths
        }
        done = 0
        records = 0
        found_matches = 0
        last_emit = time.monotonic()
        with ProcessPoolExecutor(
            max_workers=workers,
            mp_context=context,
            initializer=_init_evtx_worker,
            initargs=(payload, compiled_payload, self._use_cache),
        ) as pool:
            with safe_worker_spawn():
                futures = [
                    loop.run_in_executor(pool, _scan_evtx_task, task) for task in tasks
                ]
            for task, future in zip(tasks, futures, strict=True):
                try:
                    result = await future
                except Exception as exc:  # pragma: no cover - worker failure
                    result = ([], 0, f"{type(exc).__name__}: {exc}")
                done += 1
                records += result[1]
                found_matches += len(result[0])
                path_text = task[0]
                found, count, error = per_path.get(path_text, ([], 0, None))
                found.extend(result[0])
                per_path[path_text] = (found, count + result[1], error or result[2])
                if self.progress is not None:
                    self.progress.advance(
                        "evtx",
                        1,
                        detail=f"{records:,} record(s) · {found_matches:,} match(es)",
                    )
                else:
                    now = time.monotonic()
                    if (
                        self.verbose
                        or done == len(tasks)
                        or now - last_emit >= _PROGRESS_INTERVAL
                    ):
                        last_emit = now
                        log(
                            f"evtx: {done}/{len(tasks)} batch(es), "
                            f"{records} record(s), {found_matches} match(es)"
                        )
        return [per_path.get(str(path), ([], 0, None)) for path in paths]

    def _iter_records(self, path: Path) -> Iterator[tuple[int, str, datetime | None]]:
        """Yield ``(record_number, xml, timestamp)`` from one EVTX file.

        Malformed records are skipped and corrupt chunks are abandoned so the
        rest of the file is still scanned. Disk read errors (``OSError``) keep
        propagating and are reported as per-file scan errors.
        """

        Evtx = _load_evtx_class()
        with Evtx(str(path)) as log_file:
            skipped = _SkippedParse()
            yield from self._iter_chunks(path, log_file.chunks(), 0, None, skipped)

    def _iter_records_range(
        self, path: Path, start_chunk: int, end_chunk: int
    ) -> Iterator[tuple[int, str, datetime | None]]:
        """Yield records from chunks in ``[start_chunk, end_chunk)``."""

        Evtx = _load_evtx_class()
        with Evtx(str(path)) as log_file:
            skipped = _SkippedParse()
            yield from self._iter_chunks(
                path, log_file.chunks(), start_chunk, end_chunk, skipped
            )

    def _iter_chunks(
        self,
        path: Path,
        chunks: Iterator[Any],
        start_chunk: int,
        end_chunk: int | None,
        skipped: _SkippedParse,
    ) -> Iterator[tuple[int, str, datetime | None]]:
        try:
            for index, chunk in enumerate(chunks):
                if index < start_chunk:
                    continue
                if end_chunk is not None and index >= end_chunk:
                    break
                yield from self._iter_chunk_records(chunk, skipped)
        except (OSError, VindexError):
            raise
        except Exception as exc:
            skipped.add_chunk(exc)
        finally:
            self._log_skipped(path, skipped)

    def _iter_chunk_records(
        self, chunk: Any, skipped: _SkippedParse
    ) -> Iterator[tuple[int, str, datetime | None]]:
        try:
            records = iter(chunk.records())
        except (OSError, VindexError):
            raise
        except Exception as exc:
            skipped.add_chunk(exc)
            return
        while True:
            try:
                record = next(records)
            except StopIteration:
                return
            except (OSError, VindexError):
                raise
            except Exception as exc:
                # The chunk record iterator itself broke (typically a corrupt
                # record length/offset). EVTX chunks are independent 64 KiB
                # blocks, so skip the rest of this chunk and keep going.
                skipped.add_chunk(exc)
                return
            try:
                item = _record_item(record)
            except (OSError, VindexError):
                raise
            except Exception as exc:
                # One malformed record (for example a missing binary XML
                # template) does not invalidate the rest of the chunk.
                skipped.add_record(exc)
                continue
            yield item

    @staticmethod
    def _log_skipped(path: Path, skipped: _SkippedParse) -> None:
        if not skipped.total:
            return
        parts: list[str] = []
        if skipped.records:
            parts.append(f"{skipped.records} malformed record(s)")
        if skipped.chunks:
            parts.append(f"{skipped.chunks} corrupt chunk(s)")
        detail = f" ({skipped.first_error})" if skipped.first_error else ""
        log(f"evtx: {path}: skipped {' and '.join(parts)}{detail}")

    def _scan_file(self, path: Path) -> tuple[list[RuleMatch], int, str | None]:
        return self._scan_records(path, self._iter_records(path))

    def _scan_file_range(
        self, path: Path, start_chunk: int, end_chunk: int
    ) -> tuple[list[RuleMatch], int, str | None]:
        return self._scan_records(
            path, self._iter_records_range(path, start_chunk, end_chunk)
        )

    def _scan_records(
        self, path: Path, record_iter: Iterator[tuple[int, str, datetime | None]]
    ) -> tuple[list[RuleMatch], int, str | None]:
        matches: list[RuleMatch] = []
        rows: list[dict[str, str]] = []
        keep_rows = self._shard_dir is not None
        records = 0
        error: str | None = None
        try:
            for record_number, xml, event_time in record_iter:
                if not in_window(event_time, self._since, self._until):
                    continue
                records += 1
                if self.config.max_record_length and len(xml) > self.config.max_record_length:
                    if keep_rows:
                        rows.append(
                            build_row(
                                event_time=event_time,
                                record_id=record_number,
                                origin="evtx",
                                source_file=str(path),
                                summary="record exceeds evtx.max_record_length",
                            )
                        )
                    continue
                fields = flatten_evtx_record(xml)
                if not fields:
                    if keep_rows:
                        rows.append(
                            build_row(
                                event_time=event_time,
                                record_id=record_number,
                                origin="evtx",
                                source_file=str(path),
                                summary="record XML could not be parsed",
                            )
                        )
                    continue
                channel = str(fields.get("Channel") or "")
                event_id = str(fields.get("EventID") or "")
                context = {
                    "file": str(path),
                    "record_number": record_number,
                    "channel": channel,
                    "event_id": event_id,
                    "event_time": fields.get("SystemTime") or fields.get("TimeCreated"),
                }
                before = len(matches)
                matches.extend(
                    self._match_sigma(
                        path,
                        record_number,
                        fields,
                        xml,
                        channel,
                        event_id,
                        event_time,
                        context,
                    )
                )
                if self.yara_rules:
                    matches.extend(
                        self._match_yara(
                            path, record_number, fields, xml, event_time, context
                        )
                    )
                # IOCs are always checked on EVTX records; use the IOC
                # allowlist (reverse IOCs) to suppress known-benign indicators.
                if self.ioc_matcher is not None:
                    matches.extend(
                        self._match_iocs(
                            path, record_number, fields, xml, event_time, context
                        )
                    )
                if keep_rows:
                    rows.append(
                        _record_row(path, record_number, fields, event_time, matches[before:])
                    )
        except Exception as exc:
            error = f"{path}: {type(exc).__name__}: {exc}"
        if keep_rows and rows and self._shard_dir is not None:
            write_shard(rows, self._shard_dir)
        return matches, records, error

    def _rules_for_channel(
        self, channel: str
    ) -> tuple[
        tuple[SigmaCompiledRule, ...],
        dict[str, tuple[SigmaCompiledRule, ...]],
    ]:
        """Return always/by-field rules whose service applies to ``channel``."""

        cached = self._channel_index.get(channel)
        if cached is not None:
            return cached

        def _service_ok(rule: SigmaCompiledRule) -> bool:
            service = self._rule_service.get(id(rule), "")
            return not service or _channel_matches_service(service, channel)

        always = tuple(rule for rule in self._always if _service_ok(rule))
        by_field: dict[str, tuple[SigmaCompiledRule, ...]] = {}
        for field, rules in self._by_field.items():
            allowed = tuple(rule for rule in rules if _service_ok(rule))
            if allowed:
                by_field[field] = allowed
        result = (always, by_field)
        self._channel_index[channel] = result
        return result

    def _match_sigma(
        self,
        path: Path,
        record_number: int,
        fields: dict[str, Any],
        xml: str,
        channel: str,
        event_id: str,
        event_time: datetime | None,
        context: dict[str, Any],
    ) -> list[RuleMatch]:
        candidates: list[SigmaCompiledRule] = []
        seen: set[int] = set()
        always, by_field = self._rules_for_channel(channel)
        lowered: set[str] | None = None

        def _category_ok(rule: SigmaCompiledRule) -> bool:
            nonlocal lowered
            required = self._rule_required.get(id(rule), ())
            if not required:
                return True
            if lowered is None:
                lowered = {key.lower() for key in fields}
            return any(field in lowered for field in required)

        for rule in always:
            if _category_ok(rule):
                candidates.append(rule)
                seen.add(id(rule))
        for field in fields:
            for rule in by_field.get(field.lower(), ()):
                if id(rule) in seen:
                    continue
                if not _category_ok(rule):
                    continue
                seen.add(id(rule))
                candidates.append(rule)
        if not candidates:
            return []

        eval_fields = self.sigma_engine.prepare_row(fields)
        matched_fields: dict[str, Any] | None = None
        matches: list[RuleMatch] = []
        for rule in candidates:
            if not self.sigma_engine.evaluate(rule, eval_fields, prepared=True):
                continue
            if matched_fields is None:
                matched_fields = _bounded_fields(fields)
            matches.append(
                RuleMatch(
                    rule_id=rule.rule_id,
                    rule_type="SIGMA_MEMORY",
                    rule_name=rule.title,
                    severity=rule.level,
                    tags=list(rule.tags),
                    meta={
                        "module": "evtx",
                        "source": rule.rule_id.removeprefix("sigma:"),
                        **context,
                    },
                    matched_data={
                        "file": str(path),
                        "record_number": record_number,
                        "channel": channel,
                        "event_id": event_id,
                        "event_time": context.get("event_time"),
                        "fields": matched_fields,
                    },
                    row_pk=record_number,
                    table=str(path),
                    origin="evtx",
                    timestamp=event_time or datetime.now(UTC),
                )
            )
        return matches

    def _match_yara(
        self,
        path: Path,
        record_number: int,
        fields: dict[str, Any],
        xml: str,
        event_time: datetime | None,
        context: dict[str, Any],
    ) -> list[RuleMatch]:
        data = xml.encode("utf-8", errors="replace")
        externals = {
            "filepath": str(path),
            "filename": f"{path.name}#{record_number}",
            "extension": "evtx",
            # EVTX records are always rendered XML text; magic-byte sniffing
            # returned "" for every record and only cost time.
            "filetype": "",
            "owner": "",
        }
        matches: list[RuleMatch] = []
        for rule in self.yara_rules:
            try:
                hits = rule.match(data, externals=externals)
            except Exception:
                continue
            for hit in hits:
                rule_name = str(getattr(hit, "rule", "unknown"))
                source = rule.source_for(hit).replace("\\", "/")
                tags = [str(tag) for tag in (getattr(hit, "tags", None) or [])]
                severity = next(
                    (tag.upper() for tag in tags if tag.upper() in _SEVERITIES),
                    "MEDIUM",
                )
                strings = [
                    str(getattr(item, "identifier", item))
                    for item in (getattr(hit, "strings", None) or [])
                ][:20]
                matches.append(
                    RuleMatch(
                        rule_id=rule.rule_id_for(hit),
                        rule_type="YARA",
                        rule_name=rule_name,
                        severity=severity,
                        tags=tags,
                        meta={
                            "module": "evtx",
                            "source": source,
                            "namespace": getattr(hit, "namespace", ""),
                            "strings": strings,
                            **context,
                        },
                        matched_data={
                            "file": str(path),
                            "record_number": record_number,
                            "channel": context.get("channel"),
                            "event_id": context.get("event_id"),
                            "event_time": context.get("event_time"),
                            "strings": strings,
                            "fields": _bounded_fields(fields),
                        },
                        row_pk=record_number,
                        table=str(path),
                        origin="evtx",
                        timestamp=event_time or datetime.now(UTC),
                    )
                )
        return matches

    def _match_iocs(
        self,
        path: Path,
        record_number: int,
        fields: dict[str, Any],
        xml: str,
        event_time: datetime | None,
        context: dict[str, Any],
    ) -> list[RuleMatch]:
        assert self.ioc_matcher is not None
        row = {key: str(value) for key, value in fields.items() if value not in (None, "")}
        matches: list[RuleMatch] = []
        seen: set[str] = set()
        for match in self.ioc_matcher.match_row(row, list(row)):
            if match.rule_id in seen:
                continue
            seen.add(match.rule_id)
            match.table = str(path)
            match.row_pk = record_number
            match.origin = "evtx"
            match.timestamp = event_time or match.timestamp
            match.meta.update(
                {
                    "module": "evtx",
                    **context,
                }
            )
            match.matched_data = {
                "file": str(path),
                "record_number": record_number,
                "channel": context.get("channel"),
                "event_id": context.get("event_id"),
                "event_time": context.get("event_time"),
                "fields": _bounded_fields(fields),
            }
            matches.append(match)
        return matches

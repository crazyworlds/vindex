"""File-system scanner: YARA, file hashes, filenames and IOC matching."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Iterator
from concurrent.futures import Executor, ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.config import VindexSettings
from vindex.core.custody import EvidenceManifest
from vindex.core.paths import expand_paths
from vindex.exceptions import VindexError
from vindex.ioc.matcher import IOCMatcher
from vindex.models import RuleMatch, ScanResult
from vindex.rules.yara_engine import YaraCompiledRule, detect_filetype

_CHUNK = 1_048_576
_OVERLAP = 512
_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_HASH_TYPES = ("hash_md5", "hash_sha1", "hash_sha256")
# YARA families that only make sense on executables (packer signatures, crypto
# constants, anti-VM tricks). Running them on photos, documents and backups
# produces structural false positives such as ``CRC32_poly_Constant`` on JPEGs.
_BINARY_ONLY_YARA_DIRS = ("/packers/", "/crypto/", "/antidebug_antivm/")
# Rules that also arrive through ``include`` from a bundle file, so pruning the
# defining file is not enough: the hit is reported against the including file.
# WarpStrings is a 4-byte string ("wyle") matched by JPEGs; Warp is its roll-up.
_BINARY_ONLY_RULE_NAMES = {"Warp", "WarpStrings"}
_EXECUTABLE_SUFFIXES = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".drv",
    ".ocx",
    ".cpl",
    ".so",
    ".elf",
    ".bin",
    ".com",
}
# YARA rule families that are only meaningful on specific file extensions.
# The downloaded YARA rules are not modified; this gate is applied in vindex
# code so that e.g. a Python malware rule does not flag a JavaScript library
# and a PDF header-evasion rule does not flag an Adobe Illustrator file.
# Extensions are compared case-insensitively.
_YARA_EXTENSION_GATE: dict[str, frozenset[str]] = {
    "PoetRat_Python": frozenset({".py"}),
    "header_evasion": frozenset({".pdf"}),
}
# Path segments that mark third-party dependency directories. IOC indicators
# (CIDR netblocks, dynamic-DNS domains, ...) frequently appear as incidental
# strings in vendored libraries, language packs and Composer metadata, so
# matches there are treated as false positives. This is application-agnostic:
# PHP, JavaScript and custom applications commonly vendor dependencies under
# these segments.
_VENDOR_PATH_SEGMENTS = ("/vendor/", "/node_modules/", "/libraries/vendor/")
# YARA rule families that are too generic on log files (access/error/SSL
# request logs). They match incidental strings in plain-text logs and produce
# false positives (e.g. capabilities.yar ``$f2`` on ``ssl_request_log``).
# Downloaded rules are not modified; this gate is applied in vindex code so it
# survives rule-set updates. Other YARA rules (e.g. webshell detectors) still
# run on log files.
_LOG_GATED_YARA_DIRS = ("/capabilities/", "/malware/")
_LOG_GATED_RULE_NAMES: set[str] = set()
# Files read ahead of the matching stage; bounds resident memory (~64 MB).
_READ_AHEAD = 64
_PRINTABLE_RE_4 = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{4,}")


def _file_metadata(path: Path) -> dict[str, Any]:
    """Return temporal metadata and permissions for a file on disk."""

    try:
        st = path.stat()
    except OSError:
        return {}
    from datetime import datetime

    def _fmt(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%S")

    return {
        "mtime": _fmt(st.st_mtime),
        "ctime": _fmt(st.st_ctime),
        "permissions": oct(st.st_mode & 0o777),
    }


def _is_binary(data: bytes) -> bool:
    """Heuristic: should this file be treated as opaque binary content?"""

    sample = data[:8192]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    # Image/archive/executable magic: definitely not text even without NULs.
    return detect_filetype(sample) != ""


def _is_executable(path: Path, data: bytes) -> bool:
    if detect_filetype(data[:4096]) in {"ELF", "EXE"}:
        return True
    return path.suffix.lower() in _EXECUTABLE_SUFFIXES


def _is_vendor_file(path: Path) -> bool:
    """True when ``path`` lives under a third-party dependency directory.

    IOC indicators (CIDR netblocks, dynamic-DNS domains, ...) frequently
    appear as incidental strings in vendored libraries, language packs and
    Composer metadata, so matches there are treated as false positives.
    """
    lowered = path.as_posix().lower()
    return any(segment in lowered for segment in _VENDOR_PATH_SEGMENTS)


def _is_log_file(path: Path) -> bool:
    """True when ``path`` is a log file (access/error/SSL request log).

    Log files are plain text; generic YARA malware/capability rules match
    incidental strings in them. Only specific rule families are gated on log
    files (see ``_LOG_GATED_YARA_DIRS``), so other YARA rules still run.
    """
    lowered = path.as_posix().lower()
    if path.suffix.lower() == ".log":
        return True
    log_segments = ("/log/", "/logs/", "/logging/")
    return any(segment in lowered for segment in log_segments)


def _is_webshell_rule(rule_name: str, source: str) -> bool:
    """True when a YARA rule targets web shells.

    Downloaded YARA rules rarely carry severity tags, so the default is
    MEDIUM. A webshell on disk is a confirmed compromise: the rule is
    recognized by name or source path, not by tag.
    """
    lowered = (rule_name + " " + source).lower()
    return "webshell" in lowered


def _printable_strings(data: bytes, min_length: int = 4) -> Iterator[str]:
    """Yield printable ASCII/UTF-8 runs from binary data (``strings`` style).

    Used for IOC matching in executables, where domain and URL indicators live
    in resources and config blobs. The total output is capped so a huge binary
    cannot turn into an equally huge Python string.
    """

    limit = 8 * 1024 * 1024
    produced = 0
    pattern = (
        _PRINTABLE_RE_4
        if min_length == 4
        else re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{" + str(min_length).encode() + rb",}")
    )
    for match in pattern.finditer(data):
        chunk = match.group(0)
        produced += len(chunk)
        if produced > limit:
            return
        yield chunk.decode("utf-8", errors="ignore")


class ErrorMatch:
    """Carries a per-file error through the worker results."""

    __slots__ = ("error",)

    def __init__(self, error: str) -> None:
        self.error = error


def _file_chunks(paths: list[Path], size: int) -> Iterator[list[Path]]:
    for index in range(0, len(paths), size):
        yield paths[index : index + size]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FileScanner:
    """Scans files with YARA rules, file hashes, names and IOC indicators."""

    def __init__(
        self,
        settings: VindexSettings,
        yara_rules: list[YaraCompiledRule],
        ioc_matcher: IOCMatcher | None,
        custody: EvidenceManifest | None = None,
        *,
        cache_db: Any | None = None,
        scan_id: str = "",
        engine_version: str = "",
        rules_version: str = "",
    ) -> None:
        self.settings = settings
        self.yara_rules = yara_rules
        self.ioc_matcher = ioc_matcher
        self.custody = custody
        self.config = settings.files
        self._cache_db = cache_db
        self._scan_id = scan_id
        self._engine_version = engine_version
        self._rules_version = rules_version
        self._active_hash_types: set[str] = (
            {
                ioc.type
                for ioc in ioc_matcher.iocs
                if ioc.type in _HASH_TYPES
            }
            if (ioc_matcher is not None and self.config.hash_matching)
            else set()
        )
        self._pool: ThreadPoolExecutor | None = None
        self._executor: Executor | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        # Per-scan telemetry, printed for performance tuning.
        self.stats: dict[str, float] = {
            "enumerate": 0.0,
            "read": 0.0,
            "hash": 0.0,
            "yara": 0.0,
            "ioc": 0.0,
            "bytes": 0.0,
            "cache_hits": 0,
            "cache_misses": 0,
        }

    # -- lifecycle ----------------------------------------------------------

    def _runner(self) -> Executor:
        """Dedicated YARA pool, so matching never queues behind asyncio I/O."""

        if self._pool is None:
            self._pool = ThreadPoolExecutor(
                max_workers=max(1, self.settings.scan.effective_max_workers),
                thread_name_prefix="vindex-yara",
            )
        return self._pool

    async def _call(self, func: Any, *args: Any) -> Any:
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            self._loop = loop
            self._executor = None
        if self._executor is None:
            self._executor = self._runner()
        return await loop.run_in_executor(self._executor, func, *args)

    def close(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=False)
            self._pool = None
        self._executor = None
        self._loop = None

    # -- scan ---------------------------------------------------------------

    async def scan(
        self,
        on_chunk: Any | None = None,
        *,
        paths: list[Path] | None = None,
        enumerate_seconds: float | None = None,
    ) -> ScanResult:
        """Scan every configured path with a staged pipeline.

        1. enumerate the targets (fast, on the event loop);
        2. read a bounded window of files sequentially (I/O);
        3. hash, run YARA and match IOCs in a dedicated thread pool of
           ``scan.effective_max_workers`` threads (CPU), newest first so the
           slowest files do not serialize the tail;
        4. hand each completed chunk to ``on_chunk`` so outputs stay live and
           memory does not grow with the size of the scan.

        ``paths`` can be supplied when the caller already enumerated the
        targets (e.g. to size a progress bar), avoiding a second full walk of
        the filesystem.
        """

        import time

        if not self.config.paths:
            raise VindexError(
                "The files module is enabled but files.paths is empty. "
                "Set files.paths or use --files PATH."
            )

        started = time.perf_counter()
        enum_errors: list[str] = []
        if paths is None:
            paths = list(
                expand_paths(
                    self.config.paths,
                    exclude=self.config.exclude,
                    follow_symlinks=self.config.follow_symlinks,
                    on_error=lambda exc: enum_errors.append(str(exc)),
                )
            )
            if enumerate_seconds is None:
                enumerate_seconds = time.perf_counter() - started
        else:
            paths = list(paths)
        if self.custody is not None:
            for path in paths:
                self.custody.add_file(path, module="files")
        self.stats["enumerate"] = enumerate_seconds or 0.0
        workers = max(1, self.settings.scan.effective_max_workers)

        result = ScanResult(table="files", schema=None, rows_scanned=len(paths))
        result.errors.extend(enum_errors)
        if not paths:
            return result

        window = asyncio.Semaphore(max(workers * 4, _READ_AHEAD))
        chunk_limit = max(1, workers * 4)

        async def _process_one(path: Path) -> Any:
            async with window:
                try:
                    t0 = time.perf_counter()
                    stage = await self._call(self._prepare, path)
                    self.stats["read"] += time.perf_counter() - t0
                    if stage[1]:
                        self.stats["bytes"] += len(stage[1])
                    return await self._match_stage(stage)
                except Exception as exc:
                    return ErrorMatch(f"{path}: {type(exc).__name__}: {exc}")

        pending_chunk: list[Any] = []
        tasks = [asyncio.create_task(_process_one(path)) for path in paths]
        for task in asyncio.as_completed(tasks):
            item = await task
            if isinstance(item, ErrorMatch):
                result.errors.append(item.error)
            else:
                result.matches.extend(item)
            pending_chunk.append(item)
            if len(pending_chunk) >= chunk_limit:
                if on_chunk is not None:
                    await on_chunk(pending_chunk)
                pending_chunk = []
        if pending_chunk and on_chunk is not None:
            await on_chunk(pending_chunk)
        return result

    # -- per file -----------------------------------------------------------

    def _prepare(self, path: Path) -> tuple[Path, bytes | None, str | None]:
        """Read a file (I/O stage) and return ``(path, data, error)``."""

        try:
            stat = path.stat()
            if self.config.max_file_size and stat.st_size > self.config.max_file_size:
                return path, None, None
            return path, path.read_bytes(), None
        except OSError as exc:
            return path, None, f"{path}: {exc}"

    async def _match_stage(self, stage: tuple[Path, bytes | None, str | None]) -> Any:
        """Run the CPU stage (hash + YARA + IOC) for one file in a thread."""

        path, data, error = stage
        if error is not None:
            return ErrorMatch(error)
        if data is None:
            return []
        if self._cache_enabled:
            sha256 = await self._call(_sha256_hex, data)
            cached = self._lookup_cached(path, sha256)
            if cached is not None:
                return self._reuse_cached(path, sha256, cached)
            matches, hash_s, yara_s, ioc_s = await self._call(
                self._match_file, path, data
            )
            self.stats["hash"] += hash_s
            self.stats["yara"] += yara_s
            self.stats["ioc"] += ioc_s
            self._record_cached(path, sha256, len(matches), reused_from=None)
            self.stats["cache_misses"] += 1
            return matches
        matches, hash_s, yara_s, ioc_s = await self._call(
            self._match_file, path, data
        )
        self.stats["hash"] += hash_s
        self.stats["yara"] += yara_s
        self.stats["ioc"] += ioc_s
        return matches

    # -- per-file result cache ---------------------------------------------

    @property
    def _cache_enabled(self) -> bool:
        return (
            self._cache_db is not None
            and bool(self._scan_id)
            and bool(self._engine_version)
            and bool(self._rules_version)
        )

    def _lookup_cached(self, path: Path, sha256: str) -> dict[str, Any] | None:
        try:
            return self._cache_db.lookup_file_scan(
                str(path), sha256, self._engine_version, self._rules_version
            )
        except Exception:  # pragma: no cover - cache is best effort
            return None

    def _record_cached(
        self,
        path: Path,
        sha256: str,
        findings_count: int,
        *,
        reused_from: str | None,
    ) -> None:
        try:
            self._cache_db.record_file_scan(
                self._scan_id,
                str(path),
                sha256,
                self._engine_version,
                self._rules_version,
                reused_from_scan=reused_from,
                findings_count=findings_count,
            )
        except Exception:  # pragma: no cover - cache is best effort
            return

    def _reuse_cached(
        self, path: Path, sha256: str, cached: dict[str, Any]
    ) -> list[RuleMatch]:
        origin_scan_id = str(cached.get("scan_id") or "")
        matches: list[RuleMatch] = []
        if origin_scan_id:
            try:
                rows = self._cache_db.get_file_findings(origin_scan_id, str(path))
            except Exception:  # pragma: no cover - cache is best effort
                rows = []
            matches = [self._match_from_cached(row, origin_scan_id) for row in rows]
        self._record_cached(
            path, sha256, len(matches), reused_from=origin_scan_id or None
        )
        self.stats["cache_hits"] += 1
        return matches

    @staticmethod
    def _match_from_cached(row: dict[str, Any], origin_scan_id: str) -> RuleMatch:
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
        meta["reused_from_scan"] = origin_scan_id
        stamp = row.get("timestamp")
        try:
            when = datetime.fromisoformat(stamp) if stamp else datetime.now(UTC)
        except (TypeError, ValueError):
            when = datetime.now(UTC)
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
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
            timestamp=when,
        )

    def _match_file(
        self, path: Path, data: bytes
    ) -> tuple[list[RuleMatch], float, float, float]:
        import time

        started = time.perf_counter()
        sha256 = (
            hashlib.sha256(data).hexdigest()
            if "hash_sha256" in self._active_hash_types
            else ""
        )
        md5 = hashlib.md5(data).hexdigest() if "hash_md5" in self._active_hash_types else ""
        sha1 = hashlib.sha1(data).hexdigest() if "hash_sha1" in self._active_hash_types else ""
        hash_s = time.perf_counter() - started
        matches: list[RuleMatch] = []

        started = time.perf_counter()
        if self.yara_rules:
            matches.extend(self._match_yara(path, data, sha256))
        yara_s = time.perf_counter() - started
        started = time.perf_counter()
        if self.ioc_matcher is not None:
            matches.extend(self._match_iocs(path, data, sha256, md5, sha1))
        ioc_s = time.perf_counter() - started

        if matches and not sha256:
            started = time.perf_counter()
            sha256 = hashlib.sha256(data).hexdigest()
            hash_s += time.perf_counter() - started
            for match in matches:
                match.row_pk = sha256
                if "sha256" in match.meta:
                    match.meta["sha256"] = sha256
                if isinstance(match.matched_data, dict) and "sha256" in match.matched_data:
                    match.matched_data["sha256"] = sha256

        return matches, hash_s, yara_s, ioc_s

    def _match_yara(
        self, path: Path, data: bytes, sha256: str
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        externals = {
            "filepath": str(path),
            "filename": path.name,
            "extension": path.suffix.lstrip("."),
            "filetype": detect_filetype(data),
            "owner": "",
        }
        executable = _is_executable(path, data)
        for rule in self.yara_rules:
            try:
                hits = rule.match(
                    data,
                    externals=externals,
                    fast=self.config.yara_fast,
                    timeout=self.config.yara_timeout,
                )
            except Exception:
                continue
            for hit in hits:
                rule_name = str(getattr(hit, "rule", "unknown"))
                source = rule.source_for(hit).replace("\\", "/")
                if not executable and (
                    rule_name in _BINARY_ONLY_RULE_NAMES
                    or any(marker in source for marker in _BINARY_ONLY_YARA_DIRS)
                ):
                    continue
                # Log gate: generic malware/capability families match incidental
                # strings in plain-text logs; skip those specific rules on log
                # files. Other YARA rules (e.g. webshell detectors) still run.
                if not executable and _is_log_file(path) and (
                    rule_name in _LOG_GATED_RULE_NAMES
                    or any(marker in source for marker in _LOG_GATED_YARA_DIRS)
                ):
                    continue
                # Extension gate: some YARA families only make sense on specific
                # file types. Firing them on other extensions is a false
                # positive (e.g. PoetRat_Python on a .js library, header_evasion
                # on an .ai file). The downloaded rule is not modified; the gate
                # is applied here in vindex code.
                if rule_name in _YARA_EXTENSION_GATE:
                    if path.suffix.lower() not in _YARA_EXTENSION_GATE[rule_name]:
                        continue
                tags = [str(tag) for tag in (getattr(hit, "tags", None) or [])]
                severity = next(
                    (tag.upper() for tag in tags if tag.upper() in _SEVERITIES),
                    "MEDIUM",
                )
                # Downloaded YARA tags rarely carry a severity: the default is MEDIUM.
                # A webshell on disk is a confirmed compromise: raise severity to
                # CRITICAL regardless of the external rule tag.
                if severity in ("INFO", "LOW", "MEDIUM") and _is_webshell_rule(
                    rule_name, source
                ):
                    severity = "CRITICAL"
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
                            "module": "files",
                            "source": source,
                            "namespace": getattr(hit, "namespace", ""),
                            "file": str(path),
                            "size": len(data),
                            "sha256": sha256,
                            "strings": strings,
                            **_file_metadata(path),
                        },
                        matched_data={
                            "file": str(path),
                            "sha256": sha256,
                            "strings": strings,
                            **_file_metadata(path),
                        },
                        row_pk=sha256,
                        table=str(path),
                    )
                )
        return matches

    def _match_iocs(
        self,
        path: Path,
        data: bytes,
        sha256: str,
        md5: str,
        sha1: str,
    ) -> list[RuleMatch]:
        assert self.ioc_matcher is not None
        matches: list[RuleMatch] = []
        seen: set[str] = set()

        if self._active_hash_types:
            digest_row: dict[str, str] = {}
            if sha256:
                digest_row["sha256"] = sha256
            if sha1:
                digest_row["sha1"] = sha1
            if md5:
                digest_row["md5"] = md5
            for match in self.ioc_matcher.match_row(
                digest_row, list(digest_row)
            ):
                if match.rule_id in seen:
                    continue
                seen.add(match.rule_id)
                self._tag(match, path, sha256, "hash")
                matches.append(match)

        # IOC matches on vendored/third-party files are incidental strings
        # (CIDR netblocks in Composer metadata, dynamic-DNS domains in language
        # packs, ...) rather than real indicators. Hash matches are kept because
        # an exact known-bad hash is meaningful anywhere.
        vendor = _is_vendor_file(path)

        row = {"path": str(path), "filename": path.name}
        if not vendor:
            for match in self.ioc_matcher.match_row(row, list(row)):
                if match.rule_id in seen:
                    continue
                # Su file .json/.php i netblock CIDR (es. "1.19.0.0/16") sono
                # quasi sempre stringhe di versione lette come indirizzi di rete.
                if _is_cidr_ioc_on_config_file(path, match):
                    continue
                if _is_domain_ioc_on_blocklist_file(path, match):
                    continue
                seen.add(match.rule_id)
                self._tag(match, path, sha256, "filename")
                matches.append(match)

        # Domain/URL indicators are substring-based; running them over decoded
        # binary data (JPEG, ZIP) matches random byte noise. Executables are the
        # exception: extract printable strings and match those, which is how a
        # C2 domain inside a PE/ELF config is found without hashing every byte
        # sequence by accident.
        if _is_binary(data):
            if not _is_executable(path, data):
                return matches
            text = "\n".join(_printable_strings(data))
        else:
            text = bytes(data).decode("utf-8", errors="ignore")

        if not vendor:
            for chunk in _chunks(text):
                for match in self.ioc_matcher.match_row({"content": chunk}, ["content"]):
                    if match.rule_id in seen:
                        continue
                    # Su file .json/.php i netblock CIDR sono versioni lette come
                    # indirizzi di rete: saltali.
                    if _is_cidr_ioc_on_config_file(path, match):
                        continue
                    if _is_domain_ioc_on_blocklist_file(path, match):
                        continue
                    seen.add(match.rule_id)
                    self._tag(match, path, sha256, "content")
                    matches.append(match)
        return matches

    def _tag(self, match: RuleMatch, path: Path, sha256: str, where: str) -> None:
        match.table = str(path)
        match.row_pk = sha256
        match.meta["module"] = "files"
        match.meta["file"] = str(path)
        match.meta["match_location"] = where
        match.meta.update(_file_metadata(path))
        match.matched_data = {
            "file": str(path),
            "sha256": sha256,
            **_file_metadata(path),
        }


def _ioc_type_from_rule_id(rule_id: str) -> str | None:
    """Estrae il tipo IOC da un rule_id tipo ``ioc:cidr:1.19.0.0/16``."""
    parts = rule_id.split(":", 2)
    return parts[1] if len(parts) >= 2 else None


def _is_cidr_ioc_on_config_file(path: Path, match: RuleMatch) -> bool:
    """True quando un match IOC tipo CIDR colpisce un file di configurazione.

    I files ``.json``/``.php`` (composer metadata, language pack, CMS
    configuration) contain version strings (e.g. ``"1.19.0"``) that a netblock
    CIDR like ``1.19.0.0/16`` can read as a network address. These files have
    no network context: the match is a false positive.
    """
    if path.suffix.lower() not in (".json", ".php"):
        return False
    return _ioc_type_from_rule_id(match.rule_id) == "cidr"


# Generic blocklist filenames (security tools and custom frameworks ship these
# to *block* dynamic-DNS domains). Application-agnostic on purpose.
_BLOCKLIST_NAME_RE = re.compile(
    r"(?:^|[/_.-])(?:block|black|deny|ban|banned)list(?:[/_.-]|$)", re.IGNORECASE
)


def _is_domain_ioc_on_blocklist_file(path: Path, match: RuleMatch) -> bool:
    """True when a domain IOC hits a blocklist, not a live C2 reference.

    Security tools and custom frameworks ship language ``.ini`` files and
    block/filter lists that enumerate dynamic-DNS domains (e.g. ``dyndns.info``)
    in order to *block* them. Treating those entries as C2 indicators is a false
    positive. AdminTools' ``util/filter.php`` is one concrete example.
    """

    if _ioc_type_from_rule_id(match.rule_id) != "domain":
        return False
    lowered = path.as_posix().lower()
    if lowered.endswith(".ini"):
        return True
    if "admintools/util/filter.php" in lowered:
        return True
    return bool(_BLOCKLIST_NAME_RE.search(lowered))


def _chunks(text: str) -> Iterator[str]:
    if not text:
        return
    if len(text) <= _CHUNK:
        yield text
        return
    start = 0
    while start < len(text):
        end = min(start + _CHUNK, len(text))
        yield text[start:end]
        if end == len(text):
            break
        start = end - _OVERLAP

"""File-system scanner: YARA, file hashes, filenames and IOC matching."""

from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import re
import zipfile
import zlib
from collections.abc import Iterator
from concurrent.futures import Executor, ThreadPoolExecutor
from datetime import UTC
from pathlib import Path
from typing import Any

from vindex.config import VindexSettings
from vindex.core.custody import EvidenceManifest
from vindex.core.paths import expand_paths
from vindex.core.scan_cache import FileScanCache, sha256_hex
from vindex.exceptions import VindexError
from vindex.ioc.matcher import IOCMatcher
from vindex.models import RuleMatch, ScanResult
from vindex.rules.yara_engine import (
    YaraCompiledRule,
    detect_filetype,
    yara_hit_contexts,
)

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
# SpyEye/Ponmocup/ldpreload rules match generic API names, config.dat or MZ
# fragments and lit up on minified JavaScript and JPEGs; keep them on binaries.
_BINARY_ONLY_RULE_NAMES = {
    "Warp",
    "WarpStrings",
    "spyeye",
    "spyeye_plugins",
    "ldpreload",
    "Ponmocup",
}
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
    ".dmp",
    ".mem",
    ".vmem",
}
# ZIP/JAR/OOXML (docx/xlsx/pptx) members are scanned in memory with strict
# bounds so a malformed or hostile archive cannot exhaust memory or CPU.
_ARCHIVE_MAX_DEPTH = 2
_ARCHIVE_MAX_MEMBERS = 1024
_ARCHIVE_MAX_MEMBER_BYTES = 8 * 1024 * 1024
_ARCHIVE_MAX_TOTAL_BYTES = 32 * 1024 * 1024
# Textual IOC types are matched on raw file text; comments and docs mention
# domains/netblocks incidentally without representing live indicators.
_TEXTUAL_IOC_TYPES = frozenset({"domain", "url", "cidr", "ipv4", "ipv6"})
# Source/code types where comment-aware IOC suppression is safe. Plain text and
# HTML-like markup are excluded (``http://`` outside a quote is not a comment).
_COMMENT_CODE_SUFFIXES = frozenset(
    {
        ".php", ".phtml", ".inc", ".php3", ".php4", ".php5", ".phps",
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss",
        ".sass", ".less", ".xml", ".svg", ".asp", ".aspx", ".jsp", ".py",
        ".rb", ".pl", ".pm", ".go", ".rs", ".java", ".cs", ".c", ".h",
        ".cc", ".cpp", ".hpp", ".sh", ".sql", ".yaml", ".yml", ".toml",
    }
)
_DOCUMENTATION_SUFFIXES = frozenset({".md", ".markdown", ".rst", ".adoc", ".asciidoc"})
_DOCUMENTATION_NAME_RE = re.compile(
    r"^(?:readme|changelog|changes|license|licence|notice|copying|authors|contributing)"
    r"(?:[._-]|$)",
    re.IGNORECASE,
)
_DOCUMENTATION_PATH_RE = re.compile(r"/(?:docs?|documentation)/", re.IGNORECASE)
_IPV4_TOKEN_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_TOKEN_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
# YARA rule families that are only meaningful on specific file extensions.
# The downloaded YARA rules are not modified; this gate is applied in vindex
# code so that e.g. a Python malware rule does not flag a JavaScript library
# and a PDF header-evasion rule does not flag an Adobe Illustrator file.
# Extensions are compared case-insensitively.
_YARA_EXTENSION_GATE: dict[str, frozenset[str]] = {
    "PoetRat_Python": frozenset({".py"}),
    "header_evasion": frozenset({".pdf"}),
}
# Generic bracket-access obfuscation matches ordinary JS libraries
# (window['eval'] in jquery-form.js); keep it for server-side sources only.
_JS_GATED_YARA_RULE_NAMES = frozenset({"function_through_object"})
_JS_WEB_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
# Structural heuristics that match ordinary files regardless of intent.
# Kept as a runtime gate in addition to pruning the downloaded rule source.
_SUPPRESSED_YARA_RULE_NAMES = frozenset({"invalid_xref_numbers"})
# Language-specific inline "#" line comments (not CSS/SVG hex colours).
_HASH_COMMENT_SUFFIXES = frozenset(
    {
        ".php", ".phtml", ".inc", ".py", ".rb", ".pl", ".pm", ".sh",
        ".yaml", ".yml", ".toml", ".conf", ".cfg", ".ini",
    }
)
# Path segments that mark third-party dependency directories. IOC indicators
# (CIDR netblocks, dynamic-DNS domains, ...) frequently appear as incidental
# strings in vendored libraries, language packs and Composer metadata, so
# matches there are treated as false positives. This is application-agnostic:
# PHP, JavaScript and custom applications commonly vendor dependencies under
# these segments.
_VENDOR_PATH_SEGMENTS = ("/vendor/", "/vendors/", "/node_modules/", "/libraries/vendor/")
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

    Rotated names such as ``access.log.4``, ``access.log-20261216-00`` and
    ``error.log.3_old`` are recognised as logs even when the directory is not
    named ``log``/``logs`` (for example an evidence folder ``apache2_log``).
    """
    lowered = path.as_posix().lower()
    log_segments = ("/log/", "/logs/", "/logging/")
    if any(segment in lowered for segment in log_segments):
        return True
    from vindex.core.autodetect import _is_log_name

    return _is_log_name(path)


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
        self._cache = FileScanCache(
            cache_db, scan_id, "files", engine_version, rules_version
        )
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
        self.stats["enumerate"] = enumerate_seconds or 0.0
        workers = max(1, self.settings.scan.effective_max_workers)

        result = ScanResult(table="files", schema=None, rows_scanned=len(paths))
        result.errors.extend(enum_errors)
        if not paths:
            return result

        window = asyncio.Semaphore(max(workers * 4, _READ_AHEAD))
        chunk_limit = max(1, workers * 4)
        custody_records: dict[Path, tuple[str, str | None, str]] = {}

        async def _process_one(path: Path) -> Any:
            async with window:
                stage: tuple[Path, bytes | None, str | None, str | None] | None = None
                try:
                    t0 = time.perf_counter()
                    stage = await self._call(self._prepare, path)
                    self.stats["read"] += time.perf_counter() - t0
                    if stage[1]:
                        self.stats["bytes"] += len(stage[1])
                    item = await self._match_stage(stage)
                    if self.custody is not None:
                        _path, data, error, digest = stage
                        if error is not None:
                            custody_records[path] = ("unreadable", None, error[:500])
                        elif data is None:
                            custody_records[path] = (
                                "skipped",
                                None,
                                "larger than files.max_file_size "
                                f"({self.config.max_file_size} bytes)",
                            )
                        else:
                            custody_records[path] = ("scanned", digest, "")
                    return item
                except Exception as exc:
                    message = f"{path}: {type(exc).__name__}: {exc}"
                    if self.custody is not None:
                        digest = stage[3] if stage is not None else None
                        custody_records[path] = ("error", digest, message[:500])
                    return ErrorMatch(message)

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
        if self.custody is not None:
            # Register entries in enumeration order, but only after the scan
            # pipeline starts: hashing every input before scanning delayed the
            # scan (and worker processes) for minutes on large trees.
            for path in paths:
                status, digest, detail = custody_records.get(
                    path, ("error", None, "not processed")
                )
                self.custody.add_file(
                    path,
                    module="files",
                    status=status,
                    digest=digest,
                    detail=detail,
                    hash_it=False,
                )
        return result

    # -- per file -----------------------------------------------------------

    def _prepare(
        self, path: Path
    ) -> tuple[Path, bytes | None, str | None, str | None]:
        """Read a file (I/O stage) and return ``(path, data, error, sha256)``."""

        try:
            stat = path.stat()
            if self.config.max_file_size and stat.st_size > self.config.max_file_size:
                return path, None, None, None
            data = path.read_bytes()
            digest = (
                sha256_hex(data)
                if self.custody is not None or self._cache.enabled
                else None
            )
            return path, data, None, digest
        except OSError as exc:
            return path, None, f"{path}: {exc}", None

    async def _match_stage(
        self, stage: tuple[Path, bytes | None, str | None, str | None]
    ) -> Any:
        """Run the CPU stage (hash + YARA + IOC) for one file in a thread."""

        path, data, error, digest = stage
        if error is not None:
            return ErrorMatch(error)
        if data is None:
            return []
        if self._cache.enabled:
            sha256 = digest or await self._call(sha256_hex, data)
            reused = self._cache.reuse(path, sha256)
            if reused is not None:
                matches, _rows = reused
                self.stats["cache_hits"] += 1
                return matches
            matches, hash_s, yara_s, ioc_s = await self._call(
                self._match_file, path, data
            )
            self.stats["hash"] += hash_s
            self.stats["yara"] += yara_s
            self.stats["ioc"] += ioc_s
            self._cache.record(path, sha256, matches, rows_scanned=1)
            self.stats["cache_misses"] += 1
            return matches
        matches, hash_s, yara_s, ioc_s = await self._call(
            self._match_file, path, data
        )
        self.stats["hash"] += hash_s
        self.stats["yara"] += yara_s
        self.stats["ioc"] += ioc_s
        return matches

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
        if self.yara_rules or self.ioc_matcher is not None:
            started = time.perf_counter()
            if _looks_like_zip(data):
                matches.extend(
                    self._match_archive_members(path, data, sha256, md5, sha1)
                )
            ioc_s += time.perf_counter() - started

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

    def _match_archive_members(
        self,
        path: Path,
        data: bytes,
        sha256: str,
        md5: str,
        sha1: str,
        *,
        depth: int = 0,
        prefix: str = "",
        seen: frozenset[bytes] = frozenset(),
    ) -> list[RuleMatch]:
        """Scan ZIP/JAR/OOXML members in memory, with bounded depth/size.

        Compressed members are invisible to raw-byte matching, which is how
        OOXML droppers such as the ``DITEKSHEN_INDICATOR_OLE_Remotetemplate``
        external relationship inside a PPTX chart are missed. Members are
        never written to disk and nested archives are bounded.
        """

        if depth >= _ARCHIVE_MAX_DEPTH:
            return []
        digest = hashlib.sha256(data).digest()
        if digest in seen:
            return []
        seen = seen | {digest}
        matches: list[RuleMatch] = []
        remaining = _ARCHIVE_MAX_TOTAL_BYTES
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()
                for index, info in enumerate(infos):
                    if index >= _ARCHIVE_MAX_MEMBERS:
                        break
                    if info.is_dir():
                        continue
                    if info.flag_bits & 0x1:
                        continue  # encrypted member: no content to inspect
                    if info.file_size <= 0 or info.file_size > _ARCHIVE_MAX_MEMBER_BYTES:
                        continue
                    if info.file_size > remaining:
                        continue
                    cap = min(_ARCHIVE_MAX_MEMBER_BYTES, remaining)
                    try:
                        with archive.open(info, "r") as handle:
                            member_data = handle.read(cap + 1)
                    except (
                        OSError,
                        EOFError,
                        RuntimeError,
                        NotImplementedError,
                        ValueError,
                        zipfile.BadZipFile,
                        zlib.error,
                    ):
                        continue
                    if not member_data or len(member_data) > cap:
                        continue
                    remaining -= len(member_data)
                    member_name = info.filename.replace("\\", "/")
                    label = (
                        f"{prefix}!/{member_name}" if prefix else member_name
                    )
                    member_path = Path(member_name)
                    if self.yara_rules:
                        matches.extend(
                            self._match_yara(
                                path,
                                member_data,
                                sha256,
                                virtual_path=member_path,
                                archive_member=label,
                            )
                        )
                    if self.ioc_matcher is not None:
                        matches.extend(
                            self._match_iocs(
                                path,
                                member_data,
                                sha256,
                                "",
                                "",
                                virtual_path=member_path,
                                archive_member=label,
                                match_hashes=False,
                            )
                        )
                    if depth + 1 < _ARCHIVE_MAX_DEPTH and _looks_like_zip(member_data):
                        matches.extend(
                            self._match_archive_members(
                                path,
                                member_data,
                                sha256,
                                md5,
                                sha1,
                                depth=depth + 1,
                                prefix=label,
                                seen=seen,
                            )
                        )
        except (
            OSError,
            EOFError,
            RuntimeError,
            NotImplementedError,
            ValueError,
            zipfile.BadZipFile,
            zlib.error,
        ):
            return matches
        return matches

    def _match_yara(
        self,
        path: Path,
        data: bytes,
        sha256: str,
        *,
        virtual_path: Path | None = None,
        archive_member: str | None = None,
    ) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        logic_path = virtual_path or path
        externals = {
            "filepath": (
                f"{path}!{archive_member}"
                if archive_member is not None
                else str(path)
            ),
            "filename": logic_path.name,
            "extension": logic_path.suffix.lstrip("."),
            "filetype": detect_filetype(data),
            "owner": "",
        }
        executable = _is_executable(logic_path, data)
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
                if rule_name in _SUPPRESSED_YARA_RULE_NAMES:
                    continue
                source = rule.source_for(hit).replace("\\", "/")
                if not executable and (
                    rule_name in _BINARY_ONLY_RULE_NAMES
                    or any(marker in source for marker in _BINARY_ONLY_YARA_DIRS)
                ):
                    continue
                # Log gate: generic malware/capability families match incidental
                # strings in plain-text logs; skip those specific rules on log
                # files. Other YARA rules (e.g. webshell detectors) still run.
                if not executable and _is_log_file(logic_path) and (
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
                    if logic_path.suffix.lower() not in _YARA_EXTENSION_GATE[rule_name]:
                        continue
                if (
                    rule_name in _JS_GATED_YARA_RULE_NAMES
                    and logic_path.suffix.lower() in _JS_WEB_SUFFIXES
                ):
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
                contexts = yara_hit_contexts(hit, data)
                context_meta = (
                    {"string_context": contexts} if contexts else {}
                )
                member_meta = (
                    {"archive_member": archive_member}
                    if archive_member is not None
                    else {}
                )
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
                            **context_meta,
                            **_file_metadata(path),
                            **member_meta,
                        },
                        matched_data={
                            "file": str(path),
                            "sha256": sha256,
                            "strings": strings,
                            **context_meta,
                            **_file_metadata(path),
                            **member_meta,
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
        *,
        virtual_path: Path | None = None,
        archive_member: str | None = None,
        match_hashes: bool = True,
    ) -> list[RuleMatch]:
        assert self.ioc_matcher is not None
        logic_path = virtual_path or path
        matches: list[RuleMatch] = []
        seen: set[str] = set()

        if match_hashes and self._active_hash_types:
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
                self._tag(match, path, sha256, "hash", archive_member)
                matches.append(match)

        # IOC matches on vendored/third-party files are incidental strings
        # (CIDR netblocks in Composer metadata, dynamic-DNS domains in language
        # packs, ...) rather than real indicators. Hash matches are kept because
        # an exact known-bad hash is meaningful anywhere.
        vendor = _is_vendor_file(path) or _is_vendor_file(logic_path)

        row = {"path": str(logic_path), "filename": logic_path.name}
        if not vendor:
            for match in self.ioc_matcher.match_row(row, list(row)):
                if match.rule_id in seen:
                    continue
                # In .json/.php files, CIDR netblocks (e.g. "1.19.0.0/16") are
                # almost always version strings read as network addresses.
                if _is_cidr_ioc_on_config_file(logic_path, match):
                    continue
                if _is_domain_ioc_on_blocklist_file(logic_path, match):
                    continue
                if _is_textual_ioc_suppressed_location(logic_path, match):
                    continue
                seen.add(match.rule_id)
                self._tag(match, path, sha256, "filename", archive_member)
                matches.append(match)

        # Domain/URL indicators are substring-based; running them over decoded
        # binary data (JPEG, ZIP) matches random byte noise. Executables are the
        # exception: extract printable strings and match those, which is how a
        # C2 domain inside a PE/ELF config is found without hashing every byte
        # sequence by accident.
        if _is_binary(data):
            if not _is_executable(logic_path, data):
                return matches
            text = "\n".join(_printable_strings(data))
        else:
            text = bytes(data).decode("utf-8", errors="ignore")

        if not vendor:
            comment_path = _is_comment_code_file(logic_path)
            hash_comments = logic_path.suffix.lower() in _HASH_COMMENT_SUFFIXES
            for chunk in _chunks(text):
                comment_ranges: list[tuple[int, int]] | None = None
                for match in self.ioc_matcher.match_row({"content": chunk}, ["content"]):
                    if match.rule_id in seen:
                        continue
                    # In .json/.php files, CIDR netblocks are version strings read
                    # as network addresses: skip them.
                    if _is_cidr_ioc_on_config_file(logic_path, match):
                        continue
                    if _is_domain_ioc_on_blocklist_file(logic_path, match):
                        continue
                    if _is_textual_ioc_suppressed_location(logic_path, match):
                        continue
                    if comment_path:
                        if comment_ranges is None:
                            comment_ranges = _comment_ranges(
                                chunk, hash_comments=hash_comments
                            )
                        if _ioc_only_in_ranges(chunk, match, comment_ranges):
                            continue
                    seen.add(match.rule_id)
                    self._tag(match, path, sha256, "content", archive_member)
                    matches.append(match)
        return matches

    def _tag(
        self,
        match: RuleMatch,
        path: Path,
        sha256: str,
        where: str,
        archive_member: str | None = None,
    ) -> None:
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
        if archive_member is not None:
            match.meta["archive_member"] = archive_member
            match.matched_data["archive_member"] = archive_member


def _ioc_type_from_rule_id(rule_id: str) -> str | None:
    """Estrae il tipo IOC da un rule_id tipo ``ioc:cidr:1.19.0.0/16``."""
    parts = rule_id.split(":", 2)
    return parts[1] if len(parts) >= 2 else None


def _is_cidr_ioc_on_config_file(path: Path, match: RuleMatch) -> bool:
    """True when a CIDR-type IOC match hits a configuration file.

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


def _looks_like_zip(data: bytes) -> bool:
    """Quick signature check before building a ZipFile in memory."""

    if len(data) < 4:
        return False
    return data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def _is_documentation_file(path: Path) -> bool:
    """True for README/docs/license-style files whose text quotes indicators."""

    if path.suffix.lower() in _DOCUMENTATION_SUFFIXES:
        return True
    if _DOCUMENTATION_NAME_RE.search(path.name):
        return True
    if _DOCUMENTATION_PATH_RE.search(path.as_posix()) and path.suffix.lower() in (
        "",
        ".txt",
        ".html",
        ".htm",
    ):
        return True
    return False


def _is_comment_code_file(path: Path) -> bool:
    return path.suffix.lower() in _COMMENT_CODE_SUFFIXES


def _is_textual_ioc_suppressed_location(path: Path, match: RuleMatch) -> bool:
    """Suppress incidental textual IOCs in SVG vector paths and docs."""

    if _ioc_type_from_rule_id(match.rule_id) not in _TEXTUAL_IOC_TYPES:
        return False
    if path.suffix.lower() == ".svg":
        return True
    return _is_documentation_file(path)


def _comment_ranges(
    text: str, *, hash_comments: bool = False
) -> list[tuple[int, int]]:
    """Return (start, end) spans of line/block comments in source text."""

    ranges: list[tuple[int, int]] = []
    length = len(text)
    index = 0
    while index < length:
        char = text[index]
        if char in ('"', "'", "`"):
            quote = char
            index += 1
            while index < length:
                if text[index] == "\\":
                    index += 2
                    continue
                if text[index] == quote:
                    index += 1
                    break
                index += 1
            continue
        if text.startswith("//", index) and (
            index == 0 or text[index - 1] != ":"
        ):
            end = text.find("\n", index)
            end = length if end == -1 else end
            ranges.append((index, end))
            index = end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = length if end == -1 else end + 2
            ranges.append((index, end))
            index = end
            continue
        if text.startswith("<!--", index):
            end = text.find("-->", index + 4)
            end = length if end == -1 else end + 3
            ranges.append((index, end))
            index = end
            continue
        if char == "#":
            line_start = text.rfind("\n", 0, index) + 1
            if hash_comments or not text[line_start:index].strip():
                end = text.find("\n", index)
                end = length if end == -1 else end
                ranges.append((index, end))
                index = end
                continue
        index += 1
    return ranges


def _ioc_value_spans(text: str, match: RuleMatch) -> list[tuple[int, int]]:
    """Locate the concrete token(s) in ``text`` that correspond to ``match``."""

    ioc_type = _ioc_type_from_rule_id(match.rule_id)
    value = str(match.rule_name)
    spans: list[tuple[int, int]] = []
    if ioc_type in ("domain", "url"):
        lowered = text.lower()
        needle = value.lower()
        if not needle:
            return spans
        start = 0
        while True:
            found = lowered.find(needle, start)
            if found == -1:
                break
            spans.append((found, found + len(needle)))
            start = found + max(1, len(needle))
        return spans
    if ioc_type == "cidr":
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return spans
        pattern = _IPV6_TOKEN_RE if network.version == 6 else _IPV4_TOKEN_RE
        for token in pattern.finditer(text):
            try:
                address = ipaddress.ip_address(token.group(0))
            except ValueError:
                continue
            if address.version == network.version and address in network:
                spans.append((token.start(), token.end()))
        return spans
    if ioc_type in ("ipv4", "ipv6"):
        pattern = _IPV6_TOKEN_RE if ioc_type == "ipv6" else _IPV4_TOKEN_RE
        for token in pattern.finditer(text):
            if token.group(0).lower() == value.lower():
                spans.append((token.start(), token.end()))
        return spans
    return spans


def _ioc_only_in_ranges(
    text: str, match: RuleMatch, ranges: list[tuple[int, int]]
) -> bool:
    """True when every occurrence of the IOC in ``text`` lies in a comment."""

    if not ranges or _ioc_type_from_rule_id(match.rule_id) not in _TEXTUAL_IOC_TYPES:
        return False
    spans = _ioc_value_spans(text, match)
    if not spans:
        return False
    return all(
        any(start <= span_start and span_end <= end for start, end in ranges)
        for span_start, span_end in spans
    )

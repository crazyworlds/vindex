"""Auto-classify a directory or file set into Vindex scan modules.

``vindex scan --auto PATH`` gives Vindex a directory (or file/glob) without
saying which module should handle it. Each regular file is classified once,
using content and naming hints:

* **EVTX** — ``.evtx`` extension or the ``ElfFile\\0`` file header (so renamed
  event logs are still recognised);
* **logs** — log file names (``*.log``, rotated ``access.log.1``, gzip
  ``*.log.gz``, ``syslog``, ``auth.log``, CSV/TSV exports, ...) or content that
  parses as a structured log format (Apache/combined, syslog, JSON lines,
  key=value);
* **files** — everything else, handled by the YARA/hash/IOC file scanner.

Ransom notes and encrypted-file suffixes found while walking the targets also
enable the ransomware module on the containing target trees.

Databases are deliberately out of scope: a connection URI (engine, host,
credentials) cannot be inferred from a directory, so ``--db-uri`` remains
explicit.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from vindex.core.logparse import detect_format
from vindex.core.paths import expand_paths

_EVTX_MAGIC = b"ElfFile\x00"
_SNIFF_BYTES = 16_384
_SNIFF_LINES = 50
_SNIFF_RATIO = 0.6

# Extensions stripped before matching a log file name (``access.log.gz``).
_COMPRESSED_SUFFIXES = (".gz",)

# Rotation suffixes appended to a log name: ``.1``, ``-20260101``,
# ``-20261216-00`` (Apache daily/hourly), ``.3_old``.  Kept intentionally
# narrow so names such as ``error.log.php`` are not mistaken for logs.
_LOG_ROTATION = r"(?:[._-](?:\d+(?:[._-]\d+)*|old|new|bak|backup|copy|archive))*"
# Well-known log file names, including common rotations (``.1``, ``-20260101``).
_LOG_NAME_RE = re.compile(
    r"^(?:"
    r"syslog|messages|secure|maillog|mail|cron|dmesg|kern|daemon|boot|"
    r"wtmp|btmp|lastlog|faillog|"
    r"access[_-]?log|error[_-]?log|auth\.log|audit\.log|mainlog|freshclam|"
    r"ssl_request_log|ssl_error_log"
    r")" + _LOG_ROTATION + r"(?:\.gz)?$",
    re.IGNORECASE,
)
# Samba per-daemon logs: log.smbd, log.cleanupd, log.192.168.31.124.
_SAMBA_LOG_RE = re.compile(r"^log\.[\w.]+$", re.IGNORECASE)
# Any ``*.log`` file with optional rotation and gzip suffix.
_LOG_EXT_RE = re.compile(r"\.log" + _LOG_ROTATION + r"(?:\.gz)?$", re.IGNORECASE)
# ``*.audit`` files (auditd) are line-oriented logs too.
_LOG_AUDIT_RE = re.compile(r"\.audit(?:\.\d+)?(?:\.gz)?$", re.IGNORECASE)
# CSV/TSV exports (firewall, EDR, SIEM/Wazuh exports) are parsed by the logs
# module, which auto-detects CSV by these extensions.
_LOG_CSV_RE = re.compile(r"\.(?:csv|tsv)(?:\.gz)?$", re.IGNORECASE)

# Content sniffing is only attempted for suffixes that may hold plain-text
# logs. Source, web, media, archives, binaries and documents are never read.
_SNIFFABLE_SUFFIXES = frozenset(
    {
        "", ".txt", ".out", ".err", ".stdout", ".stderr", ".json", ".jsonl",
        ".ndjson", ".log", ".audit",
    }
)
_NON_LOG_SUFFIXES = frozenset(
    {
        ".php", ".phtml", ".html", ".htm", ".xhtml", ".js", ".mjs", ".cjs",
        ".css", ".scss", ".sass", ".less", ".map", ".svg", ".png", ".jpg",
        ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".pdf",
        ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".tgz", ".jar",
        ".war", ".class", ".py", ".pyc", ".rb", ".pl", ".pm", ".go", ".rs",
        ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".java", ".kt", ".swift",
        ".sh", ".bash", ".zsh", ".bat", ".ps1", ".sql", ".xml", ".json",
        ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".env", ".md",
        ".rst", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv",
        ".tsv", ".db", ".sqlite", ".sqlite3", ".mdb", ".exe", ".dll", ".so",
        ".dylib", ".bin", ".o", ".obj", ".iso", ".img", ".fat", ".vhd",
        ".vmdk", ".evtx", ".e01", ".dd", ".raw", ".ttf", ".otf", ".woff",
        ".woff2", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".m4a",
        ".mkv", ".avi", ".mov", ".wmv", ".webm", ".twig", ".mustache", ".hbs",
        ".tpl", ".latte", ".po", ".pot", ".mo", ".vue", ".svelte",
        ".tsx", ".jsx", ".ts", ".wasm",
    }
)

_APACHE_OR_SYSLOG = frozenset(
    {
        "apache", "syslog", "audit", "mail", "firewall", "dhcp", "dns",
        "web_error", "nginx_error", "samba", "postgres", "mysql", "clamav",
        "dpkg", "pylog", "dnsmasq", "haproxy", "openvpn", "squid",
        "cups_access", "cups_error", "apt", "app", "vpcflow", "aws_alb",
        "zeek", "xorg", "alternatives", "cisco_asa", "pfsense", "paloalto",
    }
)

# Known non-EVTX extensions still eligible for the renamed-EVTX magic check.
# Web assets, images, source files and archives are skipped without opening
# them: on a large web root opening every file just to read 8 bytes is the
# dominant cost of --auto classification.
_EVTX_MAGIC_SKIP_SUFFIXES = _NON_LOG_SUFFIXES - {".bin"}

# Ransom-note content checks during auto classification are limited to likely
# candidates. Reading up to 256 KB of every text/html file in a large tree is
# expensive and duplicates what the ransomware module does during its scan.
_NOTE_TEXT_SUFFIXES = frozenset(
    {"", ".txt", ".html", ".htm", ".hta", ".rtf", ".md", ".log", ".url"}
)
_NOTE_NAME_HINT_RE = re.compile(
    r"ransom|decrypt|encrypt|restore|recover|unlock|readme|your[ _-]?files|"
    r"files[ _-]?encrypted|how[ _-]?to|instruction|payment|bitcoin|wallet|"
    r"leak|stolen|crypto",
    re.IGNORECASE,
)


@dataclass
class AutoDetection:
    """Files found under ``--auto`` targets, split by scan module."""

    roots: list[str] = field(default_factory=list)
    evtx: list[Path] = field(default_factory=list)
    logs: list[Path] = field(default_factory=list)
    files: list[Path] = field(default_factory=list)
    # Target trees that contain a ransom note or encrypted-file suffix.
    ransomware: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.evtx) + len(self.logs) + len(self.files)


def _is_evtx(path: Path) -> bool:
    """Check the extension first, then the EVTX header magic."""

    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return True
    if suffix in _EVTX_MAGIC_SKIP_SUFFIXES:
        return False
    try:
        # Unbuffered: the buffered reader pre-fetches 8 KiB per file, which is
        # very slow on large web trees when checking just the 8-byte magic.
        with path.open("rb", buffering=0) as handle:
            return handle.read(len(_EVTX_MAGIC)) == _EVTX_MAGIC
    except OSError:
        return False


def _is_log_name(path: Path) -> bool:
    """Whether the file name alone is a well-known log pattern."""

    name = path.name
    lowered = name.lower()
    for suffix in _COMPRESSED_SUFFIXES:
        if lowered.endswith(suffix):
            lowered = lowered[: -len(suffix)]
            name = name[: -len(suffix)]
            break
    if (
        _LOG_EXT_RE.search(lowered)
        or _LOG_AUDIT_RE.search(lowered)
        or _LOG_CSV_RE.search(lowered)
    ):
        return True
    if _SAMBA_LOG_RE.match(lowered):
        return True
    if _LOG_NAME_RE.match(lowered):
        # Guard against source/web files whose stem resembles a log name
        # (e.g. ``error.php``); compressed logs were stripped above.
        suffix = path.suffix.lower()
        if suffix and suffix in _NON_LOG_SUFFIXES and suffix not in (".log", ".audit"):
            return False
        return True
    return False


def _can_sniff(path: Path) -> bool:
    return path.suffix.lower() in _SNIFFABLE_SUFFIXES


def _read_sample(path: Path) -> str | None:
    """Read a bounded text sample, or ``None`` for unreadable/binary files."""

    if path.suffix.lower() == ".gz":
        return None
    try:
        with path.open("rb") as handle:
            raw = handle.read(_SNIFF_BYTES)
    except OSError:
        return None
    if not raw or b"\x00" in raw:
        return None
    decoded = raw.decode("utf-8", errors="replace")
    # Too many replacement characters means a binary payload.
    if decoded.count("\ufffd") > max(4, len(decoded) // 20):
        return None
    return decoded


def _looks_like_log(path: Path) -> bool:
    """Sniff the beginning of a text file for structured log lines."""

    if not _can_sniff(path):
        return False
    sample = _read_sample(path)
    if sample is None:
        return False

    lines = [line.strip() for line in sample.splitlines() if line.strip()]
    lines = lines[:_SNIFF_LINES]
    if not lines:
        return False
    if any(line.startswith("#fields") for line in lines):
        return True  # Zeek / Bro TSV log with a #fields header

    strong = 0  # Apache/combined or syslog: very distinctive formats
    structured = 0  # JSON objects or key=value pairs
    for line in lines:
        fmt = detect_format(line)
        if fmt in _APACHE_OR_SYSLOG:
            strong += 1
        elif fmt == "json":
            try:
                parsed = json.loads(line)
            except ValueError:
                continue
            if isinstance(parsed, dict):
                structured += 1
        elif fmt == "kv":
            structured += 1

    total = len(lines)
    if strong >= 1 and (strong + structured) / total >= _SNIFF_RATIO:
        return True
    # JSONL / key=value streams need at least two recognized lines and must
    # dominate the sample (a pretty-printed config fails the line ratio).
    return structured >= 2 and structured / total >= _SNIFF_RATIO


def classify_file(path: Path) -> str:
    """Return the module intended for ``path``: ``evtx``, ``logs`` or ``files``."""

    if _is_evtx(path):
        return "evtx"
    if _is_log_name(path):
        return "logs"
    if _looks_like_log(path):
        return "logs"
    return "files"


def _might_be_ransom_note(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix and suffix in _NON_LOG_SUFFIXES and suffix not in _NOTE_TEXT_SUFFIXES:
        return False
    # Content is read only when the filename itself looks like a note (or the
    # note was renamed with a custom/ransomware extension). Treating every
    # unknown extension (Twig templates, PO files, vendor assets, ...) as a
    # note made auto-classification read most of a web root before scanning.
    return bool(_NOTE_NAME_HINT_RE.search(path.name))


def _has_ransomware_indicator(path: Path) -> bool:
    from vindex.core import ransomware

    if ransomware.is_encrypted_suffix(path):
        return True
    if not _might_be_ransom_note(path):
        return False
    return ransomware.is_ransom_note_file(path, limit=64 * 1024)


def detect_targets(
    targets: Sequence[str], exclude: Sequence[str] = ()
) -> AutoDetection:
    """Classify every file under ``targets`` (files, directories or globs).

    Excluded paths are skipped using the same patterns as the file scanner.
    A non-glob target that does not exist raises ``FileNotFoundError`` instead
    of silently producing an empty detection.
    """

    detection = AutoDetection(roots=[str(target) for target in targets])
    target_dirs: list[Path] = []
    for target in targets:
        expanded = os.path.expanduser(str(target))
        if not any(char in expanded for char in "*?["):
            try:
                os.stat(expanded)
            except FileNotFoundError:
                raise FileNotFoundError(f"Auto-detect target not found: {target}") from None
            except OSError:
                pass  # expand_paths reports the error through on_error
            else:
                path = Path(expanded)
                if path.is_dir():
                    target_dirs.append(path)

    ransomware_hits: list[Path] = []
    for path in expand_paths(
        [str(target) for target in targets],
        exclude=list(exclude),
        follow_symlinks=False,
        on_error=lambda exc: detection.errors.append(str(exc)),
    ):
        category = classify_file(path)
        if category == "evtx":
            detection.evtx.append(path)
        elif category == "logs":
            detection.logs.append(path)
        else:
            detection.files.append(path)
        if _has_ransomware_indicator(path):
            ransomware_hits.append(path)

    if ransomware_hits:
        resolved_dirs = [(path, path.resolve()) for path in target_dirs]
        candidates: list[Path] = []
        for hit in ransomware_hits:
            hit_abs = hit.resolve()
            containing = [
                root
                for root, resolved in resolved_dirs
                if resolved == hit_abs or resolved in hit_abs.parents
            ]
            candidates.append(
                min(containing, key=lambda p: len(p.parts)) if containing else hit.parent
            )
        # Avoid scanning a child tree twice when the parent target is also selected.
        roots: list[Path] = []
        resolved_roots: list[Path] = []
        for root in sorted(set(candidates), key=lambda p: (len(p.parts), str(p))):
            resolved = root.resolve()
            if any(
                resolved == existing or existing in resolved.parents
                for existing in resolved_roots
            ):
                continue
            roots.append(root)
            resolved_roots.append(resolved)
        detection.ransomware = [str(root) for root in roots]

    detection.evtx.sort(key=lambda p: str(p))
    detection.logs.sort(key=lambda p: str(p))
    detection.files.sort(key=lambda p: str(p))
    return detection

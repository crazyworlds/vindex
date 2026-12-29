"""Ransomware recognition and IOC extraction, without family-specific rules.

Recognition uses only traits that ransomware families share:

* **ransom notes** – small text files whose content carries a Tor/onion
  address, a cryptocurrency wallet, a contact e-mail, a long hex identifier and
  the vocabulary of extortion ("decrypt", "restore", "victim id", ...). A note
  is scored, not matched by name; the filename is only one weak signal;
* **encrypted-file suffixes** – the same ``.<word>_<hex id>`` tail (for example
  ``.locked_a1b2c3d4e5f6``) appended to many files in the tree.

When a note is recognized, its identifiers are extracted: onion domains and
URLs, e-mail contacts, wallet addresses, session/tox-style IDs, the victim ID
printed after an "ID" label, and the encrypted-file suffixes it mentions. They
are written as IOCs in the vindex IOC CSV format, so later scans can match them
on disk, logs and event records. Attribution hints (names that repeat inside
the note) are listed for the analyst but never treated as facts.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.core.anomalies import write_iocs
from vindex.core.custody import EvidenceManifest, hash_file
from vindex.models import RuleMatch

_TEXT_SUFFIXES = {".txt", ".html", ".htm", ".hta", ".rtf", ".md", ".log", ".url", ""}
_ONION = re.compile(r"\b((?:https?://)?([a-z2-7]{16,56})\.onion)(/[^\s\"'<>]*)?", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,255}\.[a-z]{2,24}\b")
_BTC = re.compile(r"\b(bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_XMR = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
_HEX_ID = re.compile(r"\b[0-9A-Fa-f]{60,}\b")
_SUFFIX = re.compile(r"\.([a-z0-9]{2,12})_([0-9a-f]{6,})$", re.I)
_VICTIM_LABEL = re.compile(r"(victim|your|client|personal|user)\s*id", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9_-]{4,64}")
_WORDS = re.compile(
    r"\b(decrypt\w*|encrypt\w*|restore|recover\w*|bitcoin|monero|wallet|ransom\w*|"
    r"victim|stolen|leak\w*|tor browser|darknet|negotiat\w*|payment)\b",
    re.I,
)
# Markdown/reStructuredText documentation structure: a security README that
# discusses encryption or SAML is not an extortion note.
_DOC_HEADING = re.compile(r"(?m)^\s{0,3}#{1,6}\s+\S")
_DOC_HEADING_RST = re.compile(r"(?m)^\S[^\n]*\n[=-]{3,}\s*$")
_STOP = frozenset(
    "about after again against also another because before being below between both "
    "cannot could during each either every files from have here into just like last "
    "more most must only other over same should some such than that their them then "
    "there these they this those through time under until very were what when where "
    "which while will with within without your yours data system would service".split()
)
NOTE_SCORE = 5


@dataclass
class NoteHit:
    path: str
    sha256: str | None
    size: int
    score: int
    markers: list[str]
    mtime: str = ""


@dataclass
class RansomwareReport:
    recognized: bool
    notes: list[NoteHit] = field(default_factory=list)
    suffixes: dict[str, dict[str, Any]] = field(default_factory=dict)
    identifiers: dict[str, list[str]] = field(default_factory=dict)
    victim_ids: list[str] = field(default_factory=list)
    name_hints: list[str] = field(default_factory=list)
    iocs: list[dict[str, str]] = field(default_factory=list)
    files_seen: int = 0


def _mtime_iso(path: Path) -> str:
    try:
        stamp = path.stat().st_mtime
    except OSError:
        return ""
    return datetime.fromtimestamp(stamp, UTC).isoformat(timespec="seconds")


def _parse_stamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def _read_text(path: Path, limit: int) -> str | None:
    try:
        with path.open("rb") as handle:
            raw = handle.read(limit)
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None  # binary: not a note
    return raw.decode("utf-8", errors="replace")


def score_note(text: str) -> tuple[int, list[str], dict[str, list[str]]]:
    """Score a text as a ransom note. Returns (score, markers, identifiers)."""

    markers: list[str] = []
    score = 0
    ids: dict[str, list[str]] = {
        "onion": sorted({m.group(2).lower() + ".onion" for m in _ONION.finditer(text)}),
        "onion_url": sorted(
            {m.group(1).lower() + (m.group(3) or "") for m in _ONION.finditer(text)}
        ),
        "email": sorted({m.group(0) for m in _EMAIL.finditer(text)}),
        "wallet": sorted(
            {m.group(0) for m in _BTC.finditer(text)} | {m.group(0) for m in _XMR.finditer(text)}
        ),
        "hex_id": sorted({m.group(0) for m in _HEX_ID.finditer(text)}),
        "suffix": sorted(
            {m.group(0) for m in re.finditer(r"\.[a-z0-9]{2,12}_[0-9a-f]{6,}", text, re.I)}
        ),
    }
    if ids["onion"]:
        score += 3
        markers.append("onion address")
    if ids["wallet"]:
        score += 2
        markers.append("cryptocurrency wallet")
    if ids["email"]:
        score += 1
        markers.append("contact e-mail")
    if ids["hex_id"]:
        score += 1
        markers.append("long hex identifier")
    # Collapse common morphological families so a README that mentions
    # "encrypt", "encrypted", "encryption" gets one vocabulary point, not four.
    words = {_word_root(m.group(1).lower()) for m in _WORDS.finditer(text)}
    if words:
        bonus = min(len(words), 4)
        score += bonus
        markers.append(f"extortion vocabulary ({', '.join(sorted(words)[:6])})")
    penalty = _documentation_penalty(text)
    if penalty:
        score = max(0, score - penalty)
        markers.append("documentation structure")
    return score, markers, ids


def _word_root(word: str) -> str:
    if word.startswith(("encrypt", "decrypt")):
        return "encrypt/decrypt"
    if word.startswith(("restore", "recover")):
        return "restore/recover"
    if word.startswith("ransom"):
        return "ransom"
    if word.startswith("negotiat"):
        return "negotiate"
    if word.startswith("leak"):
        return "leak"
    return word


def _documentation_penalty(text: str) -> int:
    headings = len(_DOC_HEADING.findall(text)) + len(_DOC_HEADING_RST.findall(text))
    if headings >= 3 or text.count("```") >= 2:
        return 3
    return 0


def is_ransom_note_file(path: Path, *, limit: int = 256 * 1024) -> bool:
    """Return True when ``path`` is a text file that scores as a ransom note."""
    if not _is_note_candidate(path):
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size == 0 or size > limit:
        return False
    text = _read_text(path, limit)
    if not text:
        return False
    score, _markers, _ids = score_note(text)
    return score >= NOTE_SCORE


def is_encrypted_suffix(path: Path) -> bool:
    """Return True when the file name has a known or generic encrypted tail."""
    if _SUFFIX.search(path.name):
        return True
    return _appended_tail(path.name) is not None


def victim_ids(text: str) -> list[str]:
    """Identifier printed after a 'victim/your ID' label (the next short token)."""

    lines = text.splitlines()
    found: list[str] = []
    for index, line in enumerate(lines):
        if not _VICTIM_LABEL.search(line):
            continue
        for follow in lines[index : index + 5]:
            candidate = None
            for token in _TOKEN.findall(follow):
                if token.lower() in {"victim", "your", "client", "personal", "user", "id"}:
                    continue
                if token.isalpha() and token.lower() in _STOP:
                    continue
                if re.fullmatch(r"[A-Za-z]+", token) and len(token) < 6:
                    continue
                candidate = token
                break
            if candidate:
                if candidate not in found:
                    found.append(candidate)
                # Only the first token after the label is the identifier.
                break
    return found


def name_hints(text: str, limit: int = 5) -> list[str]:
    """Capitalized words repeated in the note: candidates for a family name.

    Only hints for the analyst: a repeated word is not attribution.
    """

    counts = Counter(
        token
        for token in re.findall(r"\b[A-Z][A-Za-z0-9]{3,20}\b", text)
        if token.lower() not in _STOP
    )
    return [word for word, n in counts.most_common() if n >= 2][:limit]


def _walk(roots: list[Path]):
    """Yield (path, sibling names) for every file; siblings are the names in its folder."""
    for root in roots:
        for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
            siblings = frozenset(filenames)
            for name in filenames:
                yield Path(dirpath) / name, siblings


# Tails that normally follow a file in ordinary use (backups, copies), not encryption.
_BENIGN_TAILS = frozenset(
    ".bak .old .tmp .orig .copy .save .swp .part .crdownload .zip .gz .7z .rar .tar "
    ".backup .disabled .dist .sample .example .1 .2 .3".split()
)


def _is_numeric_tail(tail: str) -> bool:
    """Pure numeric tails (``.1``, ``.4``, ``.14``) are log/file rotations."""
    return bool(re.fullmatch(r"\.\d+", tail))


# Common final extensions: a file with an unknown extension appended after one
# of these (``report.pdf.hyflock``) is a classic ransomware rename.
_KNOWN_EXTENSIONS = frozenset(
    {
        ".txt", ".md", ".rst", ".rtf", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
        ".ppt", ".pptx", ".odt", ".ods", ".odp", ".csv", ".tsv", ".log", ".xml",
        ".html", ".htm", ".xhtml", ".json", ".jsonl", ".ndjson", ".yaml", ".yml",
        ".toml", ".ini", ".conf", ".cfg", ".env", ".css", ".scss", ".sass", ".less",
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".phtml", ".py",
        ".rb", ".pl", ".pm", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp",
        ".cs", ".java", ".kt", ".swift", ".sh", ".bat", ".ps1", ".sql", ".db",
        ".sqlite", ".sqlite3", ".mdb", ".png", ".jpg", ".jpeg", ".gif", ".webp",
        ".bmp", ".tif", ".tiff", ".svg", ".ico", ".mp3", ".wav", ".ogg", ".flac",
        ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm", ".zip", ".gz", ".bz2",
        ".xz", ".7z", ".rar", ".tar", ".tgz", ".jar", ".war", ".iso", ".img",
        ".vhd", ".vmdk", ".e01", ".dd", ".raw", ".bin", ".exe", ".dll", ".so",
        ".dylib", ".class", ".o", ".obj", ".eml", ".msg", ".mbox", ".pst", ".ost",
        ".evtx", ".evt", ".mta", ".mem", ".pdb", ".ttf", ".otf", ".woff", ".woff2",
        ".lnk", ".url", ".reg", ".mui", ".cat", ".sys", ".drv", ".msi", ".cab",
        ".dwg", ".dxf", ".psd", ".ai", ".indd", ".ics", ".vcf", ".sqlite-journal",
        ".map", ".pre", ".post", ".svn-base", ".config",
    }
)


def _sibling_tail(name: str, siblings: frozenset[str]) -> str | None:
    """Tail appended to an existing sibling: ``report.docx.XYZ`` next to ``report.docx``.

    Generic: no list of families. It only needs a file whose name is a copy of a sibling
    with one extra extension, which is what most encryptors leave behind.
    """

    tail = Path(name).suffix.lower()
    if (
        not tail
        or tail in _BENIGN_TAILS
        or tail in _KNOWN_EXTENSIONS
        or _is_numeric_tail(tail)
    ):
        return None
    stem = name[: -len(tail)]
    if "." not in stem or stem not in siblings:
        return None
    return tail


def _appended_tail(name: str) -> str | None:
    """Custom extension appended after a normal extension: ``report.pdf.hyflock``.

    Unlike :func:`_sibling_tail` this works even when the original file was
    deleted or moved away. Normal compound names (``archive.tar.gz``,
    ``jquery.min.js``) are rejected because their final extension is known.
    """

    tail = Path(name).suffix.lower()
    if (
        not tail
        or tail in _BENIGN_TAILS
        or tail in _KNOWN_EXTENSIONS
        or _is_numeric_tail(tail)
    ):
        return None
    previous = Path(name[: -len(tail)]).suffix.lower()
    if not previous:
        return None
    if previous in _KNOWN_EXTENSIONS:
        return tail
    # Cover uncommon business formats (``drawing.dwg.hyflock``) while avoiding
    # date/number fragments such as ``report.2026.lock``.
    if re.fullmatch(r"\.[a-z][a-z0-9]{0,11}", previous):
        return tail
    return None


def _custom_tail(name: str) -> str | None:
    """Final extension when it is not a known/benign file type (``a.hyflock``)."""
    tail = Path(name).suffix.lower()
    if (
        not tail
        or tail in _BENIGN_TAILS
        or tail in _KNOWN_EXTENSIONS
        or _is_numeric_tail(tail)
    ):
        return None
    return tail


def _is_note_candidate(path: Path) -> bool:
    """Whether the content may be a ransom note.

    Known text types are inspected, and so are files with a custom/unknown
    extension (ransom notes are sometimes renamed with the ransomware
    extension). Known binary or ordinary formats are skipped.
    """
    suffix = path.suffix.lower()
    if suffix in _TEXT_SUFFIXES:
        return True
    if _is_numeric_tail(suffix):
        return False
    return suffix not in _KNOWN_EXTENSIONS and suffix not in _BENIGN_TAILS


def analyze(
    roots: list[Path], *, note_limit: int = 256 * 1024, suffix_min: int = 3, digest=None
) -> RansomwareReport:
    """Scan directory trees for ransom notes and encrypted-file suffixes.

    ``digest`` is an optional ``path -> sha256`` callable used to record the hash
    of each note read (chain of custody).
    """

    report = RansomwareReport(recognized=False)
    suffix_counts: dict[str, dict[str, Any]] = {}
    bare_counts: dict[str, dict[str, Any]] = {}
    note_tokens: set[str] = set()
    collected: dict[str, list[str]] = {}

    def record(
        store: dict[str, dict[str, Any]], key: str, basis: str, path: Path
    ) -> None:
        entry = store.setdefault(
            key,
            {"count": 0, "examples": [], "basis": basis, "first_seen": "", "last_seen": ""},
        )
        entry["count"] += 1
        if len(entry["examples"]) < 5:
            entry["examples"].append(str(path))
        stamp = _mtime_iso(path)
        if stamp:
            if not entry["first_seen"] or stamp < entry["first_seen"]:
                entry["first_seen"] = stamp
            if stamp > entry["last_seen"]:
                entry["last_seen"] = stamp

    for path, siblings in _walk(roots):
        report.files_seen += 1
        match = _SUFFIX.search(path.name)
        key = match.group(0).lower() if match else None
        basis = "pattern"
        if key is None:
            key = _sibling_tail(path.name, siblings)
            basis = "sibling"
        if key is None:
            key = _appended_tail(path.name)
            basis = "extension"
        if key:
            record(suffix_counts, key, basis, path)
        else:
            custom = _custom_tail(path.name)
            if custom:
                record(bare_counts, custom, "note", path)
        if not _is_note_candidate(path):
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        size = stat.st_size
        if size == 0 or size > note_limit:
            continue
        text = _read_text(path, note_limit)
        if not text:
            continue
        score, markers, ids = score_note(text)
        if score < NOTE_SCORE:
            continue
        report.notes.append(
            NoteHit(
                path=str(path),
                sha256=digest(path) if digest else None,
                size=size,
                score=score,
                markers=markers,
                mtime=_mtime_iso(path),
            )
        )
        note_tokens.update(
            token.lower() for token in re.findall(r"[A-Za-z0-9]{2,32}", text)
        )
        for kind, values in ids.items():
            collected.setdefault(kind, [])
            collected[kind].extend(v for v in values if v not in collected[kind])
        for victim in victim_ids(text):
            if victim not in report.victim_ids:
                report.victim_ids.append(victim)
        for hint in name_hints(text):
            if hint not in report.name_hints:
                report.name_hints.append(hint)

    for tail, entry in bare_counts.items():
        token = tail.lstrip(".").lower()
        if token in note_tokens and entry["count"] >= suffix_min:
            suffix_counts.setdefault(tail, entry)
    report.suffixes = {
        key: value for key, value in suffix_counts.items() if value["count"] >= suffix_min
    }
    report.identifiers = {k: sorted(set(v)) for k, v in collected.items() if v}
    report.recognized = bool(report.notes) or bool(report.suffixes)
    if report.recognized:
        report.iocs = _iocs(report)
    return report


def _suffix_severity(report: RansomwareReport, info: dict[str, Any]) -> str:
    """Encrypted-file findings are HIGH with a note or a known suffix pattern.

    A suffix inferred only from a sibling/extension heuristic without any
    recognized ransom note stays MEDIUM because it can also be a benign copy
    or backup convention.
    """
    if report.notes or info.get("basis") == "pattern":
        return "HIGH"
    return "MEDIUM"


def _iocs(report: RansomwareReport) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []

    def add(
        kind: str,
        value: str,
        source: str,
        tags: str,
        meta: dict[str, Any] | None = None,
        severity: str = "HIGH",
    ) -> None:
        rows.append(
            {
                "type": kind,
                "value": value,
                "source": source,
                "tags": tags,
                "severity": severity,
                "meta_json": "" if meta is None else str(meta),
            }
        )

    for host in report.identifiers.get("onion", []):
        add("domain", host, "ransomware:note", "ransomware,onion")
    for url in report.identifiers.get("onion_url", []):
        add("url", url, "ransomware:note", "ransomware,onion")
    for mail in report.identifiers.get("email", []):
        add("email", mail, "ransomware:note", "ransomware,contact")
    for suffix in report.suffixes:
        add(
            "filename",
            suffix,
            "ransomware:suffix",
            "ransomware,encrypted-suffix",
            {
                "files": report.suffixes[suffix]["count"],
                "basis": report.suffixes[suffix]["basis"],
            },
            # A sibling-derived tail can also be a backup or copy suffix: lower severity.
            severity=_suffix_severity(report, report.suffixes[suffix]),
        )
    for note in report.notes:
        add("filename", Path(note.path).name, "ransomware:note-name", "ransomware,note")
    return rows


def to_findings(report: RansomwareReport, source: str) -> list[RuleMatch]:
    """Findings for notes and encrypted suffixes, so they appear in the scan reports."""

    findings: list[RuleMatch] = []
    now = datetime.now(UTC)
    for note in report.notes:
        findings.append(
            RuleMatch(
                rule_id=f"ransomware:note:{note.sha256 or Path(note.path).name}",
                rule_type="RANSOMWARE",
                rule_name="Ransom note recognized",
                severity="HIGH",
                tags=["ransomware", "note"],
                meta={
                    "path": note.path,
                    "sha256": note.sha256 or "",
                    "size": note.size,
                    "score": note.score,
                    "markers": note.markers,
                    "mtime": note.mtime,
                    "victim_ids": report.victim_ids,
                    # Repeated words in the note: candidates, not attribution.
                    "name_hints": report.name_hints,
                },
                matched_data={"path": note.path},
                table=source,
                origin="ransomware",
                timestamp=_parse_stamp(note.mtime) or now,
            )
        )
    for suffix, info in report.suffixes.items():
        findings.append(
            RuleMatch(
                rule_id=f"ransomware:suffix:{suffix}",
                rule_type="RANSOMWARE",
                rule_name="Encrypted file suffix",
                severity=_suffix_severity(report, info),
                tags=["ransomware", "suffix"],
                meta={
                    "suffix": suffix,
                    "files": info.get("count", 0),
                    "basis": info.get("basis", ""),
                    "examples": info.get("examples", []),
                    "first_seen": info.get("first_seen", ""),
                    "last_seen": info.get("last_seen", ""),
                },
                matched_data={"suffix": suffix},
                table=source,
                origin="ransomware",
                timestamp=_parse_stamp(info.get("first_seen")) or now,
            )
        )
    return findings


def timeline_rows(report: RansomwareReport, source: str) -> list[dict[str, str]]:
    """Timeline rows for ransom notes and encrypted suffixes.

    The time of a note is its file modification time: the note itself carries no
    timestamp, so this is the closest available event time on the evidence.
    """

    from vindex.core.timeline import build_row

    rows: list[dict[str, str]] = []
    for note in report.notes:
        summary = (
            f"Ransom note score={note.score}; sha256={note.sha256 or '?'}; "
            f"markers={'; '.join(note.markers)}"
        )
        if report.victim_ids:
            summary += f"; victim_ids={', '.join(report.victim_ids)}"
        if report.name_hints:
            summary += f"; name_hints={', '.join(report.name_hints)}"
        rows.append(
            build_row(
                event_time=_parse_stamp(note.mtime),
                channel="ransomware",
                event_id="ransom_note",
                provider="vindex:ransomware",
                origin="ransomware:note",
                source_file=note.path,
                summary=summary,
            )
        )
    for suffix, info in report.suffixes.items():
        examples = info.get("examples") or []
        summary = (
            f"Encrypted-file suffix {suffix}: {info.get('count', 0)} file(s); "
            f"basis={info.get('basis', '')}"
        )
        rows.append(
            build_row(
                event_time=_parse_stamp(info.get("first_seen")),
                channel="ransomware",
                event_id=suffix,
                provider="vindex:ransomware",
                origin="ransomware:suffix",
                source_file=str(examples[0]) if examples else "",
                summary=summary,
            )
        )
    return rows


def run(
    roots: list[Path],
    out_dir: Path,
    stamp: str,
    custody: EvidenceManifest | None = None,
) -> dict[str, Any]:
    """Analyze directory trees and write the report, IOC CSV and custody entries."""

    def digest(path: Path) -> str | None:
        # Only notes that score as ransom notes are hashed: they are the analysed items.
        value = hash_file(path)
        if custody is not None:
            custody.add_file(path, module="ransomware", digest=value)
        return value

    report = analyze(roots, digest=digest)
    out_dir.mkdir(parents=True, exist_ok=True)
    ioc_path = out_dir / f"scan_{stamp}_ransomware_iocs.csv"
    report_path = out_dir / f"scan_{stamp}_ransomware.json"
    write_iocs(report.iocs, ioc_path)
    payload = {
        "recognized": report.recognized,
        "files_seen": report.files_seen,
        "notes": [note.__dict__ for note in report.notes],
        "encrypted_suffixes": report.suffixes,
        "identifiers": report.identifiers,
        "victim_ids": report.victim_ids,
        "name_hints": report.name_hints,
        "ioc_rows": len(report.iocs),
        "note": "name_hints are repeated words in the note, not attribution.",
    }
    report_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8"
    )
    return {
        "report": report_path,
        "iocs": ioc_path,
        "recognized": report.recognized,
        "notes": len(report.notes),
        "suffixes": len(report.suffixes),
        "result": report,
    }

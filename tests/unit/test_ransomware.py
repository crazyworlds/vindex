"""Tests for ransom-note recognition, suffix detection and IOC/timeline output."""

from __future__ import annotations

import csv
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from vindex.core import ransomware

NOTE_TEXT = """ALL YOUR FILES ARE ENCRYPTED. Decrypt through tor browser:
http://abcdefghijklmnop234567.onion/decrypt
VICTIM ID:
  victim42
Contact: help@mail.example.com
HYFlock decrypt restore wallet bitcoin victim
"""
STAMP = datetime(2026, 12, 18, 10, 0, 0, tzinfo=UTC).timestamp()


def _touch(path: Path, text: str = "x") -> Path:
    path.write_text(text, encoding="utf-8")
    os.utime(path, (STAMP, STAMP))
    return path


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "evidence"
    root.mkdir()
    _touch(root / "README_RESTORE.txt", NOTE_TEXT)
    for name in ("a.doc", "b.doc", "c.doc"):
        _touch(root / f"{name}.locked_a1b2c3d4e5f6")
    for name in ("p.pdf", "q.pdf", "r.pdf"):
        _touch(root / name)
        _touch(root / f"{name}.XYZ12")
    _touch(root / "memo.txt")
    _touch(root / "memo.txt.bak")
    return root


def test_score_note_recognizes_extortion_text_and_ignores_plain_text() -> None:
    score, markers, ids = ransomware.score_note(NOTE_TEXT)
    assert score >= ransomware.NOTE_SCORE
    assert "onion address" in markers
    assert ids["onion"] == ["abcdefghijklmnop234567.onion"]
    assert "help@mail.example.com" in ids["email"]
    plain_score, _, _ = ransomware.score_note("hello world, nothing to see here")
    assert plain_score < ransomware.NOTE_SCORE


def test_analyze_finds_note_suffixes_and_skips_backup_tails(tmp_path: Path) -> None:
    report = ransomware.analyze([_tree(tmp_path)])
    assert report.recognized
    assert len(report.notes) == 1
    assert Path(report.notes[0].path).name == "README_RESTORE.txt"
    assert report.victim_ids == ["victim42"]
    assert ".locked_a1b2c3d4e5f6" in report.suffixes
    assert report.suffixes[".locked_a1b2c3d4e5f6"]["basis"] == "pattern"
    assert ".xyz12" in report.suffixes
    assert report.suffixes[".xyz12"]["basis"] == "sibling"
    assert ".bak" not in report.suffixes


def test_analyze_detects_custom_extension_without_original_siblings(tmp_path: Path) -> None:
    root = tmp_path / "encrypted"
    root.mkdir()
    for name in ("a.pdf", "b.docx", "c.jpg"):
        _touch(root / f"{name}.HYFlock")

    report = ransomware.analyze([root])

    assert report.recognized
    assert ".hyflock" in report.suffixes
    assert report.suffixes[".hyflock"]["count"] == 3
    assert report.suffixes[".hyflock"]["basis"] == "extension"
    finding = next(
        f for f in ransomware.to_findings(report, "evidence") if f.meta.get("suffix") == ".hyflock"
    )
    assert finding.severity == "MEDIUM"


def test_analyze_detects_custom_extension_named_in_note(tmp_path: Path) -> None:
    root = tmp_path / "encrypted"
    root.mkdir()
    _touch(
        root / "README.txt",
        NOTE_TEXT + "\nEncrypted files use the .hyflock extension.\n",
    )
    for name in ("a", "b", "c"):
        _touch(root / f"{name}.hyflock")

    report = ransomware.analyze([root])

    assert ".hyflock" in report.suffixes
    assert report.suffixes[".hyflock"]["basis"] == "note"
    finding = next(
        f for f in ransomware.to_findings(report, "evidence") if f.meta.get("suffix") == ".hyflock"
    )
    assert finding.severity == "HIGH"


def test_numeric_log_rotation_suffixes_are_not_ransomware(tmp_path: Path) -> None:
    root = tmp_path / "logs"
    root.mkdir()
    for base in ("access.log", "error.log", "other_vhosts_access.log"):
        _touch(root / base)
    for number in range(1, 15):
        for base in ("access.log", "error.log", "other_vhosts_access.log"):
            _touch(root / f"{base}.{number}")

    report = ransomware.analyze([root])

    assert report.suffixes == {}
    assert not ransomware.is_encrypted_suffix(root / "access.log.4")
    assert not ransomware.is_encrypted_suffix(root / "error.log.5")


def test_known_compound_extensions_are_not_ransomware_tails(tmp_path: Path) -> None:
    root = tmp_path / "normal"
    root.mkdir()
    for name in ("archive.tar.gz", "app.min.js", "backup.pdf.bak", "data.2026.lock"):
        _touch(root / name)

    report = ransomware.analyze([root])

    assert report.suffixes == {}


def test_analyze_recognizes_ransom_note_with_custom_extension(tmp_path: Path) -> None:
    root = tmp_path / "custom_ext"
    root.mkdir()
    note = _touch(root / "How to Restore My Files.HYFlock", NOTE_TEXT)

    assert ransomware.is_ransom_note_file(note)
    report = ransomware.analyze([root])

    assert [Path(hit.path).name for hit in report.notes] == [note.name]


def test_findings_and_timeline_rows_mark_ransomware_origins(tmp_path: Path) -> None:
    report = ransomware.analyze([_tree(tmp_path)])
    findings = ransomware.to_findings(report, "evidence")
    assert all(f.rule_type == "RANSOMWARE" and f.origin == "ransomware" for f in findings)
    note_finding = next(f for f in findings if "note" in f.tags)
    assert note_finding.severity == "HIGH"
    suffix_finding = next(f for f in findings if f.meta.get("suffix") == ".xyz12")
    # The report has a recognized ransom note, so the suffix is HIGH even
    # though its name was inferred via the sibling heuristic.
    assert suffix_finding.severity == "HIGH"

    rows = ransomware.timeline_rows(report, "evidence")
    origins = {row["origin"] for row in rows}
    assert origins == {"ransomware:note", "ransomware:suffix"}
    note_row = next(row for row in rows if row["origin"] == "ransomware:note")
    assert note_row["datetime"].startswith("2026-12-18T10:00:00")
    assert note_row["event_id"] == "ransom_note"
    assert "victim42" in note_row["summary"]


def test_run_writes_report_iocs_and_custody_entries(tmp_path: Path) -> None:
    from vindex.core.custody import EvidenceManifest

    root = _tree(tmp_path)
    custody = EvidenceManifest()
    outcome = ransomware.run([root], tmp_path / "out", "T1", custody=custody)

    payload = json.loads(Path(outcome["report"]).read_text(encoding="utf-8"))
    assert payload["recognized"] is True
    assert payload["notes"][0]["sha256"]
    rows = list(csv.DictReader(Path(outcome["iocs"]).open(encoding="utf-8")))
    values = {row["value"] for row in rows}
    assert "abcdefghijklmnop234567.onion" in values
    assert ".locked_a1b2c3d4e5f6" in values
    # Only the recognised note is hashed and listed in the manifest.
    assert [Path(entry.path).name for entry in custody.entries] == ["README_RESTORE.txt"]
    assert custody.entries[0].sha256


def test_common_web_asset_extensions_are_not_ransomware(tmp_path: Path) -> None:
    root = tmp_path / "web"
    root.mkdir()
    files = (
        "leaflet-src.js",
        "leaflet-src.js.map",
        "mustache.js.pre",
        "wrappers/dojo/mustache.js.post",
        ".svn/text-base/extract.php.svn-base",
        "web.config",
    )
    for name in files:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        _touch(path)

    report = ransomware.analyze([root])

    assert report.suffixes == {}
    assert not report.recognized
    for suffix in (".map", ".pre", ".post", ".svn-base", ".config"):
        assert not ransomware.is_encrypted_suffix(root / f"x{suffix}")


def test_documentation_readme_with_encryption_vocabulary_is_not_note(
    tmp_path: Path,
) -> None:
    root = tmp_path / "docs"
    root.mkdir()
    readme = _touch(
        root / "README.md",
        "# OneLogin PHP SAML Toolkit\n\n"
        "## Encryption\n\n"
        "If the assertion is encrypted, decrypts it and handles encryptions.\n"
        "## Decryption\n\n"
        "Contact: maintainers@example.com.\n"
        "## Usage\n\n"
        "```php\necho decryptElement();\n```\n",
    )
    score, markers, _ = ransomware.score_note(readme.read_text(encoding="utf-8"))
    assert score < ransomware.NOTE_SCORE
    assert "documentation structure" in markers
    assert not ransomware.is_ransom_note_file(readme)
    report = ransomware.analyze([root])
    assert report.notes == []
    assert not report.recognized

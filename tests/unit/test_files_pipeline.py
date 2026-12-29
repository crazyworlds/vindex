"""Tests for the pipelined files module.

Files are enumerated and read on the event loop (bounded read window) and
hashed/matched in a dedicated, fixed-size thread pool (``scan.max_workers``),
so matching cannot be starved by the default ``asyncio`` pool shared with the
DB/log modules.
"""

from __future__ import annotations

import asyncio
import os
import threading

import pytest

from vindex.config import VindexSettings
from vindex.core.file_scanner import FileScanner
from vindex.exceptions import VindexError


def _settings(tmp_path, workers: int = 3, **files) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "scan": {"modules": ["files"], "max_workers": workers},
            "files": {"paths": [str(tmp_path)], **files},
            "iocs": {"dirs": []},
        }
    )


def _write_files(tmp_path, count: int) -> None:
    for index in range(count):
        (tmp_path / f"f{index}.txt").write_text(f"content {index}", encoding="utf-8")


def test_file_scanner_uses_bounded_worker_pool(tmp_path):
    _write_files(tmp_path, 12)
    scanner = FileScanner(_settings(tmp_path, workers=3), [], None)
    try:
        result = asyncio.run(scanner.scan())
        assert result.rows_scanned == 12
        # The dedicated pool never exceeds scan.max_workers threads.
        assert scanner._pool is not None
        assert scanner._pool._max_workers == 3
    finally:
        scanner.close()


def test_parallel_scan_matches_sequential_results(tmp_path):
    _write_files(tmp_path, 40)

    def scan(workers: int) -> tuple[int, int]:
        scanner = FileScanner(_settings(tmp_path, workers=workers), [], None)
        try:
            result = asyncio.run(scanner.scan())
            return result.rows_scanned, len(result.matches)
        finally:
            scanner.close()

    assert scan(1) == scan(8) == (40, 0)


def test_chunk_callback_receives_results(tmp_path):
    _write_files(tmp_path, 5)
    seen: list[int] = []
    scanner = FileScanner(_settings(tmp_path, workers=2), [], None)

    async def on_chunk(results):
        seen.append(len(results))

    try:
        asyncio.run(scanner.scan(on_chunk=on_chunk))
    finally:
        scanner.close()
    assert sum(seen) == 5


def test_repeated_scans_do_not_leak_threads(tmp_path):
    _write_files(tmp_path, 3)
    before = threading.active_count()
    scanner = FileScanner(_settings(tmp_path, workers=2), [], None)
    try:
        for _ in range(3):
            asyncio.run(scanner.scan())
    finally:
        scanner.close()
    # One dedicated pool is reused across scans; it does not multiply per run.
    assert threading.active_count() <= before + 2


def test_close_is_idempotent(tmp_path):
    scanner = FileScanner(_settings(tmp_path, workers=2), [], None)
    scanner.close()
    scanner.close()


def test_file_scanner_reports_unreadable_subdirectory(tmp_path, monkeypatch):
    _write_files(tmp_path, 2)
    bad = tmp_path / "bad"
    bad.mkdir()
    real_scandir = os.scandir

    def _scandir(path):
        if os.fspath(path) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    scanner = FileScanner(_settings(tmp_path, workers=2), [], None)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert result.rows_scanned == 2
    assert any("Input/output error" in error for error in result.errors)


def test_file_scanner_reports_unexpected_per_file_exception(tmp_path, monkeypatch):
    _write_files(tmp_path, 2)
    scanner = FileScanner(_settings(tmp_path, workers=2), [], None)
    original = scanner._match_file
    failed = {"once": False}

    def _flaky(path, data):
        if not failed["once"]:
            failed["once"] = True
            raise RuntimeError("boom")
        return original(path, data)

    monkeypatch.setattr(scanner, "_match_file", _flaky)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert result.rows_scanned == 2
    assert any("RuntimeError: boom" in error for error in result.errors)


def test_subdirectories_are_enumerated(tmp_path):
    nested = tmp_path / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "deep.txt").write_text("x", encoding="utf-8")
    scanner = FileScanner(_settings(tmp_path, workers=2), [], None)
    try:
        result = asyncio.run(scanner.scan())
        assert result.rows_scanned == 1
        assert result.errors == []
    finally:
        scanner.close()


def test_file_scanner_defers_custody_hashing_to_scan_pipeline(tmp_path, monkeypatch):
    """Auto/custody registration must not pre-hash every input before scanning.

    The scan pipeline computes the SHA-256 from bytes it already reads; files
    skipped by max_file_size are recorded as skipped without being hashed.
    """
    import hashlib
    from pathlib import Path

    from vindex.core import custody as custody_mod
    from vindex.core.custody import EvidenceManifest

    small = tmp_path / "small.txt"
    small.write_text("hello", encoding="utf-8")
    large = tmp_path / "large.tar.gz"
    large.write_bytes(b"x" * 100)

    manifest = EvidenceManifest()
    settings = _settings(tmp_path, workers=2, max_file_size=50)

    def _fail_hash(path):
        raise AssertionError(f"pre-scan hash_file called for {path}")

    monkeypatch.setattr(custody_mod, "hash_file", _fail_hash)
    scanner = FileScanner(settings, [], None, custody=manifest)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()

    assert result.rows_scanned == 2
    entries = {Path(entry.path).name: entry for entry in manifest.entries}
    assert entries["small.txt"].status == "scanned"
    assert entries["small.txt"].sha256 == hashlib.sha256(b"hello").hexdigest()
    assert entries["large.tar.gz"].status == "skipped"
    assert entries["large.tar.gz"].sha256 is None

def test_missing_paths_raises(tmp_path):
    settings = VindexSettings.model_validate(
        {"scan": {"modules": ["files"]}, "files": {"paths": []}, "iocs": {"dirs": []}}
    )
    with pytest.raises(VindexError):
        asyncio.run(FileScanner(settings, [], None).scan())


def test_binary_content_is_not_scanned_for_domain_iocs(tmp_path):
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="u.gy", source="feed")])
    payload = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"u.gy" * 20
    (tmp_path / "photo.jpg").write_bytes(payload)
    scanner = FileScanner(_settings(tmp_path, workers=2), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert result.matches == []


def test_text_files_are_scanned_for_domain_iocs(tmp_path):
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="u.gy", source="feed")])
    (tmp_path / "note.txt").write_text("callback: u.gy", encoding="utf-8")
    scanner = FileScanner(_settings(tmp_path, workers=2), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert len(result.matches) == 1
    assert result.matches[0].rule_type == "IOC"


class _Hit:
    rule = "CRC32_poly_Constant"
    namespace = "crypto"
    tags: list[str] = []
    strings: list[object] = []


class _Rule:
    """Minimal stand-in for a compiled YARA set from rules/external/yara/crypto."""

    def match(self, data, externals=None, fast=False, timeout=0):
        return [_Hit()]

    def source_for(self, hit):
        return "rules/external/yara/crypto/crypto_signatures.yar"

    def rule_id_for(self, hit):
        return "yara:rules/external/yara/crypto/crypto_signatures.yar"


def test_executable_only_yara_families_skip_non_executables(tmp_path):
    from pathlib import Path

    scanner = FileScanner(_settings(tmp_path, workers=1), [_Rule()], None)
    try:
        jpeg = Path("photo.jpg")
        assert scanner._match_yara(jpeg, b"\xff\xd8\xff\xe0" + b"\x00" * 64, "h") == []
        binary = Path("payload.bin")
        assert len(scanner._match_yara(binary, b"\x7fELF" + b"\x00" * 64, "h")) == 1
    finally:
        scanner.close()


def test_executables_are_scanned_for_content_iocs(tmp_path):
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="evil-c2.com", source="feed")])
    payload = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"http://evil-c2.com/gate" + b"\x00" * 16
    (tmp_path / "sample.elf").write_bytes(payload)
    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert len(result.matches) == 1
    assert result.matches[0].rule_name == "evil-c2.com"


def test_hash_ioc_matches_binary_files(tmp_path):
    import hashlib

    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    payload = b"\xff\xd8\xff\xe0binary-photo-bytes"
    digest = hashlib.sha256(payload).hexdigest()
    matcher = IOCMatcher([IOCEntry(type=IOCType.HASH_SHA256, value=digest, source="feed")])
    (tmp_path / "photo.jpg").write_bytes(payload)
    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert len(result.matches) == 1
    assert result.matches[0].rule_type == "IOC"


class _WarpHit(_Hit):
    rule = "WarpStrings"


class _WarpRule(_Rule):
    """Warp strings arrive through an ``include``, so the source is the bundle."""

    def match(self, data, externals=None, fast=False, timeout=0):
        return [_WarpHit()]

    def source_for(self, hit):
        return "rules/external/extra/yara/citizenlab-yara/malware-families/malware-families.yara"


def test_include_bundled_noise_rule_is_gated_by_name(tmp_path):
    from pathlib import Path

    scanner = FileScanner(_settings(tmp_path, workers=1), [_WarpRule()], None)
    try:
        jpeg = Path("photo.jpg")
        assert scanner._match_yara(jpeg, b"\xff\xd8\xff\xe0" + b"\x00" * 64, "h") == []
        assert len(scanner._match_yara(Path("x.exe"), b"MZ" + b"\x00" * 64, "h")) == 1
    finally:
        scanner.close()


class _PythonHit(_Hit):
    rule = "PoetRat_Python"


class _PythonRule(_Rule):
    """YARA rule that only makes sense on Python source files."""

    def match(self, data, externals=None, fast=False, timeout=0):
        return [_PythonHit()]

    def source_for(self, hit):
        return "rules/external/yara/malware/poetrat.yara"


class _HeaderEvasionHit(_Hit):
    rule = "header_evasion"


class _HeaderEvasionRule(_Rule):
    """YARA rule that only makes sense on PDF files."""

    def match(self, data, externals=None, fast=False, timeout=0):
        return [_HeaderEvasionHit()]

    def source_for(self, hit):
        return "rules/external/yara/document/header_evasion.yara"


def test_yara_extension_gate_suppresses_wrong_extension(tmp_path):
    """PoetRat_Python must not flag .js; header_evasion must not flag .ai."""
    from pathlib import Path

    scanner = FileScanner(
        _settings(tmp_path, workers=1), [_PythonRule(), _HeaderEvasionRule()], None
    )
    try:
        # PoetRat_Python on a JS library is a false positive.
        assert scanner._match_yara(Path("lib.js"), b"var x = 1;", "h") == []
        # ...but on a .py file it is kept.
        assert len(scanner._match_yara(Path("module.py"), b"import os", "h")) == 1

        # header_evasion on an Adobe Illustrator file is a false positive.
        assert scanner._match_yara(Path("logo.ai"), b"%PDF-1.4 fake", "h") == []
        # ...but on a real PDF it is kept.
        assert len(scanner._match_yara(Path("doc.pdf"), b"%PDF-1.4 real", "h")) == 1
    finally:
        scanner.close()


def test_ioc_matches_on_vendor_files_are_suppressed(tmp_path):
    """Domain/CIDR IOC matches under vendor/ are incidental, not real hits."""

    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="dyndns.info", source="feed")])

    # Vendor path: the domain string inside Composer metadata is a false positive.
    vendor = tmp_path / "libraries" / "vendor" / "composer" / "installed.php"
    vendor.parent.mkdir(parents=True)
    vendor.write_text('"dyndns.info"', encoding="utf-8")

    # Non-vendor path: the same domain string is a real indicator.
    custom = tmp_path / "custom" / "config.php"
    custom.parent.mkdir(parents=True)
    custom.write_text('"dyndns.info"', encoding="utf-8")

    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()

    vendor_matches = [m for m in result.matches if str(vendor) in str(m.meta.get("file"))]
    custom_matches = [m for m in result.matches if str(custom) in str(m.meta.get("file"))]
    assert vendor_matches == []
    assert len(custom_matches) == 1
    assert custom_matches[0].rule_type == "IOC"


def test_is_vendor_file_recognizes_dependency_dirs():
    from pathlib import Path

    from vindex.core.file_scanner import _is_vendor_file

    assert _is_vendor_file(Path("/var/www/html/libraries/vendor/composer/installed.php"))
    assert _is_vendor_file(Path("/var/www/html/vendor/symfony/foo.php"))
    assert _is_vendor_file(Path("/var/www/html/plugins/x/vendors/lib/file.js"))
    assert _is_vendor_file(Path("/var/www/html/node_modules/pkg/index.js"))
    assert not _is_vendor_file(Path("/var/www/html/custom/config.php"))
    assert not _is_vendor_file(Path("/var/www/html/app-content/plugins/foo.php"))


def test_is_log_file_recognizes_log_files():
    from pathlib import Path

    from vindex.core.file_scanner import _is_log_file

    assert _is_log_file(Path("/var/log/httpd/access_log"))
    assert _is_log_file(Path("/var/log/httpd/ssl_request_log-20260614"))
    assert _is_log_file(Path("/var/log/nginx/error.log"))
    assert _is_log_file(Path("/var/log/app.log"))
    assert _is_log_file(Path("/var/log/syslog"))
    assert _is_log_file(Path("/evidence/apache2_log/access.log-20261216-00"))
    assert _is_log_file(Path("/evidence/apache2_log/error.log-20261216-00"))
    assert _is_log_file(Path("/evidence/apache2_log/access.log.4"))
    assert _is_log_file(Path("/evidence/apache2_log/other_vhosts_access.log.5"))
    assert _is_log_file(Path("/evidence/apache2_log/error.log.3_old"))
    assert not _is_log_file(Path("/var/www/html/index.php"))
    assert not _is_log_file(Path("/var/www/html/app/config.php"))
    assert not _is_log_file(Path("/var/www/html/error.log.php"))
    assert not _is_log_file(Path("/tmp/data.bin"))


def test_yara_gated_families_are_skipped_on_log_files(tmp_path):
    """YARA rules from gated families (capabilities/malware) must not fire on
    log files (false positives such as ``$f2`` in capabilities.yar on
    ``ssl_request_log``), while other YARA rules still run."""

    class _Hit:
        tags: list[str] = []
        strings: list[object] = []

    class _GatedRule:
        """Simulates a rule under rules/external/yara/capabilities/capabilities.yar."""

        def __init__(self, name: str):
            self.rule_name = name

        def match(self, data, externals=None, fast=False, timeout=0):
            hit = _Hit()
            hit.rule = self.rule_name
            return [hit]

        def source_for(self, hit):
            return "rules/external/yara/capabilities/capabilities.yar"

        def rule_id_for(self, hit):
            return "yara:rules/external/yara/capabilities/capabilities.yar"

    class _NonGatedRule:
        """Simulates a YARA rule that is NOT in a gated family (e.g. webshell)."""

        def __init__(self, name: str):
            self.rule_name = name

        def match(self, data, externals=None, fast=False, timeout=0):
            hit = _Hit()
            hit.rule = self.rule_name
            return [hit]

        def source_for(self, hit):
            return "rules/external/yara/webshells/webshell.yar"

        def rule_id_for(self, hit):
            return "yara:rules/external/yara/webshells/webshell.yar"

    from pathlib import Path

    scanner = FileScanner(
        _settings(tmp_path, workers=1),
        [_GatedRule("GenericCapability"), _NonGatedRule("WebShellDetector")],
        None,
    )
    try:
        log = Path("/path/to/target/log/httpd/ssl_request_log-20260614")
        data = b"GET /index.html HTTP/1.1" * 10
        # Gated family: skipped on log files.
        gated = scanner._match_yara(log, data, "h")
        assert all(m.rule_name != "GenericCapability" for m in gated)
        # Non-gated family: still runs on log files.
        assert any(m.rule_name == "WebShellDetector" for m in gated)
        # A plain .log file is treated the same way.
        gated2 = scanner._match_yara(Path("/var/log/app.log"), data, "h")
        assert all(m.rule_name != "GenericCapability" for m in gated2)
        assert any(m.rule_name == "WebShellDetector" for m in gated2)
        # Rotated daily logs inside an evidence directory not named ``log``.
        for log_path in (
            Path("/evidence/apache2_log/access.log-20261216-00"),
            Path("/evidence/apache2_log/error.log.4"),
            Path("/evidence/apache2_log/error.log.3_old"),
        ):
            gated3 = scanner._match_yara(log_path, data, "h")
            assert all(m.rule_name != "GenericCapability" for m in gated3)
            assert any(m.rule_name == "WebShellDetector" for m in gated3)
        # But a non-log text file is scanned by both rules.
        both = scanner._match_yara(Path("readme.txt"), data, "h")
        assert {m.rule_name for m in both} == {"GenericCapability", "WebShellDetector"}
    finally:
        scanner.close()


def test_domain_ioc_skipped_on_ddns_blocklist_files(tmp_path):
    """Domain indicators in .ini language packs and AdminTools blocklists are
    blocklist entries, not live C2 references."""
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="dyndns.info", source="feed")])

    ini = tmp_path / "language" / "en-GB.com_admintools.ini"
    ini.parent.mkdir(parents=True)
    ini.write_text('BLOCK="dyndns.info"', encoding="utf-8")

    admintools = tmp_path / "components" / "com_admintools" / "util" / "filter.php"
    admintools.parent.mkdir(parents=True)
    admintools.write_text("$blocked = ['dyndns.info'];", encoding="utf-8")

    custom = tmp_path / "custom.php"
    custom.write_text('$c2 = "dyndns.info";', encoding="utf-8")

    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()

    matched = {str(m.meta.get("file")) for m in result.matches}
    assert str(ini) not in matched
    assert str(admintools) not in matched
    assert str(custom) in matched


def test_domain_ioc_skipped_on_generic_blocklist_files(tmp_path):
    """Blocklist/denylist files in custom frameworks list domains to block."""
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="dyndns.info", source="feed")])

    blocklist = tmp_path / "security" / "blocklist.txt"
    blocklist.parent.mkdir(parents=True)
    blocklist.write_text("dyndns.info\n", encoding="utf-8")

    denylist = tmp_path / "config" / "domain_denylist.php"
    denylist.parent.mkdir(parents=True)
    denylist.write_text("<?php return ['dyndns.info'];", encoding="utf-8")

    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()

    matched = {str(m.meta.get("file")) for m in result.matches}
    assert str(blocklist) not in matched
    assert str(denylist) not in matched


def test_file_scanner_reuses_cached_scan_result(tmp_path):
    import hashlib

    from vindex.output.sqlite_db import SQLiteOutputDB

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / "sample.txt"
    target.write_text("content", encoding="utf-8")
    digest = hashlib.sha256(b"content").hexdigest()
    db = SQLiteOutputDB(tmp_path / "out.sqlite")
    try:
        db.create_scan(
            "s1", str(target_dir), "files", engine_version="v1", rules_version="r1"
        )
        db.record_file_scan(
            "s1", str(target), digest, "v1", "r1", findings_count=1
        )
        db.insert_findings(
            "s1",
            [
                {
                    "rule_id": "ioc:domain",
                    "rule_type": "IOC",
                    "rule_name": "ioc_match",
                    "severity": "HIGH",
                    "tags": ["ioc"],
                    "meta": {"file": str(target)},
                    "matched_data": {"value": "evil.com"},
                    "row_pk": digest,
                    "table_name": str(target),
                    "origin": "files",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                }
            ],
        )
        db.finalize_scan("s1", status="completed")

        db.create_scan(
            "s2", str(target_dir), "files", engine_version="v1", rules_version="r1"
        )
        scanner = FileScanner(
            _settings(target_dir, workers=1),
            [],
            None,
            cache_db=db,
            scan_id="s2",
            engine_version="v1",
            rules_version="r1",
        )

        def _fail_match_file(*_args, **_kwargs):  # pragma: no cover - must not run
            raise AssertionError("_match_file must not run on a cache hit")

        scanner._match_file = _fail_match_file
        try:
            result = asyncio.run(scanner.scan())
            assert scanner.stats["cache_hits"] == 1
        finally:
            scanner.close()

        assert len(result.matches) == 1
        match = result.matches[0]
        assert match.rule_name == "ioc_match"
        assert match.meta.get("reused_from_scan") == "s1"
        rows = db.get_file_scans_by_scan("s2")
        assert len(rows) == 1
        assert rows[0]["reused_from_scan"] == "s1"
        assert rows[0]["findings_count"] == 1
    finally:
        db.close()


def test_file_scanner_cache_miss_records_scan(tmp_path):
    import hashlib

    from vindex.output.sqlite_db import SQLiteOutputDB

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / "sample.txt"
    target.write_text("content", encoding="utf-8")
    digest = hashlib.sha256(b"content").hexdigest()
    db = SQLiteOutputDB(tmp_path / "out.sqlite")
    try:
        db.create_scan(
            "s1", str(target_dir), "files", engine_version="v1", rules_version="r1"
        )
        scanner = FileScanner(
            _settings(target_dir, workers=1),
            [],
            None,
            cache_db=db,
            scan_id="s1",
            engine_version="v1",
            rules_version="r1",
        )
        try:
            result = asyncio.run(scanner.scan())
            assert scanner.stats["cache_misses"] == 1
        finally:
            scanner.close()

        assert result.rows_scanned == 1
        rows = db.get_file_scans_by_scan("s1")
        assert len(rows) == 1
        assert rows[0]["path"] == str(target)
        assert rows[0]["sha256"] == digest
        assert rows[0]["reused_from_scan"] is None
    finally:
        db.close()


class _SpyEyeHit(_Hit):
    rule = "spyeye_plugins"


class _SpyEyeRule(_Rule):
    def match(self, data, externals=None, fast=False, timeout=0):
        return [_SpyEyeHit()]

    def source_for(self, hit):
        return "rules/external/yara/malware/MALW_Miscelanea.yar"


def test_generic_binary_plugin_rule_skips_javascript(tmp_path):
    from pathlib import Path

    scanner = FileScanner(_settings(tmp_path, workers=1), [_SpyEyeRule()], None)
    try:
        assert scanner._match_yara(Path("admin.js"), b"var cfg='config.dat';", "h") == []
        assert len(scanner._match_yara(Path("plugin.dll"), b"MZ" + b"\0" * 64, "h")) == 1
    finally:
        scanner.close()


class _OleTemplateHit(_Hit):
    rule = "DITEKSHEN_INDICATOR_OLE_Remotetemplate"


class _OleTemplateRule(_Rule):
    def match(self, data, externals=None, fast=False, timeout=0):
        if (
            b"relationships/oleObject" in data
            and b"TargetMode=\"External" in data
        ):
            return [_OleTemplateHit()]
        return []

    def source_for(self, hit):
        return "rules/extra/yara/yara-forge/core/yara-rules-core.yar"


def test_zip_ooxml_members_are_scanned_by_yara(tmp_path):
    import zipfile

    archive = tmp_path / "presentation.pptx"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
        handle.writestr(
            "ppt/charts/_rels/chart1.xml.rels",
            '<Relationships><Relationship Type="http://schemas.openxmlformats.org/'
            'officeDocument/2006/relationships/oleObject" '
            'Target="file:///\\\\srv-share\\dati.xlsx" TargetMode="External"/>'
            "</Relationships>",
        )
    scanner = FileScanner(_settings(tmp_path, workers=1), [_OleTemplateRule()], None)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert len(result.matches) == 1
    match = result.matches[0]
    assert match.rule_name == "DITEKSHEN_INDICATOR_OLE_Remotetemplate"
    assert match.meta["archive_member"] == "ppt/charts/_rels/chart1.xml.rels"
    assert match.meta["file"] == str(archive)


def test_zip_members_are_scanned_for_content_iocs(tmp_path):
    import zipfile

    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
        handle.writestr("config/settings.txt", "callback=http://evil-c2.example/gate")
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.DOMAIN, value="evil-c2.example", source="feed")]
    )
    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert len(result.matches) == 1
    assert result.matches[0].rule_name == "evil-c2.example"
    assert result.matches[0].meta["archive_member"] == "config/settings.txt"
    assert result.matches[0].meta["file"] == str(archive)


def test_nested_archive_members_are_scanned_with_paths_and_depth_bounded(
    tmp_path, monkeypatch
):
    import io
    import zipfile

    import vindex.core.file_scanner as fs

    inner_bytes = io.BytesIO()
    with zipfile.ZipFile(inner_bytes, "w", zipfile.ZIP_DEFLATED) as inner:
        inner.writestr(
            "ppt/charts/_rels/chart1.xml.rels",
            "relationships/oleObject Target=\"file:///x\" TargetMode=\"External",
        )
    outer = tmp_path / "nested.pptx"
    with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as handle:
        handle.writestr("inner.zip", inner_bytes.getvalue())

    scanner = FileScanner(_settings(tmp_path, workers=1), [_OleTemplateRule()], None)
    try:
        result = asyncio.run(scanner.scan())
        assert len(result.matches) == 1
        assert (
            result.matches[0].meta["archive_member"]
            == "inner.zip!/ppt/charts/_rels/chart1.xml.rels"
        )
    finally:
        scanner.close()

    monkeypatch.setattr(fs, "_ARCHIVE_MAX_DEPTH", 1)
    scanner = FileScanner(_settings(tmp_path, workers=1), [_OleTemplateRule()], None)
    try:
        result = asyncio.run(scanner.scan())
        assert result.matches == []
    finally:
        scanner.close()


def test_archive_member_size_is_bounded_and_malformed_zip_is_safe(
    tmp_path, monkeypatch
):
    import zipfile

    import vindex.core.file_scanner as fs

    archive = tmp_path / "large-member.pptx"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
        handle.writestr(
            "ppt/charts/_rels/chart1.xml.rels",
            "relationships/oleObject Target=\"file:///x\" TargetMode=\"External",
        )
    monkeypatch.setattr(fs, "_ARCHIVE_MAX_MEMBER_BYTES", 16)
    broken = tmp_path / "broken.pptx"
    broken.write_bytes(b"PK\x03\x04not-a-real-zip")

    scanner = FileScanner(_settings(tmp_path, workers=1), [_OleTemplateRule()], None)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert result.matches == []
    assert result.errors == []


def test_textual_ioc_in_php_comment_is_suppressed_but_code_string_is_kept(tmp_path):
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="mine.nu", source="feed")])
    comment = tmp_path / "comment.php"
    comment.write_text(
        "<?php\n// Original code by Mort (http://mort.mine.nu:8080).\n",
        encoding="utf-8",
    )
    code = tmp_path / "config.php"
    code.write_text(
        '<?php\n$u = "http://mort.mine.nu:8080";\n', encoding="utf-8"
    )
    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    matched = {str(m.meta.get("file")) for m in result.matches}
    assert str(comment) not in matched
    assert str(code) in matched


def test_textual_iocs_suppressed_in_svg_and_documentation(tmp_path):
    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher(
        [
            IOCEntry(type=IOCType.CIDR, value="1.19.0.0/16", source="feed"),
            IOCEntry(type=IOCType.DOMAIN, value="docs-c2.example", source="feed"),
        ]
    )
    svg = tmp_path / "flag.svg"
    svg.write_text(
        '<svg><path d="M0 0 L 1.19.21.31 -1.18 3.32 Z"/></svg>', encoding="utf-8"
    )
    docs = tmp_path / "docs" / "reference.txt"
    docs.parent.mkdir()
    docs.write_text("Example: docs-c2.example\n", encoding="utf-8")
    scanner = FileScanner(_settings(tmp_path, workers=1), [], matcher)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    assert result.matches == []


class _FunctionThroughObjectHit(_Hit):
    rule = "function_through_object"


class _FunctionThroughObjectRule(_Rule):
    def match(self, data, externals=None, fast=False, timeout=0):
        return [_FunctionThroughObjectHit()]

    def source_for(self, hit):
        return "rules/external/yara/malware/MALW_Magento_suspicious.yar"


def test_generic_bracket_obfuscation_rule_skips_javascript(tmp_path):
    from pathlib import Path

    scanner = FileScanner(
        _settings(tmp_path, workers=1), [_FunctionThroughObjectRule()], None
    )
    try:
        assert (
            scanner._match_yara(
                Path("jquery-form.js"), b"return window['eval']('(' + s + ')');", "h"
            )
            == []
        )
        assert (
            len(scanner._match_yara(Path("template.php"), b"<?php $o['eval'];", "h"))
            == 1
        )
    finally:
        scanner.close()


def test_yara_match_includes_context_snippet_around_string(tmp_path):
    from vindex.rules.yara_engine import YaraEngine

    rule_file = tmp_path / "rule.yar"
    rule_file.write_text(
        "rule context_probe { strings: $ = \"['eval']\" condition: any of them }",
        encoding="utf-8",
    )
    target = tmp_path / "library.js"
    target.write_text(
        "var x = 1;\nreturn window['eval']('(' + s + ')');\n",
        encoding="utf-8",
    )
    compiled = YaraEngine().compile(rule_file)
    scanner = FileScanner(_settings(tmp_path, workers=1), [compiled], None)
    try:
        result = asyncio.run(scanner.scan())
    finally:
        scanner.close()
    match = next(
        m
        for m in result.matches
        if m.rule_name == "context_probe"
        and m.meta.get("file") == str(target)
    )
    contexts = match.meta["string_context"]
    assert contexts
    assert contexts[0]["id"] == "$"
    assert contexts[0]["match"] == "['eval']"
    assert "window['eval']" in contexts[0]["context"]
    assert contexts[0]["offset"] > 0
    assert match.matched_data["string_context"] == contexts

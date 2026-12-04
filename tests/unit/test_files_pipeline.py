"""Tests for the pipelined files module.

Files are enumerated and read on the event loop (bounded read window) and
hashed/matched in a dedicated, fixed-size thread pool (``scan.max_workers``),
so matching cannot be starved by the default ``asyncio`` pool shared with the
DB/log modules.
"""

from __future__ import annotations

import asyncio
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
    from pathlib import Path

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
    assert _is_vendor_file(Path("/var/www/html/node_modules/pkg/index.js"))
    assert not _is_vendor_file(Path("/var/www/html/custom/config.php"))
    assert not _is_vendor_file(Path("/var/www/html/wp-content/plugins/foo.php"))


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

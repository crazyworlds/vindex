"""Log scanner: rule selection, field gating and log-source filtering."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from vindex.config import VindexSettings
from vindex.core.log_scanner import LogScanner, _logsource_applies
from vindex.core.logparse import parse_line
from vindex.rules.sigma_engine import SigmaEngine


def _settings(tmp_path: Path, log_file: Path) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "scan": {"modules": ["logs"], "max_workers": 1, "use_processes": False},
            "logs": {"paths": [str(log_file)], "format": "auto"},
            "rules": {
                "yara_dirs": [],
                "sigma_dirs": [],
                "python_dirs": [],
                "dsl_dirs": [],
            },
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "output": {"handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]},
        }
    )


def _scan(tmp_path: Path, line: str, rule: dict) -> list:
    log_file = tmp_path / "app.log"
    log_file.write_text(line + "\n", encoding="utf-8")
    engine = SigmaEngine(mode="memory")
    compiled = engine.compile(rule)
    scanner = LogScanner(_settings(tmp_path, log_file), engine, [compiled], None)
    return asyncio.run(scanner.scan())[0].matches


def test_field_rule_is_skipped_when_field_is_absent(tmp_path):
    rule = {
        "title": "windows image",
        "detection": {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"},
    }
    assert _scan(tmp_path, "GET /index.php HTTP/1.1", rule) == []


def test_web_keyword_rule_matches_raw_web_log(tmp_path):
    rule = {
        "title": "web keyword",
        "logsource": {"product": "web", "service": "access-log"},
        "detection": {"keywords": ["evil"], "condition": "keywords"},
    }
    matches = _scan(tmp_path, "GET /evil.php HTTP/1.1", rule)
    assert [m.rule_name for m in matches] == ["web keyword"]


def test_windows_keyword_rule_is_not_applied_to_web_log(tmp_path):
    rule = {
        "title": "windows keyword",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"keywords": ["evil"], "condition": "keywords"},
    }
    assert _scan(tmp_path, "GET /evil.php HTTP/1.1", rule) == []


def test_log_scanner_reports_unreadable_subdirectory(tmp_path, monkeypatch):
    (tmp_path / "app.log").write_text(
        '1.2.3.4 - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n',
        encoding="utf-8",
    )
    bad = tmp_path / "bad"
    bad.mkdir()
    real_scandir = os.scandir

    def _scandir(path):
        if os.fspath(path) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    scanner = LogScanner(
        _settings(tmp_path, tmp_path), SigmaEngine(mode="memory"), [], None
    )
    result = asyncio.run(scanner.scan())[0]
    assert result.files_scanned == 1
    assert any("Input/output error" in error for error in result.errors)


def test_log_scanner_reports_unexpected_per_file_exception(tmp_path, monkeypatch):
    log_file = tmp_path / "app.log"
    log_file.write_text("plain line\n", encoding="utf-8")
    scanner = LogScanner(
        _settings(tmp_path, log_file), SigmaEngine(mode="memory"), [], None
    )

    def _boom(path):
        raise RuntimeError("boom")

    monkeypatch.setattr(scanner, "_scan_file", _boom)
    result = asyncio.run(scanner.scan())[0]
    assert any("RuntimeError: boom" in error for error in result.errors)


def test_zeek_log_fields_are_parsed(tmp_path):
    log_file = tmp_path / "dns.log"
    log_file.write_text(
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tdns\n"
        "#open\t2026-12-19-10-00-00\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\trcode_name\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tstring\n"
        "1700000000.123\tC1\t10.0.0.1\t54321\t10.0.0.2\t53\tUDP\texample.com\tA\tNOERROR\n",
        encoding="utf-8",
    )
    rule = {
        "title": "zeek dns query",
        "logsource": {"category": "dns"},
        "detection": {"selection": {"query": "example.com"}, "condition": "selection"},
    }
    engine = SigmaEngine(mode="memory")
    compiled = engine.compile(rule)
    scanner = LogScanner(_settings(tmp_path, log_file), engine, [compiled], None)
    matches = asyncio.run(scanner.scan())[0].matches
    assert [m.rule_name for m in matches] == ["zeek dns query"]


def test_logsource_matches_web_formats_and_syslog():
    web = {"product": "web", "service": "access-log"}
    assert _logsource_applies(web, "apache")
    assert _logsource_applies(web, "raw")

    linux = {"product": "linux"}
    assert _logsource_applies(linux, "syslog")
    assert not _logsource_applies(linux, "apache")

    windows = {"category": "process_creation", "product": "windows"}
    assert not _logsource_applies(windows, "syslog")

    # Cisco CLI/AAA rules must not run on firewall traffic logs.
    assert not _logsource_applies({"product": "cisco", "service": "aaa"}, "firewall")
    assert _logsource_applies({"product": "cisco", "service": "firewall"}, "firewall")
    assert _logsource_applies({"product": "fortinet", "category": "firewall"}, "firewall")


def test_vhost_prefixed_access_log_is_parsed():
    line = (
        'example.com 192.168.1.56 - - [14/Jun/2026:03:10:02 +0200] '
        '"GET /shops/1 HTTP/1.1" 200 210 "-" "Mozilla/5.0"'
    )
    fields, fmt = parse_line(line, "auto")
    assert fmt == "apache"
    assert fields["vhost"] == "example.com"
    assert fields["remote_addr"] == "192.168.1.56"
    assert fields["path"] == "/shops/1"
    assert fields["status"] == 200


def test_matches_carry_parsed_log_context(tmp_path):
    rule = {
        "title": "scanner",
        "logsource": {"product": "web", "service": "access-log"},
        "detection": {"keywords": ["scanner"], "condition": "keywords"},
    }
    line = (
        '10.1.2.3 - - [14/Jun/2026:03:10:02 +0200] '
        '"GET /shops/1?scanner=1 HTTP/1.1" 200 210 "-" "Mozilla/5.0"'
    )
    matches = _scan(tmp_path, line, rule)
    assert len(matches) == 1
    meta = matches[0].meta
    assert meta["remote_addr"] == "10.1.2.3"
    assert meta["path"] == "/shops/1?scanner=1"
    assert meta["method"] == "GET"
    assert meta["status"] == 200
    assert meta["user_agent"] == "Mozilla/5.0"


def _scan_lines(tmp_path: Path, lines: list[str], rule: dict, **log_opts) -> list:
    log_file = tmp_path / "app.log"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    engine = SigmaEngine(mode="memory")
    compiled = engine.compile(rule)
    payload = {
        "scan": {"modules": ["logs"], "max_workers": 1, "use_processes": False},
        "logs": {"paths": [str(log_file)], "format": "auto", **log_opts},
        "rules": {"yara_dirs": [], "sigma_dirs": [], "python_dirs": [], "dsl_dirs": []},
        "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
        "output": {"handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]},
    }
    scanner = LogScanner(VindexSettings.model_validate(payload), engine, [compiled], None)
    return asyncio.run(scanner.scan())[0].matches


_WEB_RULE = {
    "title": "screenconnect probe",
    "logsource": {"product": "web", "service": "access-log"},
    "detection": {"keywords": ["SetupWizard.aspx"], "condition": "keywords"},
}


def _line(status: int, path: str, client: str = "192.168.1.56") -> str:
    return (
        f'{client} - - [04/Jun/2026:13:27:10 +0200] '
        f'"GET {path} HTTP/1.1" {status} 225 "-" "Mozilla/5.0"'
    )


def test_few_404_are_dropped(tmp_path):
    lines = [_line(404, "/SetupWizard.aspx/aaa"), _line(404, "/SetupWizard.aspx/bbb")]
    assert _scan_lines(tmp_path, lines, _WEB_RULE) == []


def test_many_404_aggregate_into_one_finding(tmp_path):
    lines = [_line(404, f"/SetupWizard.aspx/p{i}") for i in range(5)]
    matches = _scan_lines(tmp_path, lines, _WEB_RULE)
    assert len(matches) == 1
    match = matches[0]
    assert match.meta["aggregated"] is True
    assert match.meta["occurrences"] == 5
    assert match.meta["http_status"] == 404
    assert "repeated 404 probes" in match.rule_name


def test_404_below_threshold_is_kept_when_filter_disabled(tmp_path):
    lines = [_line(404, "/SetupWizard.aspx/aaa")]
    matches = _scan_lines(tmp_path, lines, _WEB_RULE, http_filter=False)
    assert len(matches) == 1
    assert not matches[0].meta.get("aggregated")


def test_http_500_is_never_dropped(tmp_path):
    lines = [_line(500, "/SetupWizard.aspx/aaa")]
    matches = _scan_lines(tmp_path, lines, _WEB_RULE)
    assert len(matches) == 1
    assert matches[0].meta["status"] == 500


def test_http_200_is_kept(tmp_path):
    lines = [_line(200, "/SetupWizard.aspx/aaa")]
    matches = _scan_lines(tmp_path, lines, _WEB_RULE)
    assert len(matches) == 1


def test_http_403_many_aggregate_into_one_finding(tmp_path):
    lines = [_line(403, f"/SetupWizard.aspx/p{i}") for i in range(5)]
    matches = _scan_lines(tmp_path, lines, _WEB_RULE)
    assert len(matches) == 1
    match = matches[0]
    assert match.meta["aggregated"] is True
    assert match.meta["occurrences"] == 5
    assert match.meta["http_status"] == 403
    assert "repeated 403 probes" in match.rule_name


def test_failed_statuses_configurable(tmp_path):
    # Restrict the filter to 404 only: 403 is now kept unchanged.
    lines = [_line(403, "/SetupWizard.aspx/a"), _line(403, "/SetupWizard.aspx/b")]
    matches = _scan_lines(
        tmp_path, lines, _WEB_RULE, http_failed_statuses=[404]
    )
    assert len(matches) == 2
    assert all(not m.meta.get("aggregated") for m in matches)


def test_negation_zeek_rule_does_not_match_dmesg(tmp_path):
    rule = {
        "title": "public rdp",
        "logsource": {"product": "zeek", "service": "rdp"},
        "detection": {
            "selection": {"id.orig_h|cidr": ["10.0.0.0/8"]},
            "condition": "not selection",
        },
    }
    line = "[    0.145167] ACPI: Added _OSI(3.0 _SCP Extensions)"
    assert _scan(tmp_path, line, rule) == []


def test_field_gated_proxy_rule_does_not_match_apache_ua(tmp_path):
    rule = {
        "title": "exploit framework ua",
        "logsource": {"category": "proxy"},
        "detection": {
            "selection": {
                "c-useragent|contains": "Googlebot/2.1",
            },
            "condition": "selection",
        },
    }
    line = (
        '192.168.1.57 - - [24/May/2026:07:03:51 +0200] '
        '"GET / HTTP/1.1" 200 12 "-" '
        '"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"'
    )
    assert _scan(tmp_path, line, rule) == []


def test_field_gated_zeek_rule_does_not_match_apache(tmp_path):
    rule = {
        "title": "omigod",
        "logsource": {"product": "zeek", "service": "http"},
        "detection": {
            "selection": {"status": 200, "uri": "/wsman", "method": "POST"},
            "condition": "selection",
        },
    }
    line = '192.168.1.51 - - [26/May/2026:14:20:07 +0200] "POST /wsman HTTP/1.1" 200 96866'
    assert _scan(tmp_path, line, rule) == []


def test_field_gated_json_rule_keeps_unknown_logsource(tmp_path):
    rule = {
        "title": "azure axios",
        "logsource": {"product": "azure", "service": "signinlogs"},
        "detection": {
            "selection": {"userAgent|contains": "axios"},
            "condition": "selection",
        },
    }
    line = '{"userAgent": "axios/1.15.0", "status": "success"}'
    log_file = tmp_path / "app.log"
    log_file.write_text(line + "\n", encoding="utf-8")
    engine = SigmaEngine(mode="memory")
    compiled = engine.compile(rule)
    scanner = LogScanner(_settings(tmp_path, log_file), engine, [compiled], None)
    matches = asyncio.run(scanner.scan())[0].matches
    assert [m.rule_name for m in matches] == ["azure axios"]


def test_chunked_log_scan_matches_single_scan_and_preserves_line_numbers(tmp_path, monkeypatch):
    import vindex.core.log_scanner as ls

    monkeypatch.setattr(ls, "_LOG_CHUNK_MIN_BYTES", 128)
    monkeypatch.setattr(ls, "_LOG_MIN_CHUNK_BYTES", 64)

    rule = {
        "title": "suspicious cmd",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"message|contains": "evil_payload"},
            "condition": "selection",
        },
    }
    lines = [
        f"Dec 19 10:23:{i % 60:02d} host app[1]: normal line {i}"
        for i in range(40)
    ]
    lines[3] = "Dec 19 10:23:03 host app[1]: evil_payload alpha"
    lines[35] = "Dec 19 10:23:35 host app[1]: evil_payload omega"
    log_file = tmp_path / "big.log"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    engine = SigmaEngine(mode="memory")
    compiled = engine.compile(rule)
    settings = _settings(tmp_path, log_file)
    scanner = LogScanner(settings, engine, [compiled], None)

    bounds = scanner._chunk_boundaries(log_file, log_file.stat().st_size, 4)
    assert len(bounds) > 2

    whole_matches, whole_count, whole_err = scanner._scan_file(log_file)
    assert whole_err is None
    assert whole_count == 40

    chunked_matches = []
    offset = 0
    for start, end in zip(bounds, bounds[1:], strict=False):
        found, count, err = scanner._scan_file_range(log_file, start, end)
        assert err is None
        ls._shift_match_lines(found, offset)
        chunked_matches.extend(found)
        offset += count

    assert offset == whole_count
    assert [m.meta["line"] for m in chunked_matches] == [m.meta["line"] for m in whole_matches]
    assert [m.meta["line"] for m in chunked_matches] == [4, 36]


def test_ioc_matcher_pickle_roundtrip_preserves_matches():
    import pickle

    from vindex.ioc.matcher import IOCMatcher
    from vindex.ioc.models import IOCEntry, IOCType

    matcher = IOCMatcher(
        [
            IOCEntry(type=IOCType.DOMAIN, value="evil.example", source="test"),
            IOCEntry(type=IOCType.CIDR, value="198.51.100.0/24", source="test"),
        ]
    )
    restored = pickle.loads(pickle.dumps(matcher))
    hits = restored.match_row(
        {"line": "GET http://evil.example/a from 198.51.100.42"}, ["line"]
    )
    assert {h.rule_id for h in hits} == {
        "ioc:domain:evil.example",
        "ioc:cidr:198.51.100.0/24",
    }

"""Log scanner: rule selection, field gating and log-source filtering."""

from __future__ import annotations

import asyncio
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


def test_logsource_matches_web_formats_and_syslog():
    web = {"product": "web", "service": "access-log"}
    assert _logsource_applies(web, "apache")
    assert _logsource_applies(web, "raw")

    linux = {"product": "linux"}
    assert _logsource_applies(linux, "syslog")
    assert not _logsource_applies(linux, "apache")

    windows = {"category": "process_creation", "product": "windows"}
    assert not _logsource_applies(windows, "syslog")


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

"""EVTX scanner: record flattening, Sigma/IOC/YARA matching and module wiring."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from vindex.config import VindexSettings
from vindex.core.evtx_scanner import (
    EvtxScanner,
    _channel_matches_service,
    compile_evtx_sigma_rules,
    evtx_rule_applies_to_evtx,
    evtx_yara_rule_paths,
    flatten_evtx_record,
)
from vindex.exceptions import VindexError
from vindex.ioc.matcher import IOCMatcher
from vindex.ioc.models import IOCEntry, IOCType
from vindex.rules.sigma_engine import SigmaEngine
from vindex.rules.yara_engine import YaraEngine

EVENT_TIME = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)

SECURITY_4688 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
  <Provider Name="Microsoft-Windows-Security-Auditing"
            Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"></Provider>
  <EventID Qualifiers="">4688</EventID>
  <Version>2</Version><Level>0</Level><Task>13312</Task><Opcode>0</Opcode>
  <Keywords>0x8020000000000000</Keywords>
  <TimeCreated SystemTime="2026-12-01 10:00:00.000000+00:00"></TimeCreated>
  <EventRecordID>42</EventRecordID>
  <Correlation ActivityID="" RelatedActivityID=""></Correlation>
  <Execution ProcessID="720" ThreadID="976"></Execution>
  <Channel>Security</Channel>
  <Computer>HOST.corp.example</Computer>
  <Security UserID="S-1-5-18"></Security>
</System>
<EventData>
  <Data Name="SubjectUserName">alice</Data>
  <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
  <Data Name="ParentProcessName">C:\\Windows\\explorer.exe</Data>
  <Data Name="CommandLine">cmd /c whoami</Data>
  <Data Name="IpAddress">10.0.0.5</Data>
</EventData>
</Event>"""

SYSTEM_RECORD = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
  <Provider Name="Microsoft-Windows-Servicing"></Provider>
  <EventID>1</EventID>
  <TimeCreated SystemTime="2026-12-01 11:00:00.000000+00:00"></TimeCreated>
  <EventRecordID>7</EventRecordID>
  <Channel>Setup</Channel>
  <Computer>WIN-HOST</Computer>
</System>
<UserData><CbsPackageInitiateChanges xmlns="http://manifests.microsoft.com/win/2004/08/windows/setup_provider">
  <PackageIdentifier>Windows Server Standard</PackageIdentifier>
  <Client>DISM Package Manager Provider</Client>
</CbsPackageInitiateChanges></UserData>
</Event>"""


def _settings(tmp_path: Path, **overrides) -> VindexSettings:
    data = {
        "scan": {"modules": ["evtx"], "max_workers": 1, "use_processes": False},
        "evtx": {
            "paths": [],
            "extra_sigma_dirs": [],
            "yara_dirs": [],
            "ioc_matching": True,
        },
        "rules": {"yara_dirs": [], "sigma_dirs": [], "python_dirs": [], "dsl_dirs": []},
        "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
        "scenarios": {"enabled": False},
        "output": {"handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]},
    }
    for key, value in overrides.items():
        data[key] = value
    return VindexSettings.model_validate(data)


def _patch_records(monkeypatch, records) -> None:
    def _iter(self, path):
        yield from records

    monkeypatch.setattr(EvtxScanner, "_iter_records", _iter)


def _evtx_file(tmp_path: Path) -> Path:
    path = tmp_path / "evidence.evtx"
    path.write_bytes(b"stub evtx")
    return path


def _scanner(
    tmp_path: Path,
    rules: list[dict],
    *,
    iocs: list[IOCEntry] | None = None,
    whitelist: list[IOCEntry] | None = None,
    yara_rules: list | None = None,
) -> EvtxScanner:
    engine = SigmaEngine(mode="memory")
    compiled = [engine.compile(rule) for rule in rules]
    settings = _settings(
        tmp_path,
        evtx={
            "paths": [str(_evtx_file(tmp_path))],
            "extra_sigma_dirs": [],
            "yara_dirs": [],
            "ioc_matching": True,
        },
    )
    matcher = (
        IOCMatcher(iocs, allowlist=whitelist) if iocs else None
    )
    return EvtxScanner(settings, engine, compiled, yara_rules, matcher)


def test_flatten_evtx_record_maps_system_and_eventdata():
    fields = flatten_evtx_record(SECURITY_4688)
    assert fields["EventID"] == "4688"
    assert fields["Channel"] == "Security"
    assert fields["Computer"] == "HOST.corp.example"
    assert fields["Provider_Name"] == "Microsoft-Windows-Security-Auditing"
    assert fields["EventRecordID"] == "42"
    assert fields["SubjectUserName"] == "alice"
    assert fields["Image"] == "C:\\Windows\\System32\\cmd.exe"
    assert fields["ParentImage"] == "C:\\Windows\\explorer.exe"
    assert fields["CommandLine"] == "cmd /c whoami"


def test_flatten_evtx_record_reads_userdata_leaves():
    fields = flatten_evtx_record(SYSTEM_RECORD)
    assert fields["EventID"] == "1"
    assert fields["Channel"] == "Setup"
    assert fields["PackageIdentifier"] == "Windows Server Standard"
    assert fields["Client"] == "DISM Package Manager Provider"


def test_channel_service_matching():
    assert _channel_matches_service("security", "Security")
    assert not _channel_matches_service("system", "Security")
    assert _channel_matches_service("sysmon", "Microsoft-Windows-Sysmon/Operational")
    assert _channel_matches_service(
        "powershell", "Microsoft-Windows-PowerShell/Operational"
    )
    assert _channel_matches_service("powershell-classic", "Windows PowerShell")
    assert _channel_matches_service(
        "windefend", "Microsoft-Windows-Windows Defender/Operational"
    )
    assert _channel_matches_service("", "Security")


def test_windows_logsource_filter():
    assert evtx_rule_applies_to_evtx({"product": "windows"})
    # Shared Sigma dirs only contribute Windows rules; curated (no logsource)
    # rules are accepted only from EVTX extra directories.
    assert not evtx_rule_applies_to_evtx({})
    assert not evtx_rule_applies_to_evtx(None)
    assert evtx_rule_applies_to_evtx({}, curated=True)
    assert evtx_rule_applies_to_evtx(None, curated=True)
    assert not evtx_rule_applies_to_evtx({"product": "linux"})
    assert not evtx_rule_applies_to_evtx({"category": "webserver"})


def test_sigma_rule_matches_flattened_record(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    rule = {
        "title": "cmd process creation",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"},
    }
    scanner = _scanner(tmp_path, [rule])
    results = asyncio.run(scanner.scan())
    assert results[0].table == "evtx"
    assert results[0].rows_scanned == 1
    assert results[0].errors == []
    assert len(results[0].matches) == 1
    match = results[0].matches[0]
    assert match.rule_name == "cmd process creation"
    assert match.origin == "evtx"
    assert match.row_pk == 42
    assert match.table.endswith("evidence.evtx")
    assert match.meta["module"] == "evtx"
    assert match.meta["channel"] == "Security"
    assert match.meta["event_id"] == "4688"
    assert match.meta["record_number"] == 42
    assert match.matched_data["fields"]["SubjectUserName"] == "alice"
    assert match.timestamp == EVENT_TIME


def test_sigma_service_filter_restricts_to_channel(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    system_rule = {
        "title": "system only",
        "logsource": {"product": "windows", "service": "system"},
        "detection": {"selection": {"EventID": "4688"}, "condition": "selection"},
    }
    security_rule = {
        "title": "security only",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {"selection": {"EventID": "4688"}, "condition": "selection"},
    }
    matches = asyncio.run(_scanner(tmp_path, [system_rule, security_rule]).scan())[0].matches
    assert [m.rule_name for m in matches] == ["security only"]


def test_category_rule_requires_category_fields(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(7, SYSTEM_RECORD, EVENT_TIME)])
    keyword_rule = {
        "title": "process keyword",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"keywords": ["Windows Server Standard"], "condition": "keywords"},
    }
    matches = asyncio.run(_scanner(tmp_path, [keyword_rule]).scan())[0].matches
    assert matches == []


def test_wmi_event_category_requires_wmi_fields(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    system_event = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>19</EventID><Channel>System</Channel><Computer>WIN-HOST</Computer></System>
<EventData><Data Name="updateTitle">Security Intelligence Update</Data></EventData>
</Event>"""
    sysmon_wmi = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>19</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>
<Computer>WIN-HOST</Computer></System>
<EventData><Data Name="Consumer">\\\\host\\root\\cimv2:Win32_Process</Data></EventData>
</Event>"""
    _patch_records(
        monkeypatch,
        [(11, system_event, EVENT_TIME), (12, sysmon_wmi, EVENT_TIME)],
    )
    rule = {
        "title": "WMI Event Subscription",
        "logsource": {"product": "windows", "category": "wmi_event"},
        "detection": {"selection": {"EventID": [19, 20, 21]}, "condition": "selection"},
    }
    matches = asyncio.run(_scanner(tmp_path, [rule]).scan())[0].matches
    assert [m.row_pk for m in matches] == [12]


def test_ioc_matching_on_evtx_fields(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="10.0.0.5", source="test", severity="HIGH"),
        IOCEntry(type=IOCType.DOMAIN, value="evil.example", source="test", severity="HIGH"),
    ]
    matches = asyncio.run(_scanner(tmp_path, [], iocs=iocs).scan())[0].matches
    assert len(matches) == 1
    match = matches[0]
    assert match.rule_type == "IOC"
    assert match.origin == "evtx"
    assert match.row_pk == 42
    assert match.meta["record_number"] == 42
    assert match.meta["module"] == "evtx"


def test_ioc_matching_on_evtx_ignores_ioc_matching_toggle(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    # Old configs may still carry evtx.ioc_matching: false; it must be ignored.
    settings = _settings(
        tmp_path,
        evtx={
            "paths": [str(_evtx_file(tmp_path))],
            "extra_sigma_dirs": [],
            "yara_dirs": [],
            "ioc_matching": False,
        },
    )
    engine = SigmaEngine(mode="memory")
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.IPV4, value="10.0.0.5", source="test", severity="HIGH")]
    )
    scanner = EvtxScanner(settings, engine, [], None, matcher)
    matches = asyncio.run(scanner.scan())[0].matches
    assert [m.rule_type for m in matches] == ["IOC"]


def test_evtx_ioc_allowlist_suppresses_match(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="10.0.0.5", source="test", severity="HIGH"),
        IOCEntry(type=IOCType.DOMAIN, value="cmd", source="test", severity="HIGH"),
    ]
    whitelist = [IOCEntry(type=IOCType.IPV4, value="10.0.0.5", source="whitelist")]
    matches = asyncio.run(
        _scanner(tmp_path, [], iocs=iocs, whitelist=whitelist).scan()
    )[0].matches
    assert [m.rule_name for m in matches] == ["cmd"]


def test_yara_rule_matches_record_xml(tmp_path, monkeypatch):
    pytest.importorskip("yara")
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    yara_path = tmp_path / "rule.yar"
    yara_path.write_text(
        'rule whoami_exec { strings: $a = "whoami" condition: $a }', encoding="utf-8"
    )
    compiled = YaraEngine().compile(yara_path)
    matches = asyncio.run(
        _scanner(tmp_path, [], yara_rules=[compiled]).scan()
    )[0].matches
    assert [m.rule_name for m in matches] == ["whoami_exec"]
    assert matches[0].origin == "evtx"
    assert matches[0].rule_type == "YARA"
    assert matches[0].meta["record_number"] == 42


def test_evtx_auto_selects_log_oriented_yara_rules(tmp_path):
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    log_file = rules_dir / "log_exploit.yar"
    log_file.write_text(
        'rule LOG_EXPL_Example { strings: $a = "exploit" condition: $a }\n'
        'rule EXPL_Example_Companion { strings: $b = "companion" condition: $b }\n',
        encoding="utf-8",
    )
    binary_file = rules_dir / "malware.yar"
    binary_file.write_text(
        'rule malware_file { strings: $a = "MZ" condition: $a }\n',
        encoding="utf-8",
    )
    settings = _settings(
        tmp_path,
        rules={
            "yara_dirs": [str(rules_dir)],
            "sigma_dirs": [],
            "python_dirs": [],
            "dsl_dirs": [],
        },
    )
    # Only the file carrying a LOG_* rule is auto-selected for EVTX XML.
    assert evtx_yara_rule_paths(settings) == [log_file]

    settings.evtx.auto_log_yara = False
    assert evtx_yara_rule_paths(settings) == []

    # Explicit evtx.yara_dirs still loads every EVTX-compatible rule there.
    settings.evtx.yara_dirs = [str(rules_dir)]
    assert sorted(evtx_yara_rule_paths(settings)) == sorted([binary_file, log_file])


def test_missing_python_evtx_reports_clear_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, "Evtx", None)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", None)
    scanner = _scanner(tmp_path, [])
    with pytest.raises(VindexError, match="python-evtx"):
        list(scanner._iter_records(_evtx_file(tmp_path)))


def test_scan_fails_once_when_python_evtx_missing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, "Evtx", None)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", None)
    scanner = _scanner(tmp_path, [])
    with pytest.raises(VindexError, match="python-evtx"):
        asyncio.run(scanner.scan())


def test_scanner_module_end_to_end(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    # Windows rule from the shared Sigma dirs used by every module.
    (rules_dir / "cmd.yml").write_text(
        yaml.safe_dump(
            {
                "title": "cmd process creation",
                "logsource": {"product": "windows", "category": "process_creation"},
                "detection": {
                    "selection": {"Image|endswith": "\\cmd.exe"},
                    "condition": "selection",
                },
            }
        ),
        encoding="utf-8",
    )
    # Non-Windows rule in the shared dirs must be ignored by EVTX.
    (rules_dir / "linux.yml").write_text(
        yaml.safe_dump(
            {
                "title": "linux command",
                "logsource": {"product": "linux"},
                "detection": {"keywords": ["cmd"], "condition": "keywords"},
            }
        ),
        encoding="utf-8",
    )
    ioc_file = tmp_path / "iocs.csv"
    ioc_file.write_text(
        "type,value,source,tags,severity,meta_json\n"
        "ipv4,10.0.0.5,test,c2,HIGH,{}\n",
        encoding="utf-8",
    )
    jsonl_path = tmp_path / "matches.jsonl"
    html_path = tmp_path / "report.html"
    settings = _settings(
        tmp_path,
        evtx={
            "paths": [str(_evtx_file(tmp_path))],
            "extra_sigma_dirs": [],
            "yara_dirs": [],
            "ioc_matching": True,
        },
        rules={
            "yara_dirs": [],
            "sigma_dirs": [str(rules_dir)],
            "python_dirs": [],
            "dsl_dirs": [],
        },
        iocs={"dirs": [], "csv_files": [str(ioc_file)], "misp_files": [], "stix_files": []},
        output={
            "handlers": [
                {"type": "jsonl", "path": str(jsonl_path)},
                {"type": "html", "path": str(html_path)},
            ]
        },
    )
    from vindex.core.scanner import Scanner

    results = asyncio.run(Scanner(settings, use_cache=False).scan())
    assert [result.table for result in results] == ["evtx"]
    assert results[0].rows_scanned == 1
    assert results[0].errors == []
    types = {match.rule_type for match in results[0].matches}
    assert types == {"SIGMA_MEMORY", "IOC"}
    sigma_matches = [m for m in results[0].matches if m.rule_type == "SIGMA_MEMORY"]
    assert [m.rule_name for m in sigma_matches] == ["cmd process creation"]
    assert all(match.origin == "evtx" for match in results[0].matches)

    records = [
        json.loads(line)
        for line in jsonl_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert records
    assert all(record["origin"] == "evtx" for record in records)
    html = html_path.read_text(encoding="utf-8")
    assert 'data-origin="evtx"' in html
    assert 'class="originbox" value="evtx"' in html
    assert "EVTX" in html


def test_build_work_items_splits_large_file_into_chunk_ranges(tmp_path, monkeypatch):
    from vindex.core import evtx_scanner

    first = tmp_path / "a.evtx"
    second = tmp_path / "b.evtx"
    first.write_bytes(b"x")
    second.write_bytes(b"x")
    monkeypatch.setattr(
        evtx_scanner,
        "_count_chunks",
        lambda path: 100 if path == first else 1,
    )
    settings = _settings(
        tmp_path,
        scan={"modules": ["evtx"], "max_workers": 2, "use_processes": True},
        evtx={
            "paths": [str(first), str(second)],
            "extra_sigma_dirs": [],
            "yara_dirs": [],
            "ioc_matching": False,
        },
    )
    scanner = EvtxScanner(settings, SigmaEngine(mode="memory"), [], [], None)
    tasks = scanner._build_work_items([first, second])
    first_ranges = [(start, end) for path, start, end in tasks if path == str(first)]
    assert len(first_ranges) > 1
    assert first_ranges[0][0] == 0
    assert first_ranges[-1][1] == 100
    assert all(a[1] == b[0] for a, b in zip(first_ranges, first_ranges[1:], strict=False))
    assert sum(end - start for start, end in first_ranges) == 100
    second_tasks = [task for task in tasks if task[0] == str(second)]
    assert second_tasks == [(str(second), 0, 1)]


def test_scan_dispatches_to_process_pool_when_enabled(tmp_path, monkeypatch):
    _patch_records(monkeypatch, [])
    settings = _settings(
        tmp_path,
        scan={"modules": ["evtx"], "max_workers": 2, "use_processes": True},
        evtx={
            "paths": [str(_evtx_file(tmp_path))],
            "extra_sigma_dirs": [],
            "yara_dirs": [],
            "ioc_matching": False,
        },
    )
    scanner = EvtxScanner(settings, SigmaEngine(mode="memory"), [], [], None)
    called = {}

    async def fake_scan_in_processes(paths):
        called["paths"] = [p.name for p in paths]
        return [([], 5, None)]

    monkeypatch.setattr(scanner, "_scan_in_processes", fake_scan_in_processes)
    result = asyncio.run(scanner.scan())[0]
    assert called["paths"] == ["evidence.evtx"]
    assert result.rows_scanned == 5


def test_hayabusa_rules_precedence_and_filters(tmp_path):
    hayabusa = tmp_path / "hayabusa-rules"
    builtin = hayabusa / "sigma" / "builtin"
    builtin.mkdir(parents=True)
    (hayabusa / "config").mkdir()
    (hayabusa / "config" / "exclude_rules.txt").write_text(
        "11111111-1111-1111-1111-111111111111 # replaced by a Hayabusa builtin\n",
        encoding="utf-8",
    )
    (hayabusa / "config" / "noisy_rules.txt").write_text(
        "22222222-2222-2222-2222-222222222222 # noisy\n",
        encoding="utf-8",
    )

    def _rule(title, **extra):
        data = {
            "title": title,
            "id": extra.pop("id", "00000000-0000-0000-0000-000000000000"),
            "status": extra.pop("status", "test"),
            "logsource": {"product": "windows", "service": "security"},
            "detection": {"selection": {"EventID": "4688"}, "condition": "selection"},
        }
        data.update(extra)
        return yaml.safe_dump(data)

    (builtin / "duplicate.yml").write_text(
        _rule("Duplicate Rule", id="33333333-3333-3333-3333-333333333333"),
        encoding="utf-8",
    )
    (builtin / "deprecated.yml").write_text(
        _rule("Deprecated Rule", status="deprecated"),
        encoding="utf-8",
    )
    (builtin / "noisy.yml").write_text(
        _rule("Noisy Rule", id="22222222-2222-2222-2222-222222222222"),
        encoding="utf-8",
    )
    (builtin / "excluded.yml").write_text(
        _rule("Excluded Rule", id="11111111-1111-1111-1111-111111111111"),
        encoding="utf-8",
    )

    shared = tmp_path / "sigma"
    shared.mkdir()
    (shared / "duplicate.yml").write_text(_rule("Duplicate Rule"), encoding="utf-8")
    (shared / "unique.yml").write_text(_rule("Sigma Only"), encoding="utf-8")

    settings = _settings(
        tmp_path,
        evtx={
            "paths": [],
            "extra_sigma_dirs": [],
            "hayabusa_dirs": [str(hayabusa)],
            "yara_dirs": [],
            "ioc_matching": False,
        },
        rules={"yara_dirs": [], "sigma_dirs": [str(shared)], "python_dirs": [], "dsl_dirs": []},
    )
    engine = SigmaEngine(mode="memory")
    compiled = compile_evtx_sigma_rules(settings, engine)
    by_title = {rule.title: rule for rule in compiled}

    assert "Deprecated Rule" not in by_title
    assert "Noisy Rule" not in by_title
    assert "Excluded Rule" not in by_title
    assert "Sigma Only" in by_title
    assert by_title["Duplicate Rule"].rule_id.endswith(
        "hayabusa-rules/sigma/builtin/duplicate.yml"
    )
    assert sum(rule.title == "Duplicate Rule" for rule in compiled) == 1


def test_extra_sigma_dirs_allows_curated_rules(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _patch_records(monkeypatch, [(42, SECURITY_4688, EVENT_TIME)])
    extra_dir = tmp_path / "evtx_rules"
    extra_dir.mkdir()
    (extra_dir / "curated.yml").write_text(
        yaml.safe_dump(
            {
                "title": "curated evtx keyword",
                "detection": {"keywords": ["whoami"], "condition": "keywords"},
            }
        ),
        encoding="utf-8",
    )
    settings = _settings(
        tmp_path,
        evtx={
            "paths": [str(_evtx_file(tmp_path))],
            "extra_sigma_dirs": [str(extra_dir)],
            "yara_dirs": [],
            "ioc_matching": False,
        },
        rules={"yara_dirs": [], "sigma_dirs": [], "python_dirs": [], "dsl_dirs": []},
        output={"handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]},
    )
    from vindex.core.scanner import Scanner

    results = asyncio.run(Scanner(settings, use_cache=False).scan())
    names = [m.rule_name for m in results[0].matches]
    assert names == ["curated evtx keyword"]
    assert results[0].matches[0].origin == "evtx"


def test_select_files_keeps_evtx_only_and_drops_identical_copies(tmp_path):
    evtx_bytes = b"ElfFile\x00" + b"A" * 128
    (tmp_path / "copy").mkdir()
    first = tmp_path / "app.evtx"
    first.write_bytes(evtx_bytes)
    duplicate = tmp_path / "copy" / "app-copy.evtx"
    duplicate.write_bytes(evtx_bytes)
    other = tmp_path / "sys.evtx"
    other.write_bytes(b"ElfFile\x00" + b"B" * 128)
    unnamed = tmp_path / "unnamed.bin"
    unnamed.write_bytes(b"ElfFile\x00" + b"C" * 128)
    image = tmp_path / "banner.png"
    image.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    dump = tmp_path / "memdump.mem"
    dump.write_bytes(b"\x00" * 4096)
    meta = tmp_path / "Setup_1033.MTA"
    meta.write_bytes(b"MTA")

    settings = _settings(tmp_path)
    scanner = EvtxScanner(settings, SigmaEngine(mode="memory"), [], [], None)
    candidates = [first, duplicate, other, unnamed, image, dump, meta]
    files, duplicates, skipped = scanner._select_files(candidates)

    assert files == [first, other, unnamed]
    assert duplicates == [(duplicate, first)]
    assert skipped == 3


def test_evtx_worker_respects_no_cache(tmp_path, monkeypatch):
    import vindex.core.evtx_scanner as es

    seen_cache_dirs: list[object] = []

    def fake_compile_yara(settings, yara_engine, cache_dir=None):
        seen_cache_dirs.append(cache_dir)
        return []

    monkeypatch.setattr(es, "compile_evtx_yara_rules", fake_compile_yara)
    settings = _settings(tmp_path)
    payload = settings.model_dump(mode="json")

    es._init_evtx_worker(payload, compiled_payload=None, use_cache=False)
    es._init_evtx_worker(payload, compiled_payload=None, use_cache=True)

    assert seen_cache_dirs == [None, settings.rules.cache_dir]

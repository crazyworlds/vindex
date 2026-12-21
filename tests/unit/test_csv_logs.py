"""CSV log scanning: headers, dotted columns, JSON cells, mapping and rules."""

from __future__ import annotations

import asyncio
from pathlib import Path

from vindex.config import VindexSettings
from vindex.core.log_scanner import LogScanner
from vindex.core.logparse import csv_row_fields, prepare_csv_headers
from vindex.ioc.matcher import IOCMatcher
from vindex.ioc.models import IOCEntry, IOCType
from vindex.rules.sigma_engine import SigmaEngine


def _settings(tmp_path: Path, log_file: Path, **log_opts) -> VindexSettings:
    logs = {"paths": [str(log_file)], "format": "auto", **log_opts}
    return VindexSettings.model_validate(
        {
            "scan": {"modules": ["logs"], "max_workers": 1, "use_processes": False},
            "logs": logs,
            "rules": {"yara_dirs": [], "sigma_dirs": [], "python_dirs": [], "dsl_dirs": []},
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "output": {"handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]},
        }
    )


def _scan(
    tmp_path: Path,
    content: str,
    rules: list[dict],
    *,
    iocs: list[IOCEntry] | None = None,
    filename: str = "events.csv",
    **log_opts,
) -> list:
    log_file = tmp_path / filename
    log_file.write_text(content, encoding="utf-8")
    engine = SigmaEngine(mode="memory")
    compiled = [engine.compile(rule) for rule in rules]
    matcher = IOCMatcher(iocs) if iocs else None
    scanner = LogScanner(_settings(tmp_path, log_file, **log_opts), engine, compiled, matcher)
    return asyncio.run(scanner.scan())[0]


def test_csv_row_fields_fortigate_aliases():
    headers = prepare_csv_headers(
        ["\ufeff_time", "devname", "user", "srcip", "dstip", "dstport", "action"]
    )
    fields = csv_row_fields(
        headers,
        [
            "2026-12-01 23:14:06.000 CET",
            "FortiGate-01",
            "alice",
            "203.0.113.35",
            "198.51.100.217",
            "10051",
            "allowed",
        ],
    )
    assert fields["_time"] == "2026-12-01 23:14:06.000 CET"
    assert fields["timestamp"] == "2026-12-01 23:14:06.000 CET"
    assert fields["host"] == "FortiGate-01"
    assert fields["user"] == "alice"
    assert fields["src_ip"] == "203.0.113.35"
    assert fields["dst_ip"] == "198.51.100.217"
    assert fields["dst_port"] == "10051"
    assert fields["action"] == "allowed"


def test_csv_row_fields_wazuh_dotted_and_json_cell():
    headers = prepare_csv_headers(
        [
            "_source.agent.name",
            "_source.data.win.system.eventID",
            "_source.data.win.eventdata.targetUserName",
            "_source.data.extra",
        ]
    )
    fields = csv_row_fields(
        headers,
        [
            "APPSRV01",
            "4688",
            "alice",
            '{"user": "bob", "port": 443, "nested": {"flag": true}}',
        ],
    )
    assert fields["eventID"] == "4688"
    assert fields["targetUserName"] == "alice"
    assert fields["event_id"] == "4688"
    assert fields["host"] == "APPSRV01"
    assert fields["_source.data.extra.user"] == "bob"
    assert fields["_source.data.extra.nested.flag"] == "true"


def test_csv_sigma_field_rule_on_wazuh_export_handles_multiline(tmp_path):
    content = (
        "_source.data.win.system.eventID,_source.data.win.system.channel,"
        "_source.data.win.eventdata.targetUserName,_source.data.win.system.message\n"
        '4624,Security,alice,"Accesso riuscito.\nDettagli evento"\n'
        "4688,Security,bob,\"Processo avviato\"\n"
    )
    rule = {
        "title": "alice logon",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {"EventID": "4624", "TargetUserName": "alice"},
            "condition": "selection",
        },
    }
    result = _scan(tmp_path, content, [rule])
    assert result.rows_scanned == 2
    assert result.errors == []
    assert len(result.matches) == 1
    match = result.matches[0]
    assert match.rule_name == "alice logon"
    assert match.origin == "logs"
    assert match.row_pk == 1
    assert match.meta["log_format"] == "csv"
    assert match.meta["event_id"] == "4624"
    assert match.meta["channel"] == "Security"
    assert match.matched_data["fields"]["eventID"] == "4624"


def test_csv_sigma_fortigate_rule_and_ioc(tmp_path):
    content = (
        "_time,devname,user,srcip,dstip,dstport,action\n"
        "2026-12-01 23:14:06.000 CET,FortiGate-01,,203.0.113.35,198.51.100.217,10051,allowed\n"
        "2026-12-01 23:15:00.000 CET,FortiGate-01,,8.8.8.8,198.51.100.217,443,allowed\n"
    )
    rule = {
        "title": "fortigate suspicious flow",
        "logsource": {"product": "fortinet", "category": "firewall"},
        "detection": {
            "selection": {"srcip": "203.0.113.35", "dstport": "10051"},
            "condition": "selection",
        },
    }
    iocs = [IOCEntry(type=IOCType.IPV4, value="203.0.113.35", source="test", severity="HIGH")]
    result = _scan(tmp_path, content, [rule], iocs=iocs)
    assert result.rows_scanned == 2
    types = {match.rule_type for match in result.matches}
    assert types == {"SIGMA_MEMORY", "IOC"}
    for match in result.matches:
        assert match.row_pk == 1
        assert match.meta["src_ip"] == "203.0.113.35"
        assert match.meta["action"] == "allowed"
        assert match.matched_data["fields"]["dst_ip"] == "198.51.100.217"


def test_csv_keyword_rule_requires_compatible_logsource_fields(tmp_path):
    content = "_time,srcip,dstip,dstport,action\n2026-12-01 10:00:00,1.2.3.4,5.6.7.8,443,allowed\n"
    firewall_keyword = {
        "title": "firewall keyword",
        "logsource": {"product": "fortinet", "category": "firewall"},
        "detection": {"keywords": ["1.2.3.4"], "condition": "keywords"},
    }
    windows_keyword = {
        "title": "windows keyword",
        "logsource": {"product": "windows"},
        "detection": {"keywords": ["1.2.3.4"], "condition": "keywords"},
    }
    result = _scan(tmp_path, content, [firewall_keyword, windows_keyword])
    assert [match.rule_name for match in result.matches] == ["firewall keyword"]


def test_csv_non_network_service_rule_does_not_run_on_firewall_rows(tmp_path):
    content = "_time,srcip,dstip,dstport,action\n2026-12-01 10:00:00,1.2.3.4,5.6.7.8,443,allowed\n"
    cisco_cli = {
        "title": "cisco aaa keyword",
        "logsource": {"product": "cisco", "service": "aaa"},
        "detection": {"keywords": ["rcp"], "condition": "keywords"},
    }
    result = _scan(tmp_path, content, [cisco_cli])
    assert result.matches == []


def test_csv_explicit_mapping_and_no_header(tmp_path):
    content = "2026-12-01T10:00:00Z,1.2.3.4,evil.example\n"
    rule = {
        "title": "mapped source",
        "detection": {"selection": {"source_address": "1.2.3.4"}, "condition": "selection"},
    }
    result = _scan(
        tmp_path,
        content,
        [rule],
        filename="raw.csv",
        format="csv",
        csv_has_header=False,
        csv_mapping={"column_2": "source_address"},
    )
    assert result.rows_scanned == 1
    assert len(result.matches) == 1
    assert result.matches[0].matched_data["fields"]["source_address"] == "1.2.3.4"


def test_csv_aliases_ignore_whitespace_only_values():
    headers = prepare_csv_headers(
        ["_source.predecoder.hostname", "_source.data.srcip", "_source.data.sca.check.remediation"]
    )
    fields = csv_row_fields(
        headers,
        [" ", " ", "Set PASS_MAX_DAYS in /etc/shadow"],
    )
    assert fields["_source.predecoder.hostname"] == " "
    assert fields["remediation"] == "Set PASS_MAX_DAYS in /etc/shadow"
    assert "host" not in fields
    assert "hostname" not in fields
    assert "src_ip" not in fields
    assert "remote_addr" not in fields


def test_csv_non_web_rows_do_not_trigger_web_keyword_rules(tmp_path):
    keyword_rule = {
        "title": "web exploit keyword",
        "logsource": {"product": "web", "service": "access-log"},
        "detection": {"keywords": ["etc/shadow", "xray"], "condition": "keywords"},
    }
    wazuh = (
        "hostname,remediation\n"
        " ,\"Set PASS_MAX_DAYS in /etc/shadow\"\n"
    )
    assert (
        _scan(
            tmp_path,
            wazuh,
            [keyword_rule],
            filename="wazuh.csv",
        ).matches
        == []
    )
    firewall = (
        "_time,devname,user,srcip,dstip,dstport,action\n"
        "2026-11-02 12:53:23.000 CET,FortiGate-01,alice,203.0.113.80,198.51.100.151,,failure\n"
    )
    assert (
        _scan(
            tmp_path,
            firewall,
            [keyword_rule],
            filename="fortigate.csv",
        ).matches
        == []
    )


def test_csv_web_row_still_triggers_web_keyword_rules(tmp_path):
    content = (
        "cs-uri-stem,sc-status,cs-host\n"
        "/index.php?file=../../etc/shadow,200,example.com\n"
    )
    rule = {
        "title": "web exploit keyword",
        "logsource": {"product": "web", "service": "access-log"},
        "detection": {"keywords": ["etc/shadow"], "condition": "keywords"},
    }
    result = _scan(tmp_path, content, [rule], filename="access.csv")
    assert [match.rule_name for match in result.matches] == ["web exploit keyword"]


def test_csv_firewall_headers_with_spaces_and_variants_are_canonicalized():
    headers = prepare_csv_headers(
        ["IP sorgente", "IP destinazione", "Porta di destinazione", "Azione"]
    )
    fields = csv_row_fields(
        headers, ["203.0.113.5", "198.51.100.9", "443", "allow"]
    )
    assert fields["src_ip"] == "203.0.113.5"
    assert fields["dst_ip"] == "198.51.100.9"
    assert fields["dst_port"] == "443"
    assert fields["action"] == "allow"
    assert "src_port" not in fields

    short = csv_row_fields(
        prepare_csv_headers(["SrcIP", "DstIP", "DstPort", "SrcPort", "Action", "Proto"]),
        ["203.0.113.5", "198.51.100.9", "443", "54321", "deny", "6"],
    )
    assert short["src_ip"] == "203.0.113.5"
    assert short["dst_ip"] == "198.51.100.9"
    assert short["dst_port"] == "443"
    assert short["src_port"] == "54321"
    assert short["action"] == "deny"
    assert short["protocol"] == "TCP"
    assert short["protocol_id"] == "6"


def test_csv_generic_firewall_headers_match_sigma_rules(tmp_path):
    content = (
        "Source IP,Destination IP,Destination Port,Source Port,Action\n"
        "203.0.113.5,198.51.100.9,443,54321,allow\n"
        "203.0.113.6,198.51.100.9,80,54322,deny\n"
    )
    rule = {
        "title": "generic firewall allow",
        "logsource": {"category": "firewall"},
        "detection": {
            "selection": {
                "src_ip": "203.0.113.5",
                "dst_ip": "198.51.100.9",
                "dst_port": "443",
                "action": "allow",
            },
            "condition": "selection",
        },
    }
    result = _scan(tmp_path, content, [rule])
    assert result.rows_scanned == 2
    assert [match.rule_name for match in result.matches] == ["generic firewall allow"]
    match = result.matches[0]
    fields = match.matched_data["fields"]
    assert fields["src_ip"] == "203.0.113.5"
    assert fields["src_port"] == "54321"
    assert fields["dst_port"] == "443"
    assert match.meta["log_format"] == "csv"


def test_firewall_blocked_isolated_ioc_is_dropped(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "45.74.3.156,198.51.100.9,443,blocked\n"
    )
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="45.74.3.156", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert result.matches == []


def test_firewall_blocked_inbound_repeated_ioc_is_downgraded(tmp_path):
    rows = "\n".join(
        "45.74.3.156,198.51.100.9,443,blocked" for _ in range(15)
    )
    content = "srcip,dstip,dstport,action\n" + rows + "\n"
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="45.74.3.156", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert len(result.matches) == 15
    assert {match.severity for match in result.matches} == {"MEDIUM"}
    assert all(match.meta["firewall_blocked"] is True for match in result.matches)
    assert all(match.meta["severity_original"] == "HIGH" for match in result.matches)


def test_firewall_inbound_below_15_is_dropped(tmp_path):
    rows = "\n".join(
        "45.74.3.156,198.51.100.9,443,blocked" for _ in range(14)
    )
    content = "srcip,dstip,dstport,action\n" + rows + "\n"
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="45.74.3.156", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert result.matches == []


def test_firewall_inbound_multiple_sources_below_threshold_are_dropped(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "45.74.3.156,198.51.100.9,443,blocked\n"
        "45.74.3.157,198.51.100.9,443,blocked\n"
    )
    iocs = [
        IOCEntry(type=IOCType.CIDR, value="45.74.0.0/18", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert result.matches == []


def test_firewall_outbound_multiple_destinations_keep_original_severity(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "10.0.0.5,8.8.8.8,53,blocked\n"
        "10.0.0.5,1.1.1.1,53,blocked\n"
    )
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="8.8.8.8", source="test", severity="HIGH"),
        IOCEntry(type=IOCType.IPV4, value="1.1.1.1", source="test", severity="HIGH"),
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert len(result.matches) == 2
    assert {match.severity for match in result.matches} == {"HIGH"}
    assert all(
        match.meta["firewall_direction"] == "outbound" for match in result.matches
    )
    assert all(
        match.meta["firewall_destination_ioc"] is True for match in result.matches
    )


def test_firewall_outbound_multiple_ports_keep_original_severity(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "10.0.0.5,8.8.8.8,80,blocked\n"
        "10.0.0.5,8.8.8.8,443,blocked\n"
    )
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="8.8.8.8", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert len(result.matches) == 2
    assert {match.severity for match in result.matches} == {"HIGH"}
    assert all(
        match.meta["firewall_direction"] == "outbound" for match in result.matches
    )


def test_firewall_outbound_single_ioc_keeps_original_severity(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "10.0.0.5,8.8.8.8,443,blocked\n"
    )
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="8.8.8.8", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert len(result.matches) == 1
    assert result.matches[0].severity == "HIGH"
    assert result.matches[0].meta["firewall_internal_source"] is True
    assert result.matches[0].meta["firewall_destination_ioc"] is True
    assert result.matches[0].meta["firewall_direction"] == "outbound"


def test_firewall_inbound_allowed_below_threshold_is_dropped(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "45.74.3.156,198.51.100.9,443,allowed\n"
    )
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="45.74.3.156", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert result.matches == []


def test_firewall_inbound_allowed_repeated_keeps_original_severity(tmp_path):
    rows = "\n".join(
        "45.74.3.156,198.51.100.9,443,allowed" for _ in range(15)
    )
    content = "srcip,dstip,dstport,action\n" + rows + "\n"
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="45.74.3.156", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs)
    assert len(result.matches) == 15
    assert {match.severity for match in result.matches} == {"HIGH"}
    assert all("firewall_blocked" not in match.meta for match in result.matches)
    assert all(
        match.meta["firewall_direction"] == "inbound" for match in result.matches
    )


def test_firewall_filter_can_be_disabled(tmp_path):
    content = (
        "srcip,dstip,dstport,action\n"
        "45.74.3.156,198.51.100.9,443,blocked\n"
    )
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="45.74.3.156", source="test", severity="HIGH")
    ]
    result = _scan(tmp_path, content, [], iocs=iocs, firewall_filter=False)
    assert len(result.matches) == 1
    assert result.matches[0].severity == "HIGH"


def test_csv_auto_aliases_can_be_disabled_and_extended():
    headers = prepare_csv_headers(["addr", "dst"])
    row = ["1.2.3.4", "5.6.7.8"]
    raw = csv_row_fields(headers, row, auto_aliases=False)
    assert raw["addr"] == "1.2.3.4"
    assert "src_ip" not in raw
    custom = csv_row_fields(
        headers,
        row,
        auto_aliases=False,
        aliases={"src_ip": ["addr"], "dst_ip": ["dst"]},
    )
    assert custom["src_ip"] == "1.2.3.4"
    assert custom["dst_ip"] == "5.6.7.8"


def test_csv_explicit_columns_and_custom_alias(tmp_path):
    content = "10.0.0.1;evil.example\n10.0.0.2;good.example\n"
    rule = {
        "title": "custom schema",
        "detection": {"selection": {"client_ip": "10.0.0.1"}, "condition": "selection"},
    }
    result = _scan(
        tmp_path,
        content,
        [rule],
        filename="export.dat",
        format="csv",
        csv_has_header=False,
        csv_delimiter=";",
        csv_columns=["addr", "domain"],
        csv_auto_aliases=False,
        csv_aliases={"client_ip": ["addr"]},
    )
    assert result.rows_scanned == 2
    assert [match.rule_name for match in result.matches] == ["custom schema"]
    assert result.matches[0].matched_data["fields"]["client_ip"] == "10.0.0.1"


def test_csv_gzip_and_custom_delimiter(tmp_path):
    import gzip

    content = "_time;srcip;dstip;dstport;action\n2026-12-01 10:00:00;1.2.3.4;5.6.7.8;443;allowed\n"
    path = tmp_path / "fortigate.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(content)
    rule = {
        "title": "semicolon csv",
        "detection": {"selection": {"src_ip": "1.2.3.4"}, "condition": "selection"},
    }
    rules = [SigmaEngine(mode="memory").compile(rule)]
    scanner = LogScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), rules, None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 1
    assert len(result.matches) == 1


def _utf7_all(text: str) -> bytes:
    import base64

    data = text.encode("utf-16-be")
    return ("+" + base64.b64encode(data).decode().rstrip("=") + "-").encode("ascii")


def test_csv_utf7_evtxecmd_payload_fields_are_extracted(tmp_path):
    payload = (
        '{"EventData":{"Data":['
        '{"@Name":"TargetUserName","#text":"alice"},'
        '{"@Name":"IpAddress","#text":"203.0.113.10"},'
        '{"@Name":"Status","#text":"0xc000006d"}'
        "]}}"
    )
    content = (
        "EventId,Channel,Payload\r\n"
        f'4625,Security,"{payload.replace(chr(34), chr(34) * 2)}"\r\n'
    )
    path = tmp_path / "evtxecmd.csv"
    # EvtxECmd exports start with the UTF-7 escaped BOM, like the real files.
    path.write_bytes(b"+//3//f/9-" + _utf7_all(content))
    rule = {
        "title": "alice logon",
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {"EventID": 4625, "TargetUserName": "alice"},
            "condition": "selection",
        },
    }
    compiled = [SigmaEngine(mode="memory").compile(rule)]
    scanner = LogScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), compiled, None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 1
    assert len(result.matches) == 1
    fields = result.matches[0].matched_data["fields"]
    assert fields["TargetUserName"] == "alice"
    assert fields["IpAddress"] == "203.0.113.10"
    assert fields["Status"] == "0xc000006d"


def test_csv_timeline_details_are_flattened(tmp_path):
    headers = prepare_csv_headers(
        ["Timestamp", "Channel", "EventID", "Details", "ExtraFieldInfo"]
    )
    fields = csv_row_fields(
        headers,
        [
            "2026-10-15 03:14:40",
            "Sec",
            "4625",
            "Type: 3 - NETWORK \u00a6 TgtUser: admin \u00a6 SrcIP: 203.0.113.16",
            "Status: BAD USER OR PW",
        ],
    )
    assert fields["SrcIP"] == "203.0.113.16"
    assert fields["src_ip"] == "203.0.113.16"
    assert fields["IpAddress"] == "203.0.113.16"
    assert fields["Status"] == "BAD USER OR PW"


def test_csv_windows_service_requires_matching_channel(tmp_path):
    content = (
        "_source.data.win.system.channel,_source.data.win.system.eventID,"
        "_source.data.win.eventdata.targetUserName\n"
        "System,1006,alice\n"
        "Microsoft-Windows-Windows Defender/Operational,1006,bob\n"
    )
    rule = {
        "title": "defender threat",
        "logsource": {"product": "windows", "service": "windefend"},
        "detection": {"selection": {"EventID": 1006}, "condition": "selection"},
    }
    result = _scan(tmp_path, content, [rule])
    assert [m.matched_data["fields"]["targetUserName"] for m in result.matches] == ["bob"]


def test_csv_sysmon_category_requires_its_fields(tmp_path):
    content = (
        "Channel,EventID,Consumer\n"
        "System,20,\n"
        "Microsoft-Windows-Sysmon/Operational,20,RegistryKey\n"
    )
    rule = {
        "title": "wmi event subscription",
        "logsource": {"product": "windows", "category": "wmi_event"},
        "detection": {"selection": {"EventID": 20}, "condition": "selection"},
    }
    result = _scan(tmp_path, content, [rule])
    assert len(result.matches) == 1
    assert result.matches[0].matched_data["fields"]["Channel"] == (
        "Microsoft-Windows-Sysmon/Operational"
    )

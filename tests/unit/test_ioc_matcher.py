"""Unit tests for the IOC loader and matcher."""

from __future__ import annotations

from pathlib import Path

from vindex.ioc.loader import (
    IOCLoader,
    WhitelistLoader,
    load_configured_whitelist,
)
from vindex.ioc.matcher import IOCMatcher
from vindex.ioc.models import IOCEntry, IOCType


def test_exact_hash_match():
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.HASH_SHA256, value="abc123", source="test")]
    )
    matches = matcher.match_row({"hash": "abc123"}, ["hash"])
    assert len(matches) == 1
    assert matches[0].rule_type == "IOC"


def test_exact_hash_does_not_substring_match():
    matcher = IOCMatcher([IOCEntry(type=IOCType.HASH_MD5, value="abc", source="test")])
    assert matcher.match_row({"hash": "abcdef"}, ["hash"]) == []


def test_domain_substring_match():
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.DOMAIN, value="evil-c2.com", source="feed", severity="CRITICAL")]
    )
    matches = matcher.match_row({"note": "beacon to evil-c2.com now"}, ["note"])
    assert len(matches) == 1
    assert matches[0].severity == "CRITICAL"
    assert matches[0].matched_data == {"note": "beacon to evil-c2.com now"}


def test_match_carries_ioc_feed_metadata():
    matcher = IOCMatcher(
        [
            IOCEntry(
                type=IOCType.DOMAIN,
                value="evil.example",
                source="feed:threatfox",
                tags=["c2"],
                severity="HIGH",
                meta={"port": 443, "status": "online"},
            )
        ]
    )
    matches = matcher.match_row({"content": "beacon evil.example"}, ["content"])
    assert len(matches) == 1
    meta = matches[0].meta
    assert meta["ioc_type"] == "domain"
    assert meta["ioc_value"] == "evil.example"
    assert meta["matched_column"] == "content"
    assert meta["ioc_meta"] == {"port": 443, "status": "online"}
    assert meta["ioc_tags"] == ["c2"]


def test_regex_ioc():
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.REGEX, value=r"AKIA[0-9A-Z]{16}", source="rules")]
    )
    matches = matcher.match_row({"key": "AKIAIOSFODNN7EXAMPLE"}, ["key"])
    assert len(matches) == 1


def test_empty_columns_or_values_are_ignored():
    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="evil.com", source="s")])
    assert matcher.match_row({"note": None}, ["note"]) == []
    assert matcher.match_row({"other": "evil.com"}, ["note"]) == []


def test_multiple_indicators_in_one_cell_are_all_reported():
    matcher = IOCMatcher(
        [
            IOCEntry(type=IOCType.DOMAIN, value="evil-c2.com", source="a"),
            IOCEntry(type=IOCType.DOMAIN, value="pastebin.com", source="b"),
        ]
    )
    matches = matcher.match_row(
        {"note": "beacon evil-c2.com then pastebin.com"}, ["note"]
    )
    assert {m.rule_name for m in matches} == {"evil-c2.com", "pastebin.com"}


def test_large_cells_are_truncated():
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.DOMAIN, value="evil.com", source="a")],
        max_cell_length=10,
    )
    assert matcher.match_row({"note": "x" * 50 + "evil.com"}, ["note"]) == []


def test_allowlist_suppresses_exact_and_substring_iocs():
    iocs = [
        IOCEntry(type=IOCType.IPV4, value="10.0.0.5", source="feed"),
        IOCEntry(type=IOCType.DOMAIN, value="evil.example", source="feed"),
        IOCEntry(type=IOCType.DOMAIN, value="c2.bad.example", source="feed"),
    ]
    allowlist = [
        IOCEntry(type=IOCType.IPV4, value="10.0.0.5", source="whitelist"),
        IOCEntry(type=IOCType.DOMAIN, value="bad.example", source="whitelist"),
    ]
    matcher = IOCMatcher(iocs, allowlist=allowlist)
    note = "from 10.0.0.5 to evil.example and c2.bad.example"
    matches = matcher.match_row({"note": note}, ["note"])
    assert {m.rule_name for m in matches} == {"evil.example"}


def test_allowlist_cidr_suppresses_ip_ioc():
    matcher = IOCMatcher(
        [IOCEntry(type=IOCType.IPV4, value="10.1.2.3", source="feed")],
        allowlist=[IOCEntry(type=IOCType.CIDR, value="10.0.0.0/8", source="whitelist")],
    )
    assert matcher.match_row({"note": "host 10.1.2.3"}, ["note"]) == []


def test_allowlist_regex_and_hashes_suppress():
    digest = "a" * 64
    matcher = IOCMatcher(
        [
            IOCEntry(type=IOCType.HASH_SHA256, value=digest, source="feed"),
            IOCEntry(type=IOCType.REGEX, value=r"AKIA[0-9A-Z]{16}", source="feed"),
        ],
        allowlist=[
            IOCEntry(type=IOCType.HASH_SHA256, value=digest, source="whitelist"),
            IOCEntry(type=IOCType.REGEX, value=r"AKIAIOSFODNN7EXAMPLE", source="whitelist"),
        ],
    )
    assert (
        matcher.match_row({"h": digest, "k": "AKIAIOSFODNN7EXAMPLE"}, ["h", "k"])
        == []
    )


def test_whitelist_loader_plain_text_and_inline(tmp_path: Path):
    plain = tmp_path / "whitelist.txt"
    plain.write_text(
        "# known-good infrastructure\n"
        "10.0.0.0/8\n"
        "corp.example\n"
        "domain:portal.example\n"
        "hash_sha256:" + "b" * 64 + "\n",
        encoding="utf-8",
    )
    entries = WhitelistLoader.load_file(plain)
    by_type = {(e.type, e.value) for e in entries}
    assert (IOCType.CIDR, "10.0.0.0/8") in by_type
    assert (IOCType.DOMAIN, "corp.example") in by_type
    assert (IOCType.DOMAIN, "portal.example") in by_type
    assert (IOCType.HASH_SHA256, "b" * 64) in by_type
    assert all(e.severity == "INFO" and "whitelist" in e.tags for e in entries)


def test_whitelist_loader_csv_and_configured(tmp_path: Path):
    csv_file = tmp_path / "allow.csv"
    csv_file.write_text(
        "type,value,source,tags,severity,meta_json\n"
        'ipv4,192.168.1.10,manual,corp,MEDIUM,"{}"\n',
        encoding="utf-8",
    )

    class Cfg:
        whitelist = ["10.0.0.5", "domain:corp.example"]
        whitelist_files = [str(csv_file)]
        whitelist_dirs = []

    entries = load_configured_whitelist(Cfg())
    by_type = {(e.type, e.value) for e in entries}
    assert (IOCType.IPV4, "192.168.1.10") in by_type
    assert (IOCType.IPV4, "10.0.0.5") in by_type
    assert (IOCType.DOMAIN, "corp.example") in by_type


def test_regex_and_substring_coexist():
    matcher = IOCMatcher(
        [
            IOCEntry(type=IOCType.DOMAIN, value="evil.com", source="a"),
            IOCEntry(type=IOCType.REGEX, value=r"AKIA[0-9A-Z]{16}", source="b"),
        ]
    )
    matches = matcher.match_row({"note": "evil.com AKIAIOSFODNN7EXAMPLE"}, ["note"])
    assert len(matches) == 2


def test_load_csv(tmp_path: Path):
    csv_file = tmp_path / "iocs.csv"
    csv_file.write_text(
        "type,value,source,tags,severity,meta_json\n"
        'domain,evil-c2.com,feed1,c2,CRITICAL,"{}"\n'
        'hash_sha256,deadbeef,feed1,mware,HIGH,"{}"\n',
        encoding="utf-8",
    )
    entries = IOCLoader.load_csv(csv_file)
    assert len(entries) == 2
    assert entries[0].type == IOCType.DOMAIN
    assert entries[0].tags == ["c2"]
    assert entries[0].severity == "CRITICAL"


def test_load_misp_json(tmp_path: Path):
    misp_file = tmp_path / "misp.json"
    misp_file.write_text(
        '{"Event": [{"id": "42", "Attribute": ['
        '{"type": "domain", "value": "evil.com", "tags": "c2"},'
        '{"type": "sha256", "value": "abc"}'
        "]}]}",
        encoding="utf-8",
    )
    entries = IOCLoader.load_misp_json(misp_file)
    assert len(entries) == 2
    assert entries[0].source == "misp:/event/42"
    assert entries[1].type == IOCType.HASH_SHA256


def test_load_directory_ignores_unknown_files(tmp_path: Path):
    (tmp_path / "a.csv").write_text(
        "type,value,source,tags,severity,meta_json\ndomain,evil.com,s,,MEDIUM,\"{}\"\n",
        encoding="utf-8",
    )
    (tmp_path / "notes.txt").write_text("ignore me", encoding="utf-8")
    entries = IOCLoader.load_directory(tmp_path)
    assert len(entries) == 1


def test_ipv4_is_found_inside_text():
    matcher = IOCMatcher([IOCEntry(type=IOCType.IPV4, value="1.2.3.4", source="s")])
    assert len(matcher.match_row({"log": "src=1.2.3.4 port=443"}, ["log"])) == 1
    assert matcher.match_row({"log": "src=1.2.3.45 port=443"}, ["log"]) == []


def test_cidr_rejects_leading_zero_and_non_ascii_ipv4_tokens():
    matcher = IOCMatcher(
        [
            IOCEntry(type=IOCType.CIDR, value="192.168.0.0/16", source="s"),
            IOCEntry(type=IOCType.CIDR, value="8.0.0.0/8", source="s"),
        ]
    )
    assert matcher.match_row({"note": "host 192.168.1.20"}, ["note"])
    for text in ("192.168.01.1", "010.0.0.1", "١٩٢.168.1.1"):
        assert matcher.match_row({"note": text}, ["note"]) == []


def test_cidr_matches_addresses_inside_text():
    matcher = IOCMatcher([IOCEntry(type=IOCType.CIDR, value="10.0.0.0/8", source="s")])
    assert len(matcher.match_row({"log": "client 10.1.2.3"}, ["log"])) == 1
    assert matcher.match_row({"log": "client 11.1.2.3"}, ["log"]) == []


def test_ipv6_is_found_inside_text():
    matcher = IOCMatcher([IOCEntry(type=IOCType.IPV6, value="2001:db8::1", source="s")])
    assert len(matcher.match_row({"log": "peer 2001:db8::1 up"}, ["log"])) == 1


def test_substring_matching_is_case_insensitive():
    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="evil-c2.com", source="s")])
    matches = matcher.match_row({"note": "Beacon to EVIL-C2.COM"}, ["note"])
    assert len(matches) == 1


def test_repeated_indicator_is_reported_once_per_cell():
    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="evil.com", source="s")])
    matches = matcher.match_row({"note": "evil.com evil.com evil.com"}, ["note"])
    assert len(matches) == 1


def test_short_domain_inside_a_longer_token_is_ignored():
    # Binary noise and random identifiers used to produce hits like this.
    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="u.gy", source="s")])
    assert matcher.match_row({"note": "GIF89a;xu.gya"}, ["note"]) == []
    assert matcher.match_row({"note": "prefix-u.gy"}, ["note"]) == []


def test_domain_matches_standalone_and_in_subdomain():
    matcher = IOCMatcher([IOCEntry(type=IOCType.DOMAIN, value="evil.com", source="s")])
    assert len(matcher.match_row({"a": "visit evil.com now"}, ["a"])) == 1
    assert len(matcher.match_row({"a": "https://cdn.evil.com/x"}, ["a"])) == 1
    assert matcher.match_row({"a": "notevil.com"}, ["a"]) == []


def test_ipv6_non_canonical_form_matches():
    matcher = IOCMatcher([IOCEntry(type=IOCType.IPV6, value="2001:db8::1", source="s")])
    hits = matcher.match_row({"ip": "2001:0db8:0000:0000::1"}, ["ip"])
    assert len(hits) == 1

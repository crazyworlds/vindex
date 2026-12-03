"""Offline tests for the IOC feed downloader and parsers."""

from __future__ import annotations

import pytest

from vindex.exceptions import IOCError
from vindex.ioc.feeds import FEEDS, parse_feed, parse_text, resolve_url, write_csv
from vindex.ioc.loader import IOCLoader
from vindex.ioc.models import IOCType

URLHAUS = """# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
1,2026-12-01,http://e.example/a.bin,online,2026-12-01,malware,"emotet,loader",u/1,r
2,2026-12-01,http://e.example/a.bin,online,2026-12-01,malware,emotet,u/2,r
"""

THREATFOX = """# first_seen,ioc_id,ioc_value,ioc_type,threat_type,malware,malware_printable
"d","1","1.2.3.4:443","ip:port","botnet_cc","win.emotet","win.emotet","","",100,"","r",""
"d","2","bad.example","domain","botnet_cc","win.emotet","win.emotet","","",100,"","r",""
"d","3","d41d8cd98f00b204e9800998ecf8427e","md5_hash","payload","win.emotet","win.emotet","","",100,"","r",""
"""

FEODO = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)            #
################################################################
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2025-12-30 13:56:31","50.16.16.211","443","online","2026-03-12","QakBot"
"""

TWEETFEED = """2026-12-01 00:05:16,PhishStats,domain,borasurucukursu.com,#phishing,https://x.com/1
2026-12-01 00:06:22,Source,url,http://assetmaplewood.com,#phishing,#malware,https://x.com/2
2026-12-01 00:07:00,Source,cve,CVE-2026-1234,#cve,https://x.com/3
"""

C2INTEL_DOMAINS = """#domain,ioc
c2.example,Possible Cobalt Strike C2 Domain
"""

C2INTEL_IPS = """#ip,ioc
1.117.74.144,Possible Cobaltstrike C2 IP
"""

SPAMHAUS = """; Spamhaus DROP
1.10.16.0/20 ; SBL256894
1.19.0.0/16 ; SBL434604
"""

ET = """101.32.116.104
101.32.126.162
not-an-ip
2001:db8::1
"""

OPENPHISH = """https://phish.example/login
not-a-url
https://phish.example/login
"""


def parse_feed_for_parser(parser: str, text: str):
    return parse_text(parser, text, name="test", tags=("test",))


def test_urlhaus_url_and_domain_are_extracted():
    entries = parse_feed("urlhaus", URLHAUS)
    types = {(entry.type, entry.value) for entry in entries}
    assert (IOCType.URL, "http://e.example/a.bin") in types
    assert (IOCType.DOMAIN, "e.example") in types
    assert len(entries) == 2  # duplicates removed
    assert "emotet" in entries[0].tags


def test_threatfox_types_are_mapped():
    entries = parse_feed("threatfox", THREATFOX)
    by_value = {entry.value: entry for entry in entries}
    assert by_value["1.2.3.4"].type == IOCType.IPV4  # port stripped
    assert by_value["bad.example"].type == IOCType.DOMAIN
    assert by_value["d41d8cd98f00b204e9800998ecf8427e"].type == IOCType.HASH_MD5


def test_feodo_csv_is_parsed():
    entries = parse_feed("feodo", FEODO)
    assert len(entries) == 1
    assert entries[0].type == IOCType.IPV4
    assert entries[0].value == "50.16.16.211"
    assert "QakBot" in entries[0].tags


def test_tweetfeed_maps_supported_types_only():
    entries = parse_feed("tweetfeed", TWEETFEED)
    assert {entry.type for entry in entries} == {IOCType.DOMAIN, IOCType.URL}
    assert "phishing" in entries[0].tags


@pytest.mark.parametrize(
    ("name", "body", "expected_type"),
    [
        ("c2intel-domains", C2INTEL_DOMAINS, IOCType.DOMAIN),
        ("c2intel-ips", C2INTEL_IPS, IOCType.IPV4),
    ],
)
def test_c2intel_header_selects_type(name, body, expected_type):
    entries = parse_feed(name, body)
    assert len(entries) == 1
    assert entries[0].type == expected_type


def test_spamhaus_netblocks_become_cidr():
    entries = parse_feed("spamhaus-drop", SPAMHAUS)
    assert len(entries) == 2
    assert entries[0].type == IOCType.CIDR
    assert entries[0].value == "1.10.16.0/20"
    assert "SBL256894" in entries[0].tags


def test_plain_ip_feed_skips_invalid_lines():
    entries = parse_feed("et-compromised", ET)
    assert {entry.type for entry in entries} == {IOCType.IPV4, IOCType.IPV6}
    assert len(entries) == 3


def test_openphish_urls_are_deduped_and_split_into_domains():
    entries = parse_feed("openphish", OPENPHISH)
    values = {entry.value for entry in entries}
    assert values == {"https://phish.example/login", "phish.example"}


def test_unknown_feed_is_rejected():
    with pytest.raises(IOCError):
        parse_feed("nope", "")


def test_abusech_feed_requires_key(monkeypatch):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    with pytest.raises(IOCError, match="Auth-Key"):
        resolve_url(FEEDS["urlhaus"])
    url = resolve_url(FEEDS["urlhaus"], auth_key="secret-key")
    assert "secret-key" in url
    assert "{key}" not in url


def test_write_csv_roundtrips_through_loader(tmp_path):
    entries = parse_feed("openphish", OPENPHISH)
    path = write_csv(entries, tmp_path / "openphish.csv")
    loaded = IOCLoader.load_csv(path)
    assert {(entry.type, entry.value) for entry in loaded} == {
        (entry.type, entry.value) for entry in entries
    }


MIXED = """# mixed indicators
evil.example
1.2.3.4
10.0.0.0/8
d41d8cd98f00b204e9800998ecf8427e
"""

FILENAME_RULES = """# regex;score
\\\\usbclass\\.sys;80
\\\\adpu160\\.sys;80
"""


def test_mixed_parser_classifies_each_line():
    entries = parse_feed_for_parser("mixed", MIXED)
    types = {(entry.type, entry.value) for entry in entries}
    assert (IOCType.DOMAIN, "evil.example") in types
    assert (IOCType.IPV4, "1.2.3.4") in types
    assert (IOCType.CIDR, "10.0.0.0/8") in types
    assert (IOCType.HASH_MD5, "d41d8cd98f00b204e9800998ecf8427e") in types


def test_regex_list_parser():
    entries = parse_feed_for_parser("regex_list", FILENAME_RULES)
    assert len(entries) == 2
    assert all(entry.type == IOCType.REGEX for entry in entries)


HOSTS = """# blocklist
0.0.0.0 evil.example
127.0.0.1 bad.example
"""


def test_hosts_parser_reads_blocklist_format():
    entries = parse_feed_for_parser("hosts", HOSTS)
    values = {entry.value for entry in entries}
    assert values == {"evil.example", "bad.example"}


def test_tweetfeed_user_agent_type():
    text = (
        "2026-12-02 00:00:00,researcher,user-agent,EvilBot/2.0,#malware,https://x.test/1\n"
    )
    entries = parse_feed_for_parser("tweetfeed", text)
    assert len(entries) == 1
    assert entries[0].type == IOCType.USER_AGENT
    assert entries[0].value == "EvilBot/2.0"


USER_AGENTS = """# malicious agents
EvilBot/2.0 (Windows NT 10.0)
sqlmap/1.7.2
"""


def test_user_agents_parser_keeps_full_lines():
    entries = parse_feed_for_parser("user_agents", USER_AGENTS)
    assert [entry.value for entry in entries] == [
        "EvilBot/2.0 (Windows NT 10.0)",
        "sqlmap/1.7.2",
    ]
    assert all(entry.type == IOCType.USER_AGENT for entry in entries)


CSV_FIRST_COLUMN = """dest_nt_domain,metadata_RetrievedAt,metadata_Provider
mooo.com,2024-02-18T18:00:22.076Z,afraid.org
chickenkiller.com,2024-02-18T18:00:22.076Z,afraid.org
"""


def test_csv_first_column_skips_header_and_keeps_first_cell():
    entries = parse_feed_for_parser("csv_first_column", CSV_FIRST_COLUMN)
    assert [entry.value for entry in entries] == ["mooo.com", "chickenkiller.com"]
    assert all(entry.type == IOCType.DOMAIN for entry in entries)


def test_csv_first_column_classifies_ip_and_skips_junk():
    text = "dest_ip\n1.2.3.4\nnot-an-indicator\n"
    entries = parse_feed_for_parser("csv_first_column", text)
    assert len(entries) == 1
    assert entries[0].type == IOCType.IPV4
    assert entries[0].value == "1.2.3.4"

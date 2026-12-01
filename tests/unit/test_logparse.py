"""Tests for log line parsing."""

from __future__ import annotations

from vindex.core.logparse import detect_format, parse_line


def test_apache_combined_fields_and_aliases():
    line = (
        '1.2.3.4 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.php?x=1 HTTP/1.0" '
        '200 2326 "https://ref.example/" "sqlmap/1.7"'
    )
    fields, fmt = parse_line(line)

    assert fmt == "apache"
    assert fields["remote_addr"] == "1.2.3.4"
    assert fields["c-ip"] == "1.2.3.4"
    assert fields["method"] == "GET"
    assert fields["cs-method"] == "GET"
    assert fields["path"] == "/a.php?x=1"
    assert fields["cs-uri-stem"] == "/a.php?x=1"
    assert fields["status"] == 200
    assert fields["sc-status"] == 200
    assert fields["user_agent"].startswith("sqlmap")


def test_json_line_is_flattened_and_aliased():
    fields, fmt = parse_line(
        '{"client_ip": "1.2.3.4", "cs-uri-stem": "/x", "nested": {"a": 1}}'
    )
    assert fmt == "json"
    assert fields["client_ip"] == "1.2.3.4"
    assert fields["remote_addr"] == "1.2.3.4"
    assert fields["path"] == "/x"
    assert fields["nested"] == '{"a": 1}'


def test_syslog_line():
    fields, fmt = parse_line(
        "Jan  1 12:00:00 host sshd[123]: Failed password for root"
    )
    assert fmt == "syslog"
    assert fields["hostname"] == "host"
    assert fields["program"] == "sshd"
    assert fields["pid"] == "123"
    assert "Failed password" in fields["message"]


def test_kv_line():
    fields, fmt = parse_line('src=1.2.3.4 dst=10.0.0.1 msg="blocked request"')
    assert fmt == "kv"
    assert fields["src"] == "1.2.3.4"
    assert fields["msg"] == "blocked request"


def test_raw_line_keeps_message():
    fields, fmt = parse_line("plain message")
    assert fmt == "raw"
    assert fields["message"] == "plain message"
    assert fields["line"] == "plain message"


def test_detect_format_prefers_json():
    assert detect_format('{"a": 1}') == "json"

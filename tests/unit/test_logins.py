"""Tests for on-demand login extraction and standalone login reports."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime

from typer.testing import CliRunner

from vindex.cli import app
from vindex.core.logins import (
    collect_login_events,
    extract_login_event,
    split_choices,
    summarize_login_events,
)
from vindex.core.logparse import parse_line
from vindex.output.login_report import (
    LOGIN_CSV_FIELDS,
    infer_report_format,
    render_login_csv,
    render_login_html,
    render_login_json,
    write_login_report,
)


def _fortigate_line(*pairs: str) -> str:
    body = " ".join(pairs)
    return f"<189>date=2026-12-19 time=10:00:00 {body}"


def test_fortigate_admin_and_vpn_logins(tmp_path):
    log = tmp_path / "fortigate.log"
    log.write_text(
        "\n".join(
            [
                _fortigate_line(
                    'devname="FGT1"',
                    'logid="0100032001"',
                    'type="event"',
                    'subtype="system"',
                    'logdesc="Admin login successful"',
                    'action="login"',
                    'status="success"',
                    'user="admin"',
                    "srcip=10.0.0.5",
                ),
                _fortigate_line(
                    'devname="FGT1"',
                    'logid="0100032002"',
                    'type="event"',
                    'subtype="system"',
                    'logdesc="Admin login failed"',
                    'action="login"',
                    'status="failure"',
                    'user="admin"',
                    "srcip=203.0.113.9",
                ),
                _fortigate_line(
                    'devname="FGT1"',
                    'logid="0100032003"',
                    'type="event"',
                    'subtype="system"',
                    'logdesc="Admin logout"',
                    'action="logout"',
                    'status="success"',
                    'user="admin"',
                    "srcip=10.0.0.5",
                ),
                _fortigate_line(
                    'devname="FGT1"',
                    'logid="0101039943"',
                    'type="event"',
                    'subtype="vpn"',
                    'action="tunnel-up"',
                    'tunneltype="ssl"',
                    'user="alice"',
                    "remip=203.0.113.10",
                ),
                _fortigate_line(
                    'devname="FGT1"',
                    'logid="0101039943"',
                    'type="event"',
                    'subtype="vpn"',
                    'action="ssl-login-fail"',
                    'user="bob"',
                    "remip=203.0.113.11",
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = collect_login_events([log])
    assert report.errors == []
    assert report.files_scanned == 1
    events = report.events
    assert len(events) == 5
    admin_ok, admin_fail, admin_out, vpn_ok, vpn_fail = events
    assert (admin_ok.kind, admin_ok.status, admin_ok.user) == ("admin", "success", "admin")
    assert admin_ok.host == "FGT1"
    assert admin_ok.source_ip == "10.0.0.5"
    assert admin_ok.product == "fortigate"
    assert (admin_fail.status, admin_fail.source_ip) == ("failure", "203.0.113.9")
    assert admin_out.status == "logout"
    assert (vpn_ok.kind, vpn_ok.status, vpn_ok.user) == ("vpn", "success", "alice")
    assert vpn_ok.source_ip == "203.0.113.10"
    assert vpn_ok.service == "vpn-ssl"
    assert (vpn_fail.kind, vpn_fail.status, vpn_fail.user) == ("vpn", "failure", "bob")


def test_cisco_asa_admin_and_vpn_logins():
    line = (
        "2026-12-19T10:00:00Z fw %ASA-6-605005: Login permitted from "
        "10.0.0.5/54321 to inside:10.0.0.1/ssh for user admin"
    )
    fields, fmt = parse_line(line)
    event = extract_login_event(fields, line, fmt)
    assert event is not None
    assert (event.kind, event.status, event.user) == ("admin", "success", "admin")
    assert event.source_ip == "10.0.0.5"
    assert event.service == "ssh"
    assert event.product == "cisco_asa"

    failed = (
        "2026-12-19T10:01:00Z fw %ASA-6-605004: Login denied from "
        "203.0.113.8/40000 to inside:10.0.0.1/ssh for user admin"
    )
    fields, fmt = parse_line(failed)
    event = extract_login_event(fields, failed, fmt)
    assert event is not None
    assert (event.kind, event.status) == ("admin", "failure")

    vpn = (
        "2026-12-19T10:02:00Z fw %ASA-6-113004: AAA user authentication Successful "
        ": server = 10.0.0.1 : user = vpnuser"
    )
    fields, fmt = parse_line(vpn)
    event = extract_login_event(fields, vpn, fmt)
    assert event is not None
    assert (event.kind, event.status, event.user) == ("vpn", "success", "vpnuser")
    assert event.source_ip == ""  # the AAA server address is not the client


def test_system_logins_from_syslog_and_audit():
    lines = [
        "2026-12-19T10:00:00Z host sshd[123]: Accepted publickey for root "
        "from 203.0.113.7 port 51234 ssh2",
        "2026-12-19T10:00:10Z host sshd[123]: Failed password for invalid user admin "
        "from 198.51.100.9 port 51235 ssh2",
        "2026-12-19T10:00:20Z host sshd[124]: pam_unix(sshd:session): session opened "
        "for user root(uid=0) by (uid=0)",
        "2026-12-19T10:00:30Z host sshd[124]: pam_unix(sshd:session): session closed "
        "for user root",
        "2026-12-19T10:00:40Z host systemd-logind[45]: New session 3 of user mario.",
        "2026-12-19T10:00:50Z host audit: type=USER_LOGIN msg=audit(1700000000.1:2): "
        "msg='op=login id=1000 acct=\"mario\" exe=\"/usr/sbin/sshd\" "
        "addr=203.0.113.12 terminal=ssh res=success'",
    ]
    events = []
    for line in lines:
        fields, fmt = parse_line(line)
        event = extract_login_event(fields, line, fmt, source_file="auth.log", line_no=1)
        assert event is not None, line
        events.append(event)

    assert (events[0].kind, events[0].status, events[0].user) == ("system", "success", "root")
    assert events[0].source_ip == "203.0.113.7"
    assert events[0].service == "ssh"
    assert events[0].method == "publickey"
    assert (events[1].status, events[1].user) == ("failure", "admin")
    assert events[2].status == "success" and events[2].event == "session_opened"
    assert events[3].status == "logout" and events[3].event == "session_closed"
    assert (events[4].user, events[4].event) == ("mario", "new_session")
    assert (events[5].user, events[5].source_ip, events[5].status) == (
        "mario",
        "203.0.113.12",
        "success",
    )


def test_openvpn_logins():
    lines = [
        "2026-12-19 10:23:45 203.0.113.8:54321 VERIFY OK: depth=0, CN=alice",
        "2026-12-19 10:24:00 203.0.113.8:54321 AUTH_FAILED",
        "Dec 19 10:23:45 host openvpn[123]: 203.0.113.9:54321 VERIFY ERROR: "
        "depth=0, CN=bob",
    ]
    events = []
    for line in lines:
        fields, fmt = parse_line(line)
        event = extract_login_event(fields, line, fmt)
        assert event is not None, line
        events.append(event)
    assert (events[0].kind, events[0].status, events[0].user) == ("vpn", "success", "alice")
    assert events[0].source_ip == "203.0.113.8"
    assert events[1].status == "failure"
    assert (events[2].status, events[2].user) == ("failure", "bob")


def test_checkpoint_and_generic_web_logins():
    line = (
        'time="2026-12-19T10:00:00Z" action="Log In" '
        'product="VPN-1 & FireWall-1" user="admin" src="10.0.0.5" service="https"'
    )
    fields, fmt = parse_line(line)
    event = extract_login_event(fields, line, fmt)
    assert event is not None
    assert (event.kind, event.status, event.user) == ("admin", "success", "admin")
    assert event.product == "checkpoint"

    web = (
        "Dec 19 10:25:45 pfsense php-fpm[123]: /index.php: Successful login "
        "for user 'admin' from: 10.0.0.9"
    )
    fields, fmt = parse_line(web)
    event = extract_login_event(fields, web, fmt)
    assert event is not None
    assert (event.kind, event.status, event.user, event.source_ip) == (
        "admin",
        "success",
        "admin",
        "10.0.0.9",
    )


def test_paloalto_system_login_description():
    line = (
        '1,2026/12/19 10:23:45,0123456789,SYSTEM,general,0,'
        "2026/12/19 10:23:45,unknown,10.0.0.1,10.0.0.1,0.0.0.0,0.0.0.0,"
        'rule,admin,admin,web-browsing,vsys1,trust,untrust,trust,untrust,'
        'allow,log,1234,2026/12/19 10:23:45,admin,admin,'
        '"user \'admin\' logged in from 10.0.0.5"'
    )
    fields, fmt = parse_line(line)
    event = extract_login_event(fields, line, fmt)
    assert event is not None
    assert (event.kind, event.status, event.user) == ("admin", "success", "admin")
    assert event.source_ip == "10.0.0.5"
    assert event.product == "paloalto"


def test_csv_export_collected(tmp_path):
    path = tmp_path / "fw.csv"
    path.write_text(
        "date,time,devname,logid,type,subtype,action,status,user,srcip,tunneltype\n"
        "2026-12-19,10:00:00,FGT1,0100032001,event,system,login,success,admin,10.0.0.5,\n"
        "2026-12-19,10:05:00,FGT1,0101039943,event,vpn,tunnel-up,success,alice,"
        "203.0.113.7,ssl\n",
        encoding="utf-8",
    )
    report = collect_login_events([path])
    assert report.errors == []
    assert len(report.events) == 2
    assert [event.kind for event in report.events] == ["admin", "vpn"]
    assert report.events[1].source_ip == "203.0.113.7"


def test_evtx_logon_fields():
    event = extract_login_event(
        {
            "EventID": "4624",
            "Channel": "Security",
            "Computer": "WIN1",
            "TargetUserName": "mario",
            "IpAddress": "10.0.0.9",
            "LogonType": "10",
            "SystemTime": "2026-12-19T10:00:00Z",
        },
        "",
        "evtx",
    )
    assert event is not None
    assert (event.kind, event.status, event.user) == ("system", "success", "mario")
    assert event.service == "rdp"
    assert event.method == "remoteinteractive"
    assert event.product == "windows"
    assert event.timestamp == datetime(2026, 12, 19, 10, 0, tzinfo=UTC)

    failed = extract_login_event(
        {
            "EventID": "4625",
            "Channel": "Security",
            "Computer": "WIN1",
            "TargetUserName": "admin",
            "IpAddress": "203.0.113.50",
            "LogonType": "3",
        },
        "",
        "evtx",
    )
    assert failed is not None
    assert (failed.status, failed.user) == ("failure", "admin")

    machine = extract_login_event(
        {"EventID": "4624", "Channel": "Security", "Computer": "WIN1",
         "TargetUserName": "WIN1$"},
        "",
        "evtx",
    )
    assert machine is None


def test_filters_and_summary(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(
        "\n".join(
            [
                "2026-12-19T10:00:00Z host sshd[1]: Accepted password for alice "
                "from 10.0.0.5 port 1000 ssh2",
                "2026-12-19T10:00:01Z host sshd[1]: Failed password for alice "
                "from 203.0.113.7 port 1001 ssh2",
                "2026-12-20T10:00:00Z host sshd[1]: Accepted publickey for root "
                "from 203.0.113.8 port 1002 ssh2",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    all_events = collect_login_events([path]).events
    summary = summarize_login_events(all_events)
    assert summary["total"] == 3
    assert summary["success"] == 2 and summary["failure"] == 1
    assert summary["by_kind"]["system"]["total"] == 3
    assert summary["accounts"][0]["user"] == "alice"
    assert summary["accounts"][0]["failure"] == 1
    assert {source["ip"] for source in summary["sources"]} == {
        "10.0.0.5",
        "203.0.113.7",
        "203.0.113.8",
    }

    filtered = collect_login_events(
        [path],
        statuses={"failure"},
        since=datetime(2026, 12, 19, 0, 0, tzinfo=UTC),
        until=datetime(2026, 12, 19, 23, 59, tzinfo=UTC),
    ).events
    assert len(filtered) == 1
    assert filtered[0].status == "failure" and filtered[0].user == "alice"

    assert split_choices(["ADMIN,vpn"], ("admin", "vpn", "system"), "kind") == {
        "admin",
        "vpn",
    }
    try:
        split_choices(["bogus"], ("admin", "vpn", "system"), "kind")
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("invalid choice must raise")


def _sample_events(tmp_path):
    path = tmp_path / "login.log"
    path.write_text(
        "2026-12-19T10:00:00Z host sshd[1]: Accepted password for <b>alice</b> "
        "from 10.0.0.5 port 1000 ssh2\n",
        encoding="utf-8",
    )
    return collect_login_events([path]).events


def test_reports_csv_json_html_and_escaping(tmp_path):
    events = _sample_events(tmp_path)
    summary = summarize_login_events(events)

    csv_text = render_login_csv(events)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert list(rows[0].keys()) == LOGIN_CSV_FIELDS
    assert rows[0]["kind"] == "system" and rows[0]["user"] == "<b>alice</b>"

    payload = json.loads(render_login_json(events, summary=summary, target="logs"))
    assert payload["target"] == "logs"
    assert payload["summary"]["total"] == 1
    assert payload["events"][0]["source_ip"] == "10.0.0.5"

    html = render_login_html(events, summary=summary, target="logs", title="Test")
    assert "Test" in html
    assert "&lt;b&gt;alice&lt;/b&gt;" in html
    assert "<b>alice</b>" not in html
    assert "eventSearch" in html and "kindFilter" in html
    assert "Showing 1 of 1 events" in html

    truncated = render_login_html(events, summary=summary, max_events=0)
    assert "unlimited" not in truncated
    assert "Login events" in truncated

    out = write_login_report(tmp_path / "report.json", events, target="logs")
    assert out[0].suffix == ".json" and out[1] == "json"
    assert json.loads(out[0].read_text(encoding="utf-8"))["summary"]["total"] == 1
    assert infer_report_format("report.unknown", "html") == "html"
    assert infer_report_format("report.CSV") == "csv"


def test_cli_logins_writes_reports(tmp_path):
    log = tmp_path / "fortigate.log"
    log.write_text(
        _fortigate_line(
            'devname="FGT1"',
            'logid="0100032001"',
            'type="event"',
            'subtype="system"',
            'action="login"',
            'status="success"',
            'user="admin"',
            "srcip=10.0.0.5",
        )
        + "\n"
        + _fortigate_line(
            'devname="FGT1"',
            'logid="0101039943"',
            'type="event"',
            'subtype="vpn"',
            'action="tunnel-up"',
            'tunneltype="ssl"',
            'user="alice"',
            "remip=203.0.113.7",
        )
        + "\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    html_path = tmp_path / "login.html"
    result = runner.invoke(
        app,
        ["--no-banner", "logins", str(log), "--output", str(html_path)],
    )
    assert result.exit_code == 0, result.output
    assert html_path.exists()
    html = html_path.read_text(encoding="utf-8")
    assert "admin" in html and "alice" in html
    assert "Login extraction" in result.output

    json_path = tmp_path / "vpn.json"
    result = runner.invoke(
        app,
        [
            "--no-banner",
            "logins",
            str(log),
            "--kind",
            "vpn",
            "--output",
            str(json_path),
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["summary"]["total"] == 1
    assert payload["events"][0]["kind"] == "vpn"
    assert payload["events"][0]["user"] == "alice"

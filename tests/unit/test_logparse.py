"""Tests for log line parsing."""

from __future__ import annotations

import pytest

from vindex.core.logparse import _normalize_sql_text, detect_format, parse_line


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


def test_apache_path_decoded_normalises_url_encoding():
    line = (
        '1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] '
        '"GET /search?q=select%2F%2A%2A%2Fcase%20when HTTP/1.0" '
        '200 10 "-" "Mozilla/5.0"'
    )
    fields, _fmt = parse_line(line)

    assert fields["path"] == "/search?q=select%2F%2A%2A%2Fcase%20when"
    assert fields["path_decoded"] == "/search?q=select/**/case when"
    assert fields["path_sql"] == "/search?q=select case when"


def test_apache_user_agent_sql_normalisation():
    line = (
        '1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] '
        '"GET / HTTP/1.0" 200 10 "-" '
        '"Mozilla/5.0 (SELECT%2F%2A%2A%2FCASE%20WHEN%201=1 THEN 1 END)"'
    )
    fields, _fmt = parse_line(line)

    assert fields["user_agent"].startswith("Mozilla/5.0")
    assert fields["user_agent_sql"] == (
        "mozilla/5.0 (select case when 1=1 then 1 end)"
    )


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        (
            "/?id=1%2527%2520OR%25201%253D1",
            "/?id=1' or 1=1",
        ),
        (
            "/?id=1%20/*!50000UNION*/%20/*!50000SELECT*/%20x%20FROM%20y",
            "/?id=1 union select x from y",
        ),
        (
            "/?id=1%20UN/**/ION%20SEL/**/ECT%20username/**/FROM%20users",
            "/?id=1 union select username from users",
        ),
        (
            "/?id=1%20%u0055NION%20%u0053ELECT%20x",
            "/?id=1 union select x",
        ),
        (
            "/?id=1%20AND%20%S%L%E%E%P%28%35%29",
            "/?id=1 and sleep(5)",
        ),
        (
            "/?id=1%EF%BC%87%20OR%20&#x31;=1",
            "/?id=1' or 1=1",
        ),
        (
            "/?id=1%27%01OR%01%271%27=%271",
            "/?id=1' or '1'='1",
        ),
    ],
)
def test_normalize_sql_text_undoes_tamper_encodings(raw, normalized):
    assert _normalize_sql_text(raw) == normalized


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


def test_audit_line():
    fields, fmt = parse_line(
        'type=SYSCALL msg=audit(1700000000.123:456): arch=c000003e syscall=59 '
        'success=yes exit=0 ppid=1234 pid=5678 auid=1000 uid=0 comm="bash" '
        'exe="/usr/bin/bash" key="audit_rules"'
    )
    assert fmt == "audit"
    assert fields["audit_type"] == "SYSCALL"
    assert fields["syscall"] == "59"
    assert fields["comm"] == "bash"
    assert fields["exe"] == "/usr/bin/bash"
    assert fields["key"] == "audit_rules"
    assert detect_format('type=EXECVE msg=audit(1.2:3): argc=1') == "audit"


def test_mail_postfix_line():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host postfix/smtpd[1234]: NOQUEUE: reject: RCPT from unknown[10.0.0.1]"
    )
    assert fmt == "mail"
    assert fields["program"] == "postfix/smtpd"
    assert fields["status"] == "reject"


def test_mail_exim_line():
    fields, fmt = parse_line(
        "2026-12-19 10:23:45 1abcde-000123-AB <= user@example.com H=host P=esmtp S=1234"
    )
    assert fmt == "mail"
    assert fields["program"] == "exim"
    assert fields["queue_id"] == "1abcde-000123-AB"


def test_firewall_ufw_line():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host kernel: [UFW BLOCK] IN=eth0 OUT= "
        "MAC=aa:bb:cc:dd:ee:ff SRC=10.0.0.1 DST=10.0.0.2 LEN=60 PROTO=TCP SPT=12345 DPT=22"
    )
    assert fmt == "firewall"
    assert fields["action"] == "UFW BLOCK"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["dst_ip"] == "10.0.0.2"
    assert fields["src_port"] == "12345"
    assert fields["dst_port"] == "22"
    assert fields["protocol"] == "TCP"
    assert fields["interface_in"] == "eth0"


def test_dhcp_line():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host dhcpd: DHCPACK on 10.0.0.5 to 00:11:22:33:44:55 (host1) via eth0"
    )
    assert fmt == "dhcp"
    assert fields["action"] == "DHCPACK"
    assert fields["client_ip"] == "10.0.0.5"
    assert fields["mac"] == "00:11:22:33:44:55"
    assert fields["interface"] == "eth0"


def test_dns_bind_line():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host named[1234]: client 10.0.0.1#54321 (example.com): "
        "query: example.com IN A + (10.0.0.2)"
    )
    assert fmt == "dns"
    assert fields["client_ip"] == "10.0.0.1"
    assert fields["query"] == "example.com"
    assert fields["query_type"] == "A"


def test_apache_error_line():
    fields, fmt = parse_line(
        "[Tue Dec 19 10:23:45.123456 2026] [ssl:warn] [pid 1234:tid 5678] "
        "[client 10.0.0.1:443] AH01909: RSA certificate configured"
    )
    assert fmt == "web_error"
    assert fields["level"] == "warn"
    assert fields["client_ip"] == "10.0.0.1"
    assert fields["code"] == "AH01909"


def test_nginx_error_line():
    fields, fmt = parse_line(
        '2026/12/19 10:23:45 [warn] 1234#5678: *1 client 10.0.0.1 closed '
        'keepalive connection, server: example.com, request: "GET / HTTP/1.1"'
    )
    assert fmt == "nginx_error"
    assert fields["level"] == "warn"
    assert fields["client_ip"] == "10.0.0.1"
    assert fields["server"] == "example.com"


def test_iso_syslog_line():
    fields, fmt = parse_line(
        "2026-12-13T00:55:02.020464+01:00 host CRON[661271]: "
        "pam_unix(cron:session): session opened for user root"
    )
    assert fmt == "syslog"
    assert fields["timestamp"].startswith("2026-12-13T00:55:02")
    assert fields["hostname"] == "host"
    assert fields["program"] == "CRON"
    assert fields["pid"] == "661271"
    assert "session opened" in fields["message"]


def test_iso_syslog_routes_firewall():
    fields, fmt = parse_line(
        "2026-12-13T00:53:20.069559+01:00 host kernel: [UFW BLOCK] "
        "IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=TCP SPT=1234 DPT=22"
    )
    assert fmt == "firewall"
    assert fields["action"] == "UFW BLOCK"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["dst_port"] == "22"


def test_iso_syslog_routes_mail():
    fields, fmt = parse_line(
        "2026-12-13T00:55:02.020464+01:00 host postfix/smtpd[1234]: "
        "NOQUEUE: reject: RCPT from unknown[10.0.0.1]"
    )
    assert fmt == "mail"
    assert fields["program"] == "postfix/smtpd"
    assert fields["status"] == "reject"


def test_exim_queue_run_line():
    fields, fmt = parse_line("2026-12-19 00:19:00 Start queue run: pid=1096458")
    assert fmt == "mail"
    assert fields["program"] == "exim"
    assert "Start queue run" in fields["message"]


def test_exim_delivery_line():
    fields, fmt = parse_line(
        "2026-12-14 02:51:03 1xcvDT-000000090Rh-30MX => user "
        "<root@example.com> R=local_user T=mail_spool"
    )
    assert fmt == "mail"
    assert fields["queue_id"] == "1xcvDT-000000090Rh-30MX"
    assert fields["mail_to"] == "user <root@example.com>"
    assert fields["status"] == "sent"


def test_samba_header_line():
    fields, fmt = parse_line(
        "[2026/08/24 14:45:16.263466,  0] source3/smbd/server.c:2124(main)"
    )
    assert fmt == "samba"
    assert fields["level"] == "0"
    assert fields["source"] == "source3/smbd/server.c:2124(main)"


def test_postgres_line():
    fields, fmt = parse_line(
        '2026-12-19 20:30:21.049 CET [3762382] ERROR:  relation "x" does not exist'
    )
    assert fmt == "postgres"
    assert fields["pid"] == "3762382"
    assert fields["level"] == "ERROR"
    assert 'relation "x"' in fields["message"]


def test_mysql_error_line():
    fields, fmt = parse_line(
        "2026-12-19T10:23:45.123456Z 0 [ERROR] [MY-010119] Aborting"
    )
    assert fmt == "mysql"
    assert fields["thread"] == "0"
    assert fields["level"] == "ERROR"


def test_clamav_line():
    fields, fmt = parse_line(
        "Mon Dec 14 00:17:28 2026 -> ClamAV update process started"
    )
    assert fmt == "clamav"
    assert "ClamAV update" in fields["message"]


def test_pylog_line():
    fields, fmt = parse_line(
        "2026-12-01 06:45:26,683 INFO Avvio dello script degli aggiornamenti"
    )
    assert fmt == "pylog"
    assert fields["level"] == "INFO"
    assert "Avvio" in fields["message"]


def test_dpkg_lines():
    fields, fmt = parse_line(
        "2026-12-01 06:45:32 upgrade assetfinder:amd64 0.1.1-1+b12 0.1.1-1+b13"
    )
    assert fmt == "dpkg"
    assert fields["action"] == "upgrade"
    assert fields["package"] == "assetfinder:amd64"
    assert fields["old_version"] == "0.1.1-1+b12"
    assert fields["new_version"] == "0.1.1-1+b13"

    fields, fmt = parse_line(
        "2026-12-01 06:45:32 status half-configured assetfinder:amd64 0.1.1-1+b12"
    )
    assert fmt == "dpkg"
    assert fields["status_word"] == "half-configured"
    assert fields["package"] == "assetfinder:amd64"


def test_squid_native_line():
    fields, fmt = parse_line(
        "1700000000.123    45 10.0.0.1 TCP_MISS/200 12345 GET "
        "http://example.com/path - HIER_DIRECT/93.184.216.34 text/html"
    )
    assert fmt == "squid"
    assert fields["client_ip"] == "10.0.0.1"
    assert fields["cache_result"] == "TCP_MISS"
    assert fields["status"] == 200
    assert fields["method"] == "GET"
    assert fields["path"] == "/path"
    assert fields["host"] == "example.com"
    assert fields["bytes"] == 12345


def test_haproxy_http_line():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host haproxy[1234]: 10.0.0.1:54321 "
        "[19/Dec/2026:10:23:45.123] frontend backend/server 0/0/0/0/0 "
        '200 1234 567 - - ---- 1/1/0/0/0 0/0 "GET /path HTTP/1.1"'
    )
    assert fmt == "haproxy"
    assert fields["client_ip"] == "10.0.0.1"
    assert fields["client_port"] == "54321"
    assert fields["status"] == 200
    assert fields["method"] == "GET"
    assert fields["path"] == "/path"


def test_dnsmasq_lines():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host dnsmasq[1234]: query[A] example.com from 10.0.0.1"
    )
    assert fmt == "dnsmasq"
    assert fields["dns_action"] == "query"
    assert fields["query_type"] == "A"
    assert fields["query"] == "example.com"
    assert fields["client_ip"] == "10.0.0.1"

    fields, fmt = parse_line(
        "2026-12-13T00:55:02+01:00 host dnsmasq-dhcp[1234]: "
        "DHCPACK(eth0) 192.168.0.80 04:0c:ce:d1:af:18 hostpc"
    )
    assert fmt == "dnsmasq"
    assert fields["dhcp_action"] == "DHCPACK"
    assert fields["interface"] == "eth0"
    assert fields["client_ip"] == "192.168.0.80"
    assert fields["mac"] == "04:0c:ce:d1:af:18"


def test_openvpn_lines():
    fields, fmt = parse_line(
        "2026-12-19 10:23:45 1.2.3.4:54321 VERIFY OK: depth=0, CN=client1"
    )
    assert fmt == "openvpn"
    assert fields["client_ip"] == "1.2.3.4"
    assert fields["client_port"] == "54321"
    assert fields["event"] == "verify_ok"
    assert fields["common_name"] == "client1"

    fields, fmt = parse_line(
        "Dec 19 10:23:45 host openvpn[1234]: 1.2.3.4:54321 "
        "TLS Auth Error: Auth Username/Password verification failed"
    )
    assert fmt == "openvpn"
    assert fields["event"] == "tls_auth_error"


def test_cups_access_and_error_lines():
    fields, fmt = parse_line(
        'localhost - root [19/Dec/2026:00:02:57 +0100] "POST /admin/ HTTP/1.1" '
        "200 215 CUPS-Add-Modify-Printer successful-ok"
    )
    assert fmt == "cups_access"
    assert fields["remote_user"] == "root"
    assert fields["status"] == 200
    assert fields["operation"] == "CUPS-Add-Modify-Printer"
    assert fields["result"] == "successful-ok"

    fields, fmt = parse_line(
        "W [19/Dec/2026:00:02:55 +0100] No limit for Set-Printer-Attributes"
    )
    assert fmt == "cups_error"
    assert fields["level"] == "warn"


def test_apt_history_lines():
    fields, fmt = parse_line("Start-Date: 2026-12-01  06:45:31")
    assert fmt == "apt"
    assert fields["event"] == "Start-Date"
    assert fields["timestamp"] == "2026-12-01  06:45:31"

    fields, fmt = parse_line(
        "Upgrade: assetfinder:amd64 (0.1.1-1+b12, 0.1.1-1+b13), "
        "castxml:amd64 (0.8.0-1, 0.8.0-2)"
    )
    assert fmt == "apt"
    assert fields["package_count"] == 2
    assert "assetfinder:amd64" in fields["packages"]
    assert fields["new_versions"] == "0.1.1-1+b13, 0.8.0-2"


def test_generic_app_line():
    fields, fmt = parse_line(
        "2026-11-30 13:27:34.256+0000: starting up libvirt version: 12.9.0"
    )
    assert fmt == "app"
    assert fields["timestamp"].startswith("2026-11-30 13:27:34.256")
    assert "starting up libvirt" in fields["message"]


def test_aws_vpcflow_line():
    fields, fmt = parse_line(
        "2 123456789010 eni-1235b8ca123456789 172.31.16.139 172.31.16.21 "
        "20641 22 6 20 4249 1418530010 1418530070 ACCEPT OK"
    )
    assert fmt == "vpcflow"
    assert fields["src_ip"] == "172.31.16.139"
    assert fields["dst_ip"] == "172.31.16.21"
    assert fields["dst_port"] == 22
    assert fields["protocol_name"] == "TCP"
    assert fields["action"] == "ACCEPT"


def test_aws_alb_line():
    fields, fmt = parse_line(
        'http 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 '
        '192.168.131.39:2817 10.0.0.1:80 0.000 0.001 0.000 200 200 34 366 '
        '"GET http://www.example.com:80/ HTTP/1.1" "curl/7.46.0" - - '
        'arn:aws:elasticloadbalancing:us-east-2:123456789012:'
        'targetgroup/my-targets/73e2d6bc24d8a067 '
        '"Root=1-58337262-36d228ad5d99923122bbe354" "-" "-" 0 '
        '2018-07-02T22:22:48.364000Z "forward" "-" "-" "10.0.0.1:80" "200" "-" "-"'
    )
    assert fmt == "aws_alb"
    assert fields["client_ip"] == "192.168.131.39"
    assert fields["target_ip"] == "10.0.0.1"
    assert fields["status"] == 200
    assert fields["method"] == "GET"
    assert fields["host"] == "www.example.com"
    assert fields["path"] == "/"
    assert fields["user_agent"] == "curl/7.46.0"


def test_rfc5424_syslog_line():
    fields, fmt = parse_line(
        "<134>1 2026-12-19T10:23:45.123Z host app 1234 ID47 - hello world"
    )
    assert fmt == "syslog"
    assert fields["hostname"] == "host"
    assert fields["program"] == "app"
    assert fields["message"] == "hello world"


def test_pri_syslog_line():
    fields, fmt = parse_line("<34>Dec 19 10:23:45 host sshd[123]: Failed password")
    assert fmt == "syslog"
    assert fields["program"] == "sshd"
    assert "Failed password" in fields["message"]


def test_xorg_line():
    fields, fmt = parse_line("[    20.072] (EE) Failed to load module")
    assert fmt == "xorg"
    assert fields["level"] == "error"
    assert "Failed to load" in fields["message"]


def test_dmesg_kernel_timestamp_is_not_xorg():
    # Six-decimal kernel timestamps are dmesg, not Xorg; treating them as
    # Xorg enabled every Sigma keyword rule on kernel logs.
    fields, fmt = parse_line("[    0.145167] ACPI: Added _OSI(3.0 _SCP Extensions)")
    assert fmt == "raw"
    assert fields["message"].startswith("[    0.145167]")


def test_sshd_auth_fields_from_syslog():
    fields, fmt = parse_line(
        "2026-12-13T00:55:02+01:00 host sshd[123]: Accepted publickey for root "
        "from 10.0.0.1 port 2222 ssh2: RSA SHA256:abc"
    )
    assert fmt == "syslog"
    assert fields["auth_event"] == "accepted"
    assert fields["user"] == "root"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["src_port"] == "2222"
    assert fields["auth_method"] == "publickey"

    fields, fmt = parse_line(
        "Dec 19 10:23:45 host sshd[123]: Failed password for invalid user admin "
        "from 1.2.3.4 port 54321 ssh2"
    )
    assert fmt == "syslog"
    assert fields["auth_event"] == "failed"
    assert fields["user"] == "admin"
    assert fields["src_ip"] == "1.2.3.4"


def test_pam_fields_from_syslog():
    fields, fmt = parse_line(
        "2026-12-13T00:55:02.020460+01:00 host CRON[661271]: "
        "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)"
    )
    assert fmt == "syslog"
    assert fields["pam_service"] == "cron:session"
    assert fields["session_action"] == "opened"
    assert fields["user"] == "root"
    assert fields["uid"] == "0"
    assert fields["auth_event"] == "session_opened"

    fields, fmt = parse_line(
        "Dec 19 10:23:45 host sshd[123]: pam_unix(sshd:auth): "
        "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
        "rhost=10.0.0.5 user=root"
    )
    assert fmt == "syslog"
    assert fields["pam_service"] == "sshd:auth"
    assert fields["auth_event"] == "auth_failure"
    assert fields["src_ip"] == "10.0.0.5"
    assert fields["user"] == "root"


def test_sudo_and_cron_fields_from_syslog():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; "
        "COMMAND=/bin/bash -c id"
    )
    assert fmt == "syslog"
    assert fields["auth_event"] == "sudo_command"
    assert fields["user"] == "root"
    assert fields["tty"] == "pts/0"
    assert fields["command"] == "/bin/bash -c id"

    fields, fmt = parse_line(
        "Dec 19 10:23:45 host CRON[1234]: (root) CMD (run-parts /etc/cron.hourly)"
    )
    assert fmt == "syslog"
    assert fields["auth_event"] == "cron_command"
    assert fields["user"] == "root"
    assert fields["cron_command"] == "run-parts /etc/cron.hourly"
    assert fields["command"] == "run-parts /etc/cron.hourly"


def test_alternatives_line():
    fields, fmt = parse_line(
        "update-alternatives 2026-12-03 06:31:33: run with --install "
        "/usr/bin/unrar unrar /usr/bin/unrar-nonfree 40 --slave /usr/share/man/man1/x"
    )
    assert fmt == "alternatives"
    assert fields["option"] == "--install"
    assert fields["link"] == "/usr/bin/unrar"
    assert fields["name"] == "unrar"
    assert fields["path"] == "/usr/bin/unrar-nonfree"


def test_cisco_asa_lines():
    fields, fmt = parse_line(
        "<164>Dec 19 10:23:45 fw01 %ASA-4-106023: Deny tcp src outside:"
        '203.0.113.33/44231 dst inside:10.0.10.50/445 by access-group "outside_access_in"'
    )
    assert fmt == "cisco_asa"
    assert fields["platform"] == "ASA"
    assert fields["severity"] == "4"
    assert fields["msg_id"] == "106023"
    assert fields["action"] == "Deny"
    assert fields["protocol"] == "tcp"
    assert fields["src_iface"] == "outside"
    assert fields["dst_iface"] == "inside"
    assert fields["src_ip"] == "203.0.113.33"
    assert fields["src_port"] == "44231"
    assert fields["dst_ip"] == "10.0.10.50"
    assert fields["dst_port"] == "445"

    fields, fmt = parse_line(
        "%ASA-6-302013: Built inbound TCP connection 8 for outside:"
        "10.1.1.2/12523 (10.1.1.2/12523) to inside:10.1.1.1/22"
    )
    assert fmt == "cisco_asa"
    assert fields["action"] == "Built"
    assert fields["direction"] == "inbound"
    assert fields["connection_id"] == "8"
    assert fields["src_ip"] == "10.1.1.2"
    assert fields["dst_ip"] == "10.1.1.1"


def test_pfsense_filterlog_lines():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host filterlog: 1234,,,1700000000,igb0,match,block,in,4,"
        "0x0,,64,12345,0,DF,6,tcp,60,10.0.0.1,10.0.0.2,12345,22,0,S,"
        "1234567890,,64240,,mss;"
    )
    assert fmt == "pfsense"
    assert fields["action"] == "block"
    assert fields["direction"] == "in"
    assert fields["interface"] == "igb0"
    assert fields["protocol"] == "tcp"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["dst_ip"] == "10.0.0.2"
    assert fields["src_port"] == "12345"
    assert fields["dst_port"] == "22"
    assert fields["tcp_flags"] == "S"

    fields, fmt = parse_line(
        "filterlog: 5,,,1700000000,em0,match,pass,out,4,0x0,,64,0,0,none,"
        "17,udp,60,10.0.0.1,10.0.0.2,12345,53,32"
    )
    assert fmt == "pfsense"
    assert fields["action"] == "pass"
    assert fields["protocol"] == "udp"
    assert fields["dst_port"] == "53"


def test_ipv6_apache_access_line():
    fields, fmt = parse_line(
        '[2001:db8::1] - - [10/Oct/2000:13:55:36 -0700] "GET /x HTTP/1.1" 200 12'
    )
    assert fmt == "apache"
    assert fields["method"] == "GET"
    assert fields["path"] == "/x"
    assert fields["status"] == 200


def test_cups_error_allows_multiple_spaces():
    fields, fmt = parse_line("E  [19/Dec/2026:00:02:55 +0100] No limit for copies")
    assert fmt == "cups_error"
    assert fields["level"] == "error"
    assert fields["message"] == "No limit for copies"


def test_clamav_without_space_after_arrow():
    fields, fmt = parse_line("Mon Dec 14 00:17:28 2026 ->ClamAV update process started")
    assert fmt == "clamav"
    assert fields["message"] == "ClamAV update process started"


def test_pylog_with_extra_whitespace():
    fields, fmt = parse_line("2026-12-19  10:23:45,123 INFO hello")
    assert fmt == "pylog"
    assert fields["level"] == "INFO"
    assert fields["message"] == "hello"


def test_dns_line_with_tab_after_client():
    fields, fmt = parse_line(
        "Dec 19 10:23:45 host named[1]: client\t10.0.0.1#123 (x): query: x IN A"
    )
    assert fmt == "dns"
    assert fields["client_ip"] == "10.0.0.1"


def test_paloalto_traffic_line():
    fields, fmt = parse_line(
        "1,2026/12/19 10:23:45,026001234567,TRAFFIC,end,2049,"
        "2026/12/19 10:23:45,10.0.0.1,10.0.0.2,0.0.0.0,0.0.0.0,allow-web,"
        "alice,,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-forward,,"
        "12345,1,54321,443,54321,443,0x0,tcp,allow,1234,1000,234,10,"
        "2026/12/19 10:23:00,45,web-browsing"
    )
    assert fmt == "paloalto"
    assert fields["log_type"] == "TRAFFIC"
    assert fields["subtype"] == "end"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["dst_ip"] == "10.0.0.2"
    assert fields["rule_name"] == "allow-web"
    assert fields["src_user"] == "alice"
    assert fields["application"] == "ssl"
    assert fields["src_port"] == "54321"
    assert fields["dst_port"] == "443"
    assert fields["protocol"] == "tcp"
    assert fields["action"] == "allow"
    assert fields["bytes"] == "1234"


def test_kv_firewall_lines():
    fields, fmt = parse_line(
        'date=2026-12-19 time=10:23:45 devname="FortiGate-60F" logid="0000000013" '
        'type="traffic" srcip=10.0.0.1 srcport=51234 dstip=10.0.0.2 dstport=443 '
        'proto=6 action="accept"'
    )
    assert fmt == "firewall"
    assert fields["firewall_vendor"] == "fortigate"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["dst_ip"] == "10.0.0.2"
    assert fields["src_port"] == "51234"
    assert fields["dst_port"] == "443"
    assert fields["protocol"] == "TCP"
    assert fields["action"] == "accept"
    assert fields["timestamp"] == "2026-12-19 10:23:45"

    fields, fmt = parse_line(
        'action="Accept" src="10.0.0.1" dst="10.0.0.2" proto="tcp" '
        'sport="1234" dport="443" rule="1"'
    )
    assert fmt == "firewall"
    assert fields["src_ip"] == "10.0.0.1"
    assert fields["dst_ip"] == "10.0.0.2"
    assert fields["src_port"] == "1234"
    assert fields["dst_port"] == "443"


def test_json_nested_fields_are_flattened():
    fields, fmt = parse_line(
        '{"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "5.6.7.8", '
        '"dest_port": 443, "alert": {"signature": "ET MALWARE"}}'
    )
    assert fmt == "json"
    assert fields["alert"] == '{"signature": "ET MALWARE"}'
    assert fields["alert.signature"] == "ET MALWARE"
    assert fields["dst_ip"] == "5.6.7.8"
    assert fields["dst_port"] == 443


def test_apache_http_metrics_and_forwarded_for():
    line = (
        '10.0.0.1 - - [18/Feb/2026:08:28:00 +0100] '
        '"GET /admin HTTP/1.1" 403 512 "-" "UA" "203.0.113.9, 10.0.0.1"'
    )
    fields, fmt = parse_line(line)
    assert fmt == "apache"
    assert fields["http_status"] == 403
    assert fields["response_size"] == 512
    assert fields["client_ip"] == "203.0.113.9"
    assert fields["proxy_ip"] == "10.0.0.1"
    assert fields["forwarded_for"] == "203.0.113.9, 10.0.0.1"


def test_private_forwarded_for_does_not_replace_client_ip():
    line = (
        '10.0.0.1 - - [18/Feb/2026:08:28:00 +0100] '
        '"GET /admin HTTP/1.1" 200 0 "-" "UA" xff=192.168.1.9'
    )
    fields, _fmt = parse_line(line)
    assert fields["client_ip"] == "10.0.0.1"
    assert "proxy_ip" not in fields
    assert fields["forwarded_for"] == "192.168.1.9"


def test_parse_event_time_apache_and_unix_epoch():
    from datetime import UTC, datetime

    from vindex.core.logparse import parse_event_time

    fields, _fmt = parse_line(
        '10.0.0.1 - - [18/Feb/2026:08:28:00 +0100] "GET / HTTP/1.1" 200 0'
    )
    stamp = parse_event_time(fields)
    assert stamp is not None
    assert stamp.isoformat() == "2026-02-18T08:28:00+01:00"
    assert parse_event_time({"timestamp": "1700000000.123"}) == datetime(
        2023, 11, 14, 22, 13, 20, 123000, tzinfo=UTC
    )

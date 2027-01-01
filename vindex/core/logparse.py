"""Log line parsing for the log scanner.

The parsers turn one line into a flat mapping. Sigma keyword rules work on any
value, while field rules use the canonical names below plus common aliases used
by SigmaHQ web rules (``c-ip``, ``cs-method``, ``cs-uri-stem``, ...).
"""

from __future__ import annotations

import csv
import html
import ipaddress
import json
import re
import shlex
import unicodedata
from datetime import UTC, datetime, timedelta, timezone
from functools import lru_cache
from typing import Any
from urllib.parse import unquote_plus

_APACHE = re.compile(
    r'^(?P<remote_addr>\S+) (?P<ident>\S+) (?P<remote_user>\S+) '
    r'\[(?P<time_local>[^\]]+)\] "(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) (?P<body_bytes_sent>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
    r'(?P<extra>.*)$'
)
_SYSLOG = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<program>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)
# Modern rsyslog default (RSYSLOG_FileFormat): RFC 3339 timestamps, used by
# Debian/Ubuntu systemd images for syslog, auth.log, kern.log, cron.log, user.log.
_ISO_TS = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
_SYSLOG_ISO = re.compile(
    r"^(?P<timestamp>" + _ISO_TS + r")\s+"
    r"(?P<hostname>\S+)\s+(?P<program>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)
_KV = re.compile(r"""(?P<key>[A-Za-z_][\w.-]*)=("(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<bare>\S+))""")

# --- auditd / Linux Audit ---------------------------------------------------
# type=SYSCALL msg=audit(1700000000.123:456): arch=... syscall=59 ... comm="bash" exe="/usr/bin/bash"
_AUDIT_LINE = re.compile(
    r"^type=(?P<type>[A-Z_]+)\s+msg=audit\((?P<audit_msg>[^)]+)\):(?P<rest>.*)$"
)
_AUDIT_KV = re.compile(
    r"\b([A-Za-z_][\w.-]*)=(\"[^\"]*\"|'[^']*'|\S+)"
)

# --- mail (Postfix / Exim) --------------------------------------------------
# Dec 19 10:23:45 host postfix/smtpd[1234]: NOQUEUE: reject: RCPT from ...
_MAIL_PROGRAMS = (
    r"postfix(?:/\w+)?",
    r"exim\S*",
    r"smtpd?",
    r"qmgr",
    r"cleanup",
    r"pickup",
    r"trivial-rewrite",
    r"sendmail",
)
_MAIL_PROGRAM_RE = re.compile(r"^(?:" + "|".join(_MAIL_PROGRAMS) + r")$")
_MAIL_LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<program>" + "|".join(_MAIL_PROGRAMS) + r")(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)
# Exim mainlog: "2026-12-19 10:23:45 1abcde-000123-AB <= user@example.com ..."
_EXIM_LINE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<queue_id>[0-9A-Za-z]+(?:-[0-9A-Za-z]+)+|[0-9A-Za-z]{16,23})\s+"
    r"(?P<message>.*)$"
)
_EXIM_QUEUE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<message>(?:Start|End) queue run:.*)$"
)
_MAIL_QUEUE = re.compile(r"\b([0-9A-F]{6,}\.[0-9A-F]{6,})\b")
_MAIL_FROM = re.compile(r"from=<([^>]*)>")
_MAIL_TO = re.compile(r"(?:to|rcpt|orig_to)<=([^>]*)>")
_MAIL_SIZE = re.compile(r"\bsize=(\d+)\b")
_MAIL_NRCP = re.compile(r"\bnrcpt=(\d+)\b")
_MAIL_RELAY = re.compile(r"\brelay=([^\s,]+)")
_MAIL_STATUS = re.compile(r"\b(status=|deferred|bounced|sent|reject)(?:=([^\s,]+))?")

# --- firewall (iptables / nftables / ufw kernel log) ------------------------
# Dec 19 10:23:45 host kernel: [UFW BLOCK] IN=eth0 OUT= ... SRC=... DST=... SPT=... DPT=... PROTO=TCP
_FIREWALL_LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+kernel:\s*"
    r"(?:\[(?P<action>[A-Z ]+)\]\s+)?"
    r"(?P<message>.*)$"
)
_FW_KV = re.compile(
    r"\b(SRC|DST|SPT|DPT|PROTO|IN|OUT|MAC|LEN|TTL|ID|PRODUCT|TYPE)=(\S+)"
)

# --- DHCP (isc-dhcp-server / dhcpd) -----------------------------------------
# Dec 19 10:23:45 host dhcpd: DHCPACK on 10.0.0.5 to 00:11:22:33:44:55 (host1) via eth0
_DHCP_BODY = re.compile(
    r"^(?P<action>DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPRELEASE|DHCPNAK|DHCPINFORM)\b"
    r"(?P<rest>.*)$"
)
_DHCP_LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+dhcpd(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<body>(?:DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPRELEASE|DHCPNAK|DHCPINFORM)\b.*)$"
)
_DHCP_ON = re.compile(r"\bon\s+(\d{1,3}(?:\.\d{1,3}){3})")
_DHCP_TO = re.compile(r"\bto\s+(\d{1,3}(?:\.\d{1,3}){3})")
_DHCP_FROM = re.compile(r"\b(?:from|to)\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")
_DHCP_HOST = re.compile(r"\(([^)]+?)\)")
_DHCP_IFACE = re.compile(r"\bvia\s+(\S+)")

# --- DNS (Bind / named) -----------------------------------------------------
# Dec 19 10:23:45 host named[1234]: client 10.0.0.1#54321 (example.com): query: example.com IN A +
_DNS_BODY = re.compile(
    r"client\s+(?P<client_ip>\d{1,3}(?:\.\d{1,3}){3})#(?P<client_port>\d+)\s+"
    r"\((?P<query_name>[^)]+)\):\s*query:\s*(?P<qname>\S+)\s+IN\s+(?P<qtype>\S+)"
)
_DNS_LINE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?:named|bind|unbound)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<body>client\s+.*)$"
)

# --- web server error logs (Apache / Nginx) --------------------------------
# [Tue Dec 19 10:23:45.123456 2026] [ssl:warn] [pid 1234:tid 5678] [client 10.0.0.1:443] AH01909: ...
_APACHE_ERROR = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<module>[^:\]]+):(?P<level>[^\]]+)\]\s+"
    r"(?:\[pid\s+(?P<pid>\d+)(?::tid\s+(?P<tid>\d+))?\]\s+)?"
    r"(?:\[client\s+(?P<client_ip>[^\]]+)\]\s+)?"
    r"(?:(?P<code>AH\d+):\s+)?(?P<message>.*)$"
)
# 2026/12/19 10:23:45 [warn] 1234#5678: *1 message, client: 10.0.0.1, server: example.com, request: "GET / HTTP/1.1"
_NGINX_ERROR = re.compile(
    r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<level>[a-z]+)\]\s+(?P<pid>\d+)#(?P<tid>\d+):\s+"
    r"(?:\*(?P<connection>\d+)\s+)?(?P<message>.*)$"
)
_NGINX_FIELD = re.compile(
    r"(?P<key>client|server|request|upstream|host|referrer)(?:=|:\s+)\"?(?P<value>[^\",]+)"
)

# --- Samba ------------------------------------------------------------------
# [2026/08/24 14:45:16.263466,  0] source3/smbd/server.c:2124(main)
_SAMBA = re.compile(
    r"^\[(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?),\s*(?P<level>\d+)\]\s+"
    r"(?P<source>\S+)(?:\s+(?P<message>.*))?$"
)

# --- PostgreSQL -------------------------------------------------------------
# 2026-12-19 20:30:17.024 CET [3762308] ERROR:  message
_POSTGRES = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<timezone>[A-Za-z]{2,6})\s+\[(?P<pid>\d+)\]\s+"
    r"(?P<level>[^:]+):\s*(?P<message>.*)$"
)

# --- MySQL / MariaDB error log ----------------------------------------------
# 2026-12-19T10:23:45.123456Z 0 [ERROR] message
_MYSQL = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"(?P<thread>\d+)\s+\[(?P<level>[^\]]+)\]\s*(?P<message>.*)$"
)

# --- ClamAV freshclam -------------------------------------------------------
# Mon Dec 14 00:17:28 2026 -> ClamAV update process started
_CLAMAV = re.compile(
    r"^(?P<timestamp>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2}\s+\d{4})\s+->\s*(?P<message>.*)$"
)

# --- Python logging (unattended-upgrades, many Python daemons) --------------
# 2026-12-01 06:45:26,683 INFO message
_PYLOG = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d{3})\s+"
    r"(?P<level>DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|CRITICAL|FATAL)\b\s*"
    r"(?P<message>.*)$"
)

# --- dpkg -------------------------------------------------------------------
# 2026-12-01 06:45:32 upgrade assetfinder:amd64 0.1.1-1+b12 0.1.1-1+b13
_DPKG = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<action>startup|status|install|upgrade|configure|remove|purge|trigproc)\b"
    r"\s*(?P<rest>.*)$"
)

# --- RFC 5424 syslog --------------------------------------------------------
# <134>1 2026-12-19T10:23:45.123Z host app 1234 ID47 - message
_RFC5424 = re.compile(
    r"^<\d{1,3}>(?P<syslog_version>\d)\s+(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+(?P<program>\S+)\s+(?P<pid>\S+)\s+"
    r"(?P<msgid>\S+)\s+(?P<structured_data>-|(?:\[[^\]]*\])+)\s+"
    r"(?P<message>.*)$"
)
# RFC 3164 with a leading PRI: <34>Dec 19 10:23:45 host app[1]: message
_PRI_SYSLOG = re.compile(r"^<\d{1,3}>(?P<rest>.+)$")

# --- dnsmasq (DNS/DHCP) -----------------------------------------------------
# Dec 19 10:23:45 host dnsmasq[1234]: query[A] example.com from 10.0.0.1
# Dec 19 10:23:45 host dnsmasq-dhcp[1234]: DHCPACK(eth0) 192.168.0.80 04:0c:ce:d1:af:18 host
_DNSMASQ_QUERY = re.compile(
    r"^(?P<action>query|forwarded|reply|cached|config|validation|error|warning)\b"
    r"(?:\[(?P<query_type>[^\]]+)\])?\s*(?P<rest>.*)$"
)
_DNSMASQ_QUERY_FROM = re.compile(r"^(?P<query>\S+)\s+from\s+(?P<client_ip>\S+)")
_DNSMASQ_QUERY_TO = re.compile(r"^(?P<query>\S+)\s+to\s+(?P<server>\S+)")
_DNSMASQ_ANSWER = re.compile(r"^(?P<query>\S+)\s+is\s+(?P<answer>.*)$")
_DNSMASQ_DHCP = re.compile(
    r"^(?P<dhcp_action>DHCP[A-Z]+)\((?P<interface>[^)]+)\)\s+"
    r"(?P<client_ip>\S+)\s+(?P<mac>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"
    r"(?:\s+(?P<host>\S+))?"
)

# --- Squid native access log ------------------------------------------------
# 1700000000.123 45 10.0.0.1 TCP_MISS/200 12345 GET http://example.com/ - HIER_DIRECT/1.2.3.4 text/html
_SQUID = re.compile(
    r"^(?P<timestamp>\d{9,}\.\d+)\s+(?P<duration>\d+)\s+"
    r"(?P<client_ip>\S+)\s+(?P<cache_result>[A-Z_]+)/(?P<status_code>\d{3})\s+"
    r"(?P<bytes>\d+|-)\s+(?P<method>[A-Z]+|-)\s+(?P<url>\S+)\s+"
    r"(?P<user>\S+)\s+(?P<hierarchy>\S+)(?:\s+(?P<content_type>\S+))?"
)
_SQUID_URL = re.compile(r"^(?P<scheme>[a-zA-Z]+)://(?P<host>[^/:]+)(?::\d+)?(?P<path>/.*)?$")

# --- HAProxy HTTP log format ------------------------------------------------
# client_ip:port [date] frontend backend/server timers status bytes ... "GET / HTTP/1.1"
_HAPROXY = re.compile(
    r"^(?P<client_ip>\S+):(?P<client_port>\d+)\s+\[(?P<accept_date>[^\]]+)\]\s+"
    r"(?P<frontend>\S+)\s+(?P<backend>[^/\s]+)/(?P<server>\S+)\s+"
    r"(?P<timers>\S+)\s+(?P<status>\d{3})\s+(?P<bytes_read>\S+)"
    r"(?P<rest>.*)$"
)
_HTTP_REQUEST = re.compile(
    r'"(?P<request>(?:[A-Z]+ \S+ HTTP/[^"]+|-))"'
)

# --- OpenVPN ----------------------------------------------------------------
# 2026-12-19 10:23:45 1.2.3.4:54321 VERIFY OK: depth=0, CN=client
_OPENVPN_APP = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<client_endpoint>\d{1,3}(?:\.\d{1,3}){3}:\d+)\s+(?P<message>.*)$"
)
_OPENVPN_EVENTS = (
    ("VERIFY OK", "verify_ok"),
    ("VERIFY ERROR", "verify_error"),
    ("VERIFY failed", "verify_error"),
    ("TLS Auth Error", "tls_auth_error"),
    ("Initial packet", "initial_packet"),
    ("Peer Connection Initiated", "peer_connection_initiated"),
    ("PUSH: Received control message", "push_request"),
    ("SENT CONTROL", "sent_control"),
    ("Auth failed", "auth_failed"),
    ("AUTH_FAILED", "auth_failed"),
)

# --- CUPS -------------------------------------------------------------------
# localhost - root [19/Dec/2026:00:02:57 +0100] "POST /admin/ HTTP/1.1" 200 215 CUPS-Add-Modify-Printer successful-ok
_CUPS_ACCESS = re.compile(
    r'^(?P<remote_addr>\S+) (?P<ident>\S+) (?P<remote_user>\S+) '
    r'\[(?P<time_local>[^\]]+)\] "(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) (?P<body_bytes_sent>\S+) '
    r'(?P<operation>-|[A-Za-z][\w-]*) (?P<result>-|[A-Za-z][\w.-]*)\s*$'
)
# W [19/Dec/2026:00:02:55 +0100] No limit for ...
_CUPS_ERROR = re.compile(
    r"^(?P<level>[A-Z])\s+\[(?P<timestamp>[^\]]+)\]\s+(?P<message>.*)$"
)

# --- apt history / term.log -------------------------------------------------
# Start-Date: 2026-12-01  06:45:31 / Commandline: ... / Upgrade: pkg (old, new)
_APT_HISTORY = re.compile(
    r"^(?P<event>Start-Date|End-Date|Commandline|Install|Upgrade|Remove|Purge|"
    r"Automatic-Reboot|Log started|Log ended):\s*(?P<value>.*)$"
)

# --- generic application logs ----------------------------------------------
# 2026-11-30 13:27:34.256+0000: starting up libvirt version ... / 2026-01-19 15:20:18.934 SoftEther...
_APP_LOG = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?):?\s+(?P<message>.*)$"
)

# --- AWS VPC Flow Logs (default v2 format) ----------------------------------
# 2 123456789010 eni-1235b8ca123456789 172.31.16.139 172.31.16.21 20641 22 6 20 4249 1418530010 1418530070 ACCEPT OK
_VPCFLOW = re.compile(
    r"^(?P<version>\d+)\s+(?P<account_id>\d+)\s+(?P<interface_id>eni-\S+)\s+"
    r"(?P<src_ip>\S+)\s+(?P<dst_ip>\S+)\s+(?P<src_port>\d+|-)\s+"
    r"(?P<dst_port>\d+|-)\s+(?P<protocol>\d+|-)\s+(?P<packets>\d+|-)\s+"
    r"(?P<bytes>\d+|-)\s+(?P<start>\d+|-)\s+(?P<end>\d+|-)\s+"
    r"(?P<action>ACCEPT|REJECT|-)\s+(?P<log_status>OK|NODATA|SKIPDATA)$"
)
_PROTO_NAMES = {"1": "ICMP", "6": "TCP", "17": "UDP"}

# --- AWS Application Load Balancer access logs ------------------------------
# http 2018-07-02T22:23:00.186641Z app/my-lb/50dc... 192.168.1.1:2817 10.0.0.1:80 ...
_ALB_TYPES = frozenset({"http", "https", "h2", "grpcs", "ws", "wss"})
_ALB_PREFIX = re.compile(
    r"^(?P<type>http|https|h2|grpcs|ws|wss)\s+"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+"
    r"\S+:\d+\s+\S+\s+"
)

# --- Xorg -------------------------------------------------------------------
# [    20.072] (--) Log file renamed from ...
# Kernel dmesg timestamps use microseconds ([    0.000000]) and must not be
# mistaken for Xorg logs: running Sigma keyword/negation rules against dmesg
# produces false positives (RDP listener, SQL query, Cisco commands).
_XORG = re.compile(r"^\[\s*(?P<timestamp>\d+\.\d{1,5})\]\s*(?P<message>.*)$")

# --- update-alternatives ----------------------------------------------------
# update-alternatives 2026-12-03 06:31:33: run with --install ...
_ALTERNATIVES = re.compile(
    r"^(?P<program>update-alternatives)\s+"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}):\s*(?P<message>.*)$"
)

# --- SSH / sudo / cron auth enrichment (syslog messages) --------------------
_SSHD_ACCEPTED = re.compile(
    r"^Accepted (?P<auth_method>\S+) for (?P<user>\S+) from (?P<ip>\S+) "
    r"port (?P<port>\d+)"
)
_SSHD_FAILED = re.compile(
    r"^Failed (?P<auth_method>\S+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSHD_INVALID = re.compile(
    r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?"
)
_SSHD_DISCONNECT = re.compile(
    r"^(?:Connection closed by|Disconnected from)(?: authenticating user| invalid user| user)?\s*"
    r"(?P<user>\S+)?\s*(?:from\s+)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)
_PAM_SESSION = re.compile(
    r"pam_unix\((?P<pam_service>[^)]+)\):\s+session (?P<session_action>opened|closed) "
    r"for user (?P<user>[^\s(]+)(?:\(uid=(?P<uid>\d+)\))?"
)
_PAM_FAILURE = re.compile(
    r"pam_unix\((?P<pam_service>[^)]+)\):\s+authentication failure;"
    r".*?(?:\buser=(?P<user>\S+))?"
)
_SUDO_COMMAND = re.compile(
    r"^\s*(?P<invoker>\S+)\s*:\s*TTY=(?P<tty>[^;]+)\s*;\s*"
    r"PWD=(?P<pwd>[^;]+)\s*;\s*USER=(?P<target>\S+)\s*;\s*"
    r"COMMAND=(?P<command>.*)$"
)
_CRON_CMD = re.compile(
    r"^\((?P<user>[^)]+)\)\s+(?P<cron_event>CMD)\s+\((?P<command>.*)\)\s*$"
)

# --- Cisco ASA / FTD / PIX ------------------------------------------------
# <164>Dec 19 10:23:45 fw01 %ASA-4-106023: Deny tcp src outside:1.2.3.4/44231 dst inside:10.0.0.2/445 ...
_CISCO_HEADER = re.compile(
    r"^%(?P<platform>ASA|FTD|PIX)-(?P<severity>\d)-(?P<msg_id>\d+):\s*(?P<body>.*)$"
)
_CISCO_PROG = re.compile(
    r"^%(?P<platform>ASA|FTD|PIX)-(?P<severity>\d)-(?P<msg_id>\d+)$"
)
_CISCO_DENY = re.compile(
    r"^(?P<action>Deny|Permit)\s+(?P<protocol>\S+)\s+"
    r"src\s+(?P<src_iface>.+?):(?P<src_ip>[^/\s]+)(?:/(?P<src_port>\d+))?\s+"
    r"dst\s+(?P<dst_iface>.+?):(?P<dst_ip>[^/\s]+)(?:/(?P<dst_port>\d+))?"
    r"(?P<rest>.*)$"
)
_CISCO_CONN = re.compile(
    r"^(?P<action>Built|Teardown)\s+(?P<direction>inbound|outbound)\s+"
    r"(?P<protocol>\S+)\s+connection\s+(?P<connection_id>\d+)\s+for\s+"
    r"(?P<src_iface>.+?):(?P<src_ip>[^/\s]+)/(?P<src_port>\d+)\b.*?"
    r"\bto\s+(?P<dst_iface>.+?):(?P<dst_ip>[^/\s]+)/(?P<dst_port>\d+)\b"
)
_CISCO_SEVERITY = {
    "0": "emergencies",
    "1": "alert",
    "2": "critical",
    "3": "errors",
    "4": "warnings",
    "5": "notifications",
    "6": "informational",
    "7": "debugging",
}

# --- Palo Alto PAN-OS syslog CSV --------------------------------------------
_PAN_TYPES = frozenset(
    {
        "TRAFFIC", "THREAT", "SYSTEM", "CONFIG", "HIP-MATCH", "IP-TAG",
        "USER-ID", "URL", "DATA", "WILDFIRE", "DECRYPTION", "TUNNEL",
        "AUTH", "GTP", "CORRELATION",
    }
)
_PAN_TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}$")

_ALIASES: dict[str, tuple[str, ...]] = {
    "remote_addr": ("src_ip", "c-ip", "client_ip", "ClientIP", "ip"),
    "method": ("cs-method", "http_method", "request_method"),
    "path": ("uri", "cs-uri-stem", "request_uri", "url", "request_url"),
    "status": ("sc-status", "status_code", "response_status"),
    "user_agent": (
        "http_user_agent",
        "cs-user-agent",
        "cs(User-Agent)",
        "c-useragent",
        "useragent",
    ),
    "referer": ("cs-referer", "referrer", "http_referer"),
    "body_bytes_sent": ("bytes", "sc-bytes", "size", "bytes_read", "sent_bytes"),
    # Linux Audit
    "audit_type": ("type",),
    "pid": ("process_id",),
    "ppid": ("parent_pid",),
    "uid": ("user_id",),
    "auid": ("audit_user_id",),
    "comm": ("process_name", "command"),
    "exe": ("process_executable", "executable"),
    "key": ("audit_key",),
    # network / firewall / proxy / IDS
    "src_ip": (
        "sourceip",
        "source_ip",
        "client_ip",
        "id.orig_h",
        "orig_h",
        "srcip",
        "src",
        "srcaddr",
        "sourceIPAddress",
        "IpAddress",
    ),
    "dst_ip": (
        "destinationip",
        "destination_ip",
        "dest_ip",
        "id.resp_h",
        "resp_h",
        "dstip",
        "dst",
        "dstaddr",
    ),
    "src_port": (
        "sourceport",
        "source_port",
        "sport",
        "id.orig_p",
        "orig_p",
        "srcport",
    ),
    "dst_port": (
        "destinationport",
        "destination_port",
        "dport",
        "dest_port",
        "id.resp_p",
        "resp_p",
        "dstport",
    ),
    "protocol": ("proto",),
    "interface_in": ("in", "input_interface"),
    "interface_out": ("out", "output_interface"),
    "mac": ("mac_address", "ethernet"),
    "log_id": ("logid",),
    "policy_id": ("policyid", "rule_id"),
    "host": ("cs-host", "server_name", "domain_name"),
    "url": ("uri", "cs-uri", "request_url"),
    "http_method": ("method", "cs-method"),
    # mail
    "queue_id": ("msgid", "message_id"),
    "mail_from": ("from", "sender"),
    "mail_to": ("to", "recipient"),
    # DNS / DHCP
    "query": ("qname", "query_name", "dns_query"),
    "query_type": ("qtype", "record_type"),
    "answer": ("answers", "dns_answer"),
    # VPN
    "common_name": ("CN", "username"),
}


def _match_apache(line: str) -> tuple[re.Match[str] | None, str | None]:
    """Match a combined/access line, tolerating a leading virtual host.

    Apache virtual-host logs prefix the client address with the vhost name
    (``example.com 1.2.3.4 - - [...]``), which the plain pattern rejects. Try
    the line as-is first, then drop the first token; the dropped token is
    returned so it can be exposed as ``vhost``.
    """

    match = _APACHE.match(line)
    if match is not None:
        return match, None
    if " " in line:
        first, rest = line.split(" ", 1)
        if first and not first.startswith("["):
            match = _APACHE.match(rest)
            if match is not None:
                return match, first
    return None, None


def _is_kv_firewall(fields: dict[str, Any]) -> bool:
    """Heuristic: whether key=value fields look like a firewall syslog line."""
    if not fields:
        return False
    keys = {str(key).lower() for key in fields}
    values = {str(value).strip('"').lower() for value in fields.values()}
    if keys & {"devname", "logid", "log_type"}:
        return True
    if {"srcip", "dstip"} <= keys or {"src_ip", "dst_ip"} <= keys:
        return True
    if {"src", "dst"} <= keys and keys & {
        "action", "proto", "dport", "sport", "dpt", "spt", "policy", "rule",
    }:
        return True
    if "firewall" in values and keys & {"src", "dst", "proto"}:
        return True
    if "device" in keys and {"src_ip", "dst_ip"} <= keys:
        return True
    return False


def _route_syslog_program(program: str, message: str) -> str:
    """Pick a parser for a syslog daemon program name."""
    if _MAIL_PROGRAM_RE.match(program):
        return "mail"
    if program.startswith("dnsmasq"):
        return "dnsmasq"
    if program == "haproxy":
        return "haproxy"
    if program.startswith("openvpn"):
        return "openvpn"
    if program == "filterlog" or program.lower() == "pfsense":
        return "pfsense"
    if program.startswith(("%ASA-", "%FTD-", "%PIX-")):
        return "cisco_asa"
    if program == "dhcpd" and message.startswith("DHCP"):
        return "dhcp"
    if program in ("named", "bind", "unbound") and "query:" in message:
        return "dns"
    if program == "kernel" and len(_FW_KV.findall(message)) >= 2:
        return "firewall"
    if _is_kv_firewall(_parse_kv(message)):
        return "firewall"
    return "syslog"


def _detect_iso_syslog(line: str) -> str:
    """Classify an RFC 3339 syslog line, routing well-known daemons."""
    match = _SYSLOG_ISO.match(line)
    if match is None:
        return ""
    return _route_syslog_program(match.group("program"), match.group("message"))


def _detect_bsd_syslog(line: str) -> str:
    match = _SYSLOG.match(line)
    if match is None:
        return ""
    return _route_syslog_program(match.group("program"), match.group("message"))


def _detect_pri_syslog(line: str) -> str:
    """Detect RFC 5424 or RFC 3164 syslog with a leading ``<PRI>``."""
    rfc5424 = _RFC5424.match(line)
    if rfc5424 is not None:
        return _route_syslog_program(
            rfc5424.group("program"), rfc5424.group("message")
        )
    pri = _PRI_SYSLOG.match(line)
    if pri is None:
        return ""
    rest = pri.group("rest")
    iso = _SYSLOG_ISO.match(rest)
    if iso is not None:
        return _route_syslog_program(iso.group("program"), iso.group("message"))
    bsd = _SYSLOG.match(rest)
    if bsd is not None:
        return _route_syslog_program(bsd.group("program"), bsd.group("message"))
    return ""


def _strip_pri(line: str) -> str:
    match = re.match(r"^<\d{1,3}>", line)
    return line[match.end():] if match is not None else line


def _cisco_parts(
    line: str,
) -> tuple[dict[str, Any], str] | None:
    """Return (header fields, message body) for a Cisco ASA/FTD/PIX syslog line."""
    raw = _strip_pri(line)
    sysm = _SYSLOG.match(raw) or _SYSLOG_ISO.match(raw)
    fields: dict[str, Any] = {}
    body: str
    info: dict[str, Any]
    if sysm is not None:
        program = sysm.group("program")
        prog = _CISCO_PROG.match(program)
        if prog is not None:
            fields = {
                key: value
                for key, value in sysm.groupdict().items()
                if value is not None and key != "message"
            }
            info = prog.groupdict()
            body = sysm.group("message")
        else:
            header = _CISCO_HEADER.match(sysm.group("message"))
            if header is None:
                return None
            fields = {
                key: value
                for key, value in sysm.groupdict().items()
                if value is not None and key != "message"
            }
            info = {
                key: value
                for key, value in header.groupdict().items()
                if key != "body" and value is not None
            }
            body = header.group("body")
    else:
        header = _CISCO_HEADER.match(raw)
        if header is None:
            return None
        info = {
            key: value
            for key, value in header.groupdict().items()
            if key != "body" and value is not None
        }
        body = header.group("body")
    fields.update(info)
    if info.get("severity") is not None:
        fields["severity_name"] = _CISCO_SEVERITY.get(str(info["severity"]))
    fields["message"] = body
    return fields, body


def _parse_cisco_asa(line: str) -> dict[str, Any]:
    """Parse a Cisco ASA/FTD/PIX syslog line into flat fields."""
    parsed = _cisco_parts(line)
    if parsed is None:
        return {}
    fields, body = parsed
    match = _CISCO_DENY.match(body)
    if match is not None:
        groups = match.groupdict()
        fields["action"] = groups["action"]
        fields["protocol"] = groups["protocol"]
        fields["src_iface"] = groups["src_iface"].strip()
        fields["dst_iface"] = groups["dst_iface"].strip()
        fields["src_ip"] = groups["src_ip"]
        fields["dst_ip"] = groups["dst_ip"]
        if groups.get("src_port"):
            fields["src_port"] = groups["src_port"]
        if groups.get("dst_port"):
            fields["dst_port"] = groups["dst_port"]
        if groups.get("rest"):
            fields["details"] = groups["rest"].strip()
        return fields
    conn = _CISCO_CONN.match(body)
    if conn is not None:
        groups = conn.groupdict()
        for key in (
            "action",
            "direction",
            "protocol",
            "connection_id",
            "src_iface",
            "src_ip",
            "src_port",
            "dst_iface",
            "dst_ip",
            "dst_port",
        ):
            if groups.get(key) is not None:
                fields[key] = groups[key].strip() if isinstance(groups[key], str) else groups[key]
        return fields
    return fields


def _pfsense_parts(
    line: str,
) -> tuple[dict[str, Any], list[str], str] | None:
    """Return (header fields, CSV values, CSV body) for a pfSense filterlog line."""
    raw = _strip_pri(line)
    sysm = _SYSLOG.match(raw) or _SYSLOG_ISO.match(raw)
    fields: dict[str, Any] = {}
    body: str
    if sysm is not None:
        if sysm.group("program") not in ("filterlog", "pf"):
            return None
        fields = {
            key: value
            for key, value in sysm.groupdict().items()
            if value is not None and key != "message"
        }
        body = sysm.group("message").strip()
    elif raw.startswith("filterlog:"):
        body = raw[len("filterlog:"):].strip()
    else:
        return None
    if body.startswith("filterlog:"):
        body = body[len("filterlog:"):].strip()
    if not body:
        return None
    try:
        values = next(csv.reader([body], quotechar='"'))
    except (csv.Error, StopIteration):
        return None
    if len(values) < 17:
        return None
    if values[6] not in ("pass", "block", "match", "reject"):
        return None
    if values[7] not in ("in", "out") or values[8] not in ("4", "6"):
        return None
    if values[8] == "4" and len(values) < 20:
        return None
    return fields, values, body


def _parse_pfsense(line: str) -> dict[str, Any]:
    """Parse a pfSense/OPNsense filterlog CSV line into flat fields."""
    parsed = _pfsense_parts(line)
    if parsed is None:
        return {}
    fields, values, body = parsed
    fields.update(
        {
            "message": body,
            "rule_number": values[0],
            "sub_rule": values[1],
            "anchor": values[2],
            "tracker": values[3],
            "interface": values[4],
            "reason": values[5],
            "action": values[6],
            "direction": values[7],
            "ip_version": values[8],
        }
    )
    if values[8] == "4":
        fields.update(
            {
                "tos": values[9],
                "ecn": values[10],
                "ttl": values[11],
                "packet_id": values[12],
                "offset": values[13],
                "flags": values[14],
            }
        )
        proto_id, proto, length = values[15], values[16], values[17]
        src_ip, dst_ip = values[18], values[19]
        base = 20
    else:
        fields.update(
            {
                "class": values[9],
                "flow_label": values[10],
                "hop_limit": values[11],
            }
        )
        proto, proto_id = values[12], values[13]
        length, src_ip, dst_ip = values[14], values[15], values[16]
        base = 17
    fields.update(
        {
            "protocol_id": proto_id,
            "protocol": proto,
            "length": length,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        }
    )
    if proto_id in ("6", "17"):
        if len(values) > base + 1:
            fields["src_port"] = values[base]
            fields["dst_port"] = values[base + 1]
        if len(values) > base + 2:
            fields["data_length"] = values[base + 2]
        if proto_id == "6":
            tcp_names = (
                "tcp_flags",
                "sequence",
                "ack",
                "window",
                "urg",
                "options",
            )
            for offset, name in enumerate(tcp_names, start=3):
                if len(values) > base + offset:
                    fields[name] = values[base + offset]
    elif proto == "icmp":
        if len(values) > base:
            fields["icmp_type"] = values[base]
        if len(values) > base + 1:
            fields["icmp_details"] = values[base + 1]
    return fields


def _pan_parts(line: str) -> tuple[dict[str, Any], list[str], str] | None:
    """Return (prefix fields, CSV values, CSV body) for a PAN-OS syslog line."""
    raw = _strip_pri(line)
    match = re.search(
        r"(?:^|\s)(?P<csv>(?:[^,\s]+,)?\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2},[^,]+,)",
        raw,
    )
    if match is None:
        return None
    body = raw[match.start("csv"):].strip()
    try:
        values = next(csv.reader([body], quotechar='"'))
    except (csv.Error, StopIteration):
        return None
    if len(values) < 12:
        return None
    if not _PAN_TS.match(values[1]):
        return None
    if values[3] not in _PAN_TYPES:
        return None
    return {}, values, body


def _parse_paloalto(line: str) -> dict[str, Any]:
    """Parse a Palo Alto PAN-OS syslog CSV line into flat fields."""
    parsed = _pan_parts(line)
    if parsed is None:
        return {}
    _, values, body = parsed
    fields: dict[str, Any] = {
        "message": body,
        "receive_time": values[1],
        "serial": values[2],
        "log_type": values[3],
        "subtype": values[4],
        "config_version": values[5],
        "generated_time": values[6],
        "timestamp": values[6] or values[1],
    }
    named = {
        7: "src_ip",
        8: "dst_ip",
        9: "nat_src_ip",
        10: "nat_dst_ip",
        11: "rule_name",
        12: "src_user",
        13: "dst_user",
        14: "application",
        15: "vsys",
        16: "src_zone",
        17: "dst_zone",
        18: "inbound_if",
        19: "outbound_if",
        20: "log_action",
    }
    for index, name in named.items():
        if len(values) > index:
            fields[name] = values[index]
    if values[3] == "TRAFFIC":
        traffic = {
            22: "session_id",
            23: "repeat_count",
            24: "src_port",
            25: "dst_port",
            26: "nat_src_port",
            27: "nat_dst_port",
            28: "flags",
            29: "protocol",
            30: "action",
            31: "bytes",
        }
        for index, name in traffic.items():
            if len(values) > index:
                fields[name] = values[index]
    return fields


def detect_format(line: str) -> str:
    """Return the log format for a single line."""
    return _detect_format_with_match(line)[0]


def _detect_format_with_match(line: str) -> tuple[str, Any]:
    """Return ``(format, pre_parsed)`` so ``parse_line`` avoids re-matching.

    The cheap character/substring guards are necessary conditions of the
    corresponding regexes, so the detection result is identical to the plain
    ordered regex matching.
    """
    stripped = line.lstrip()
    if stripped.startswith("{"):
        return "json", None
    has_quote_bracket = '"' in line and "[" in line
    if has_quote_bracket and _CUPS_ACCESS.match(line):
        return "cups_access", None
    if "A" <= line[:1] <= "Z" and "[" in line and _CUPS_ERROR.match(line):
        return "cups_error", None
    if has_quote_bracket:
        apache_match, vhost = _match_apache(line)
        if apache_match is not None:
            return "apache", (apache_match, vhost)
    if line.startswith("type=") and _AUDIT_LINE.match(line):
        return "audit", None
    if "kernel:" in line:
        fw_match = _FIREWALL_LINE.match(line)
        if fw_match is not None and len(_FW_KV.findall(fw_match.group("message"))) >= 2:
            return "firewall", None
    is_iso_prefix = len(line) > 19 and line[4] == "-" and line[7] == "-"
    if (
        ("A" <= line[:1] <= "Z" and _MAIL_LINE.match(line))
        or (is_iso_prefix and (_EXIM_LINE.match(line) or _EXIM_QUEUE.match(line)))
    ):
        return "mail", None
    if "dhcpd" in line and "DHCP" in line and _DHCP_LINE.match(line):
        return "dhcp", None
    if "client" in line and _DNS_LINE.match(line):
        return "dns", None
    if line.startswith("[") and _APACHE_ERROR.match(line):
        return "web_error", None
    if len(line) > 10 and line[4] == "/" and _NGINX_ERROR.match(line):
        return "nginx_error", None
    if line.startswith("[") and _SAMBA.match(line):
        return "samba", None
    if is_iso_prefix and "[" in line and _POSTGRES.match(line):
        return "postgres", None
    if is_iso_prefix and "[" in line and _MYSQL.match(line):
        return "mysql", None
    if "->" in line and _CLAMAV.match(line):
        return "clamav", None
    if is_iso_prefix and "," in line and _PYLOG.match(line):
        return "pylog", None
    if is_iso_prefix and _DPKG.match(line):
        return "dpkg", None
    if line[:1].isdigit() and "." in line and "/" in line and _SQUID.match(line):
        return "squid", None
    if ":" in line and line.startswith(
        (
            "Start-Date:",
            "End-Date:",
            "Commandline:",
            "Install:",
            "Upgrade:",
            "Remove:",
            "Purge:",
            "Automatic-Reboot:",
            "Log started:",
            "Log ended:",
        )
    ) and _APT_HISTORY.match(line):
        return "apt", None
    if "eni-" in line and _VPCFLOW.match(line):
        return "vpcflow", None
    if line[:1] in ("h", "g", "w") and _ALB_PREFIX.match(line):
        return "aws_alb", None
    if is_iso_prefix and _OPENVPN_APP.match(line):
        return "openvpn", None
    if line.startswith("[") and _XORG.match(line):
        return "xorg", None
    if line.startswith("update-alternatives") and _ALTERNATIVES.match(line):
        return "alternatives", None
    if stripped.startswith("<"):
        pri = _detect_pri_syslog(line)
        if pri:
            return pri, None
    if is_iso_prefix:
        iso = _detect_iso_syslog(line)
        if iso:
            return iso, None
    if "A" <= line[:1] <= "Z":
        bsd = _detect_bsd_syslog(line)
        if bsd:
            return bsd, None
    if (
        ("%ASA-" in line or "%FTD-" in line or "%PIX-" in line)
        and _cisco_parts(line) is not None
    ):
        return "cisco_asa", None
    if (
        "," in line
        and ("filterlog" in line or "pf" in line)
        and _pfsense_parts(line) is not None
    ):
        return "pfsense", None
    if "," in line and "/" in line and _pan_parts(line) is not None:
        return "paloalto", None
    if "=" in line and _is_kv_firewall(_parse_kv(line)):
        return "firewall", None
    if len(line) > 19 and line[4] == "-" and _APP_LOG.match(line):
        return "app", None
    if "=" in line and len(_KV.findall(line)) >= 2:
        return "kv", None
    return "raw", None


def parse_line(line: str, fmt: str = "auto") -> tuple[dict[str, Any], str]:
    """Parse one log line and return ``(fields, detected_format)``."""

    pre_parsed: Any = None
    if fmt == "auto":
        fmt, pre_parsed = _detect_format_with_match(line)

    selected = fmt.lower()
    if selected in ("apache", "nginx", "combined"):
        fields = (
            _fields_from_apache_match(pre_parsed[0], pre_parsed[1])
            if pre_parsed is not None
            else _parse_apache(line)
        )
    elif selected == "json":
        fields = _parse_json(line)
    elif selected == "syslog":
        fields = _parse_syslog(line)
    elif selected == "kv":
        fields = _parse_kv(line)
    elif selected == "raw":
        fields = {}
    elif selected == "audit":
        fields = _parse_audit(line)
    elif selected == "mail":
        fields = _parse_mail(line)
    elif selected == "firewall":
        fields = _parse_firewall(line)
    elif selected == "dhcp":
        fields = _parse_dhcp(line)
    elif selected == "dns":
        fields = _parse_dns(line)
    elif selected == "web_error":
        fields = _parse_apache_error(line)
    elif selected == "nginx_error":
        fields = _parse_nginx_error(line)
    elif selected == "samba":
        fields = _parse_samba(line)
    elif selected == "postgres":
        fields = _parse_postgres(line)
    elif selected == "mysql":
        fields = _parse_mysql(line)
    elif selected == "clamav":
        fields = _parse_clamav(line)
    elif selected == "pylog":
        fields = _parse_pylog(line)
    elif selected == "dpkg":
        fields = _parse_dpkg(line)
    elif selected == "dnsmasq":
        fields = _parse_dnsmasq(line)
    elif selected == "haproxy":
        fields = _parse_haproxy(line)
    elif selected == "openvpn":
        fields = _parse_openvpn(line)
    elif selected == "squid":
        fields = _parse_squid(line)
    elif selected == "cups_access":
        fields = _parse_cups_access(line)
    elif selected == "cups_error":
        fields = _parse_cups_error(line)
    elif selected == "apt":
        fields = _parse_apt(line)
    elif selected == "app":
        fields = _parse_app(line)
    elif selected == "vpcflow":
        fields = _parse_vpcflow(line)
    elif selected == "aws_alb":
        fields = _parse_aws_alb(line)
    elif selected == "xorg":
        fields = _parse_xorg(line)
    elif selected == "alternatives":
        fields = _parse_alternatives(line)
    elif selected == "cisco_asa":
        fields = _parse_cisco_asa(line)
    elif selected == "pfsense":
        fields = _parse_pfsense(line)
    elif selected == "paloalto":
        fields = _parse_paloalto(line)
    else:
        raise ValueError(f"Unknown log format: {fmt}")

    # Keyword rules should always see the original line.
    fields.setdefault("message", line)
    fields.setdefault("line", line)
    _add_aliases(fields)
    return fields, selected


_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
)


def _parse_ip_candidate(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = str(value or "").strip().strip('"').strip("'")
    if not text or text.lower() in ("-", "unknown", "null"):
        return None
    if text.startswith("["):
        host = text[1:].split("]", 1)[0]
        text = host
    elif text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            text = host
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _is_private_ip(address: Any) -> bool:
    if address.version == 4 and address.is_loopback:
        return True
    if address.version == 6 and address.ipv4_mapped is not None:
        return _is_private_ip(address.ipv4_mapped)
    return any(
        address.version == network.version and address in network
        for network in _PRIVATE_NETWORKS
    )


def _first_public_forwarded_ip(value: str) -> str:
    for token in re.split(r"[\s,;]+", str(value or "")):
        if not token:
            continue
        address = _parse_ip_candidate(token)
        if address is not None and not _is_private_ip(address):
            return str(address)
    return ""


def _extract_forwarded_fields(fields: dict[str, Any], extra: str) -> None:
    """Parse optional X-Forwarded-For / real-IP columns on custom web logs.

    Custom Apache/Nginx formats often append headers after the combined log
    fields, either as ``xff=...`` / ``real_ip=...`` key-value pairs or as a
    trailing quoted field (the X-Forwarded-For list). A valid public client
    address replaces ``client_ip`` while the originating proxy address is kept
    in ``proxy_ip``.
    """

    tail = (extra or "").strip()
    if not tail:
        return
    forwarded: str | None = None
    real_ip: str | None = None
    for item in _KV.finditer(tail):
        key = item.group("key").lower().replace("_", "-")
        value = item.group("dq") or item.group("sq") or item.group("bare") or ""
        value = value.strip()
        if not value:
            continue
        if key in (
            "x-forwarded-for",
            "forwarded-for",
            "xff",
            "forwardedfor",
        ):
            forwarded = value
        elif key in ("x-real-ip", "real-ip", "realip", "realipheader"):
            real_ip = value
    if forwarded is None and real_ip is None:
        # Typical custom log: ..."referer" "user-agent" "203.0.113.5, 10.0.0.1"
        # Also accept an unquoted single value.
        candidate = tail
        if len(candidate) >= 2 and candidate[0] == candidate[-1] == '"':
            candidate = candidate[1:-1]
        tokens = re.split(r"[\s,;]+", candidate)
        if any(_parse_ip_candidate(token) is not None for token in tokens if token):
            forwarded = candidate.strip()

    if forwarded is not None:
        fields.setdefault("forwarded_for", forwarded)
    if real_ip is not None:
        fields.setdefault("real_ip", real_ip)

    selected = ""
    for candidate in (real_ip, forwarded):
        if candidate:
            selected = _first_public_forwarded_ip(candidate)
            if selected:
                break
    if not selected:
        return
    original = str(fields.get("remote_addr") or fields.get("client_ip") or "").strip()
    if original and original != selected:
        fields["proxy_ip"] = original
    fields["client_ip"] = selected
    fields["src_ip"] = selected
    fields["c-ip"] = selected


def _fields_from_apache_match(match: re.Match[str], vhost: str | None) -> dict[str, Any]:
    fields: dict[str, Any] = {
        key: value for key, value in match.groupdict().items() if value is not None
    }
    extra = fields.pop("extra", "")
    if vhost:
        fields["vhost"] = vhost
    request = fields.pop("request", "")
    parts = request.split()
    if len(parts) >= 3:
        fields["method"] = parts[0]
        fields["path"] = parts[1]
        fields["protocol"] = parts[2]
    elif parts:
        fields["path"] = parts[0]
    if "status" in fields:
        try:
            fields["status"] = int(fields["status"])
        except ValueError:
            pass
    _extract_forwarded_fields(fields, extra)
    return fields


def _parse_apache(line: str) -> dict[str, Any]:
    match, vhost = _match_apache(line)
    if match is None:
        return {}
    return _fields_from_apache_match(match, vhost)


def _parse_json(line: str) -> dict[str, Any]:
    try:
        data = json.loads(line)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {"data": data}
    fields: dict[str, Any] = {}
    for key, value in data.items():
        text_key = str(key)
        if isinstance(value, (dict, list)):
            fields[text_key] = json.dumps(value, ensure_ascii=False)
            if isinstance(value, dict):
                # Expose dotted paths for Sigma field matching (EVTX JSON
                # exports, Suricata EVE, CloudTrail, Kubernetes audit, ...).
                _json_object_fields(text_key, value, fields)
        else:
            fields[text_key] = value
    return fields


def _parse_syslog(line: str) -> dict[str, Any]:
    match = (
        _SYSLOG.match(line)
        or _SYSLOG_ISO.match(line)
        or _RFC5424.match(line)
    )
    if match is None:
        pri = _PRI_SYSLOG.match(line)
        if pri is not None:
            rest = pri.group("rest")
            match = (
                _SYSLOG.match(rest)
                or _SYSLOG_ISO.match(rest)
                or _RFC5424.match(rest)
            )
    if match is None:
        return {}
    fields = {
        key: value for key, value in match.groupdict().items() if value is not None
    }
    _enrich_syslog(fields)
    return fields


def _parse_kv(line: str) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for match in _KV.finditer(line):
        value = match.group("dq") or match.group("sq") or match.group("bare") or ""
        fields[match.group("key")] = value
    return fields


# -- service-specific parsers ------------------------------------------------


def _parse_audit(line: str) -> dict[str, Any]:
    """Parse a Linux Audit (auditd) line into flat fields."""
    match = _AUDIT_LINE.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        "audit_type": match.group("type"),
        "audit_msg": match.group("audit_msg"),
    }
    for key, value in _AUDIT_KV.findall(match.group("rest")):
        # strip surrounding quotes from quoted values
        if len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
            value = value[1:-1]
        fields[key] = value
    return fields


_EXIM_FROM = re.compile(r"<=\s+(\S+)")
_EXIM_TO = re.compile(
    r"(?:=>|\->|==)\s+([^\s=].*?)(?:\s+(?:R|T|D|H|P|S|F|X)=|\s+Completed|$)"
)
_EXIM_SIZE = re.compile(r"\bS=(\d+)\b")
_EXIM_ROUTE = re.compile(r"\bR=(\S+)")
_EXIM_TRANSPORT = re.compile(r"\bT=(\S+)")


def _parse_mail(line: str) -> dict[str, Any]:
    """Parse a Postfix/Exim mail log line into flat fields."""
    match = _MAIL_LINE.match(line)
    if match is not None:
        fields: dict[str, Any] = {
            key: value
            for key, value in match.groupdict().items()
            if value is not None and key != "rest"
        }
    else:
        exim = _EXIM_LINE.match(line)
        if exim is not None:
            fields = {
                "timestamp": exim.group("timestamp"),
                "program": "exim",
                "queue_id": exim.group("queue_id"),
                "message": exim.group("message"),
            }
        else:
            queue = _EXIM_QUEUE.match(line)
            if queue is not None:
                fields = {
                    "timestamp": queue.group("timestamp"),
                    "program": "exim",
                    "message": queue.group("message"),
                }
            else:
                iso = _SYSLOG_ISO.match(line)
                if iso is None or not _MAIL_PROGRAM_RE.match(iso.group("program")):
                    return {}
                fields = {
                    key: value
                    for key, value in iso.groupdict().items()
                    if value is not None
                }

    message = fields["message"]
    q = _MAIL_QUEUE.search(message)
    if q:
        fields.setdefault("queue_id", q.group(1))
    f = _MAIL_FROM.search(message) or _EXIM_FROM.search(message)
    if f:
        fields.setdefault("mail_from", f.group(1))
    t = _MAIL_TO.search(message) or _EXIM_TO.search(message)
    if t:
        fields.setdefault("mail_to", t.group(1).strip())
    s = _MAIL_SIZE.search(message) or _EXIM_SIZE.search(message)
    if s:
        fields["size"] = int(s.group(1))
    n = _MAIL_NRCP.search(message)
    if n:
        fields["nrcpt"] = int(n.group(1))
    r = _MAIL_RELAY.search(message) or _EXIM_ROUTE.search(message)
    if r:
        fields["relay"] = r.group(1)
    tr = _EXIM_TRANSPORT.search(message)
    if tr:
        fields["transport"] = tr.group(1)
    st = _MAIL_STATUS.search(message)
    if st:
        fields["status"] = st.group(2) or st.group(1).rstrip("=")
    elif message.lstrip().startswith(("**", "==")):
        fields.setdefault("status", "failed" if message.lstrip().startswith("**") else "deferred")
    elif message.lstrip().startswith(("=>", "->")):
        fields.setdefault("status", "sent")
    return fields


def _parse_firewall(line: str) -> dict[str, Any]:
    """Parse kernel/UFW, FortiGate, Check Point, Sophos and generic KV firewall logs."""
    match = _FIREWALL_LINE.match(line)
    if match is not None:
        fields: dict[str, Any] = {
            key: value
            for key, value in match.groupdict().items()
            if key not in ("message", "action") and value is not None
        }
        message = match.group("message")
        if match.group("action"):
            fields["action"] = match.group("action").strip()
    else:
        iso = _SYSLOG_ISO.match(line)
        if (
            iso is not None
            and iso.group("program") == "kernel"
            and len(_FW_KV.findall(iso.group("message"))) >= 2
        ):
            fields = {
                key: value
                for key, value in iso.groupdict().items()
                if key != "message" and value is not None
            }
            message = iso.group("message")
        else:
            sysm = _SYSLOG.match(line) or iso
            kv_body = sysm.group("message") if sysm is not None else line
            kv = _parse_kv(kv_body)
            if _is_kv_firewall(kv):
                fields = {}
                if sysm is not None:
                    fields = {
                        key: value
                        for key, value in sysm.groupdict().items()
                        if key != "message" and value is not None
                    }
                fields.update(kv)
                if "date" in fields and "time" in fields:
                    fields.setdefault("timestamp", f"{fields['date']} {fields['time']}")
                keys = {str(key).lower() for key in kv}
                if keys & {"devname", "logid"}:
                    fields.setdefault("firewall_vendor", "fortigate")
                elif keys & {"log_type", "device"}:
                    fields.setdefault("firewall_vendor", "sophos")
                elif "srcip" in keys:
                    fields.setdefault("firewall_vendor", "fortigate")
                proto = fields.get("proto", fields.get("protocol"))
                if isinstance(proto, str) and proto in _PROTO_NAMES:
                    fields.setdefault("protocol_id", proto)
                    fields["protocol"] = _PROTO_NAMES[proto]
                fields["message"] = kv_body
                return fields
            return {}
    fields["message"] = message
    fields["message"] = message
    action = re.match(r"^\[(?P<action>[^\]]+)\]\s*(?P<rest>.*)$", message)
    if action is not None:
        fields.setdefault("action", action.group("action").strip())
        message = action.group("rest")
    for key, value in _FW_KV.findall(message):
        mapping = {
            "SRC": "src_ip",
            "DST": "dst_ip",
            "SPT": "src_port",
            "DPT": "dst_port",
            "PROTO": "protocol",
            "IN": "interface_in",
            "OUT": "interface_out",
            "MAC": "mac",
        }
        canonical = mapping.get(key, key.lower())
        fields.setdefault(canonical, value)
    return fields


def _parse_dhcp(line: str) -> dict[str, Any]:
    """Parse an isc-dhcp-server (dhcpd) line into flat fields."""
    match = _DHCP_LINE.match(line)
    if match is not None:
        fields: dict[str, Any] = {
            "timestamp": match.group("timestamp"),
            "hostname": match.group("hostname"),
            "program": "dhcpd",
            "message": match.group("body"),
        }
        if match.group("pid"):
            fields["pid"] = match.group("pid")
        body = match.group("body")
    else:
        iso = _SYSLOG_ISO.match(line)
        if iso is None or iso.group("program") != "dhcpd":
            return {}
        body = iso.group("message")
        bm = _DHCP_BODY.match(body)
        if bm is None:
            return {}
        fields = {
            key: value
            for key, value in iso.groupdict().items()
            if value is not None
        }
    bm = _DHCP_BODY.match(body)
    if bm is None:
        return {}
    fields["action"] = bm.group("action")
    rest = bm.group("rest")
    ip = _DHCP_ON.search(rest) or _DHCP_TO.search(rest)
    if ip:
        fields.setdefault("src_ip", ip.group(1))
        fields.setdefault("client_ip", ip.group(1))
    mac = _DHCP_FROM.search(rest)
    if mac:
        fields.setdefault("mac", mac.group(1))
        fields.setdefault("client_mac", mac.group(1))
    host = _DHCP_HOST.search(rest)
    if host:
        fields.setdefault("host", host.group(1))
        fields.setdefault("hostname_client", host.group(1))
    iface = _DHCP_IFACE.search(rest)
    if iface:
        fields["interface"] = iface.group(1)
    return fields


def _parse_dns(line: str) -> dict[str, Any]:
    """Parse a Bind/named query log line into flat fields."""
    match = _DNS_LINE.match(line)
    if match is not None:
        fields: dict[str, Any] = {
            "timestamp": match.group("timestamp"),
            "hostname": match.group("hostname"),
            "message": match.group("body"),
        }
        if match.group("pid"):
            fields["pid"] = match.group("pid")
        body = match.group("body")
    else:
        iso = _SYSLOG_ISO.match(line)
        if iso is None or iso.group("program") not in ("named", "bind", "unbound"):
            return {}
        body = iso.group("message")
        if _DNS_BODY.match(body) is None:
            return {}
        fields = {
            key: value
            for key, value in iso.groupdict().items()
            if value is not None
        }
    bm = _DNS_BODY.match(body)
    if bm is None:
        return {}
    fields.update(
        {key: value for key, value in bm.groupdict().items() if value is not None}
    )
    fields.setdefault("client_ip", bm.group("client_ip"))
    fields.setdefault("src_port", bm.group("client_port"))
    fields.setdefault("query", bm.group("qname"))
    fields.setdefault("query_type", bm.group("qtype"))
    return fields


def _parse_apache_error(line: str) -> dict[str, Any]:
    """Parse an Apache error_log line into flat fields."""
    match = _APACHE_ERROR.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        key: value
        for key, value in match.groupdict().items()
        if value is not None
    }
    client = fields.get("client_ip")
    if client and ":" in client and client.rsplit(":", 1)[-1].isdigit():
        host, port = client.rsplit(":", 1)
        fields["client_ip"] = host
        fields.setdefault("src_ip", host)
        fields["src_port"] = port
    elif client:
        fields.setdefault("src_ip", client)
    if fields.get("code"):
        fields.setdefault("event_code", fields["code"])
    return fields


def _parse_nginx_error(line: str) -> dict[str, Any]:
    """Parse an Nginx error.log line into flat fields."""
    match = _NGINX_ERROR.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        "timestamp": match.group("timestamp"),
        "level": match.group("level"),
        "pid": match.group("pid"),
        "tid": match.group("tid"),
        "message": match.group("message"),
    }
    if match.group("connection"):
        fields["connection"] = match.group("connection")
    for kv in _NGINX_FIELD.finditer(match.group("message")):
        key, value = kv.group("key"), kv.group("value")
        if key == "client":
            fields.setdefault("client_ip", value)
            fields.setdefault("src_ip", value)
        elif key == "server":
            fields.setdefault("server", value)
            fields.setdefault("vhost", value)
        elif key == "request":
            fields.setdefault("request", value)
        else:
            fields.setdefault(key, value)
    if "client_ip" not in fields:
        match_ip = re.search(r"\bclient:?\s+([0-9a-fA-F:.]+)", match.group("message"))
        if match_ip:
            fields["client_ip"] = match_ip.group(1)
            fields.setdefault("src_ip", match_ip.group(1))
    return fields


def _parse_samba(line: str) -> dict[str, Any]:
    """Parse a Samba log line into flat fields."""
    match = _SAMBA.match(line)
    if match is None:
        return {}
    return {
        key: value
        for key, value in match.groupdict().items()
        if value is not None
    }


def _parse_postgres(line: str) -> dict[str, Any]:
    """Parse a PostgreSQL server log line into flat fields."""
    match = _POSTGRES.match(line)
    if match is None:
        return {}
    return {
        key: value
        for key, value in match.groupdict().items()
        if value is not None
    }


def _parse_mysql(line: str) -> dict[str, Any]:
    """Parse a MySQL/MariaDB error log line into flat fields."""
    match = _MYSQL.match(line)
    if match is None:
        return {}
    return {
        key: value
        for key, value in match.groupdict().items()
        if value is not None
    }


def _parse_clamav(line: str) -> dict[str, Any]:
    """Parse a ClamAV/freshclam log line into flat fields."""
    match = _CLAMAV.match(line)
    if match is None:
        return {}
    return {
        key: value
        for key, value in match.groupdict().items()
        if value is not None
    }


def _parse_pylog(line: str) -> dict[str, Any]:
    """Parse a Python logging-style line into flat fields."""
    match = _PYLOG.match(line)
    if match is None:
        return {}
    return {
        key: value
        for key, value in match.groupdict().items()
        if value is not None
    }


def _parse_dpkg(line: str) -> dict[str, Any]:
    """Parse a dpkg.log line into flat fields."""
    match = _DPKG.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        "timestamp": match.group("timestamp"),
        "action": match.group("action"),
    }
    rest = match.group("rest").strip()
    fields["details"] = rest
    tokens = rest.split()
    action = fields["action"]
    if action == "status" and len(tokens) >= 3:
        fields["status_word"] = tokens[0]
        fields["package"] = tokens[1]
        fields["version"] = tokens[2]
    elif action == "upgrade" and tokens:
        fields["package"] = tokens[0]
        if len(tokens) > 1:
            fields["old_version"] = tokens[1]
        if len(tokens) > 2:
            fields["new_version"] = tokens[2]
    elif action in ("install", "configure", "remove", "purge") and tokens:
        fields["package"] = tokens[0]
        if len(tokens) > 1:
            fields["version"] = tokens[1]
    return fields


def _syslog_prefix(line: str, program_prefix: str = "") -> tuple[dict[str, Any], str]:
    """Return syslog header fields and message for a BSD/ISO syslog line."""
    match = _SYSLOG.match(line) or _SYSLOG_ISO.match(line)
    if match is None:
        return {}, ""
    program = match.group("program")
    if program_prefix and not program.startswith(program_prefix):
        return {}, ""
    fields = {
        key: value
        for key, value in match.groupdict().items()
        if value is not None and key != "message"
    }
    return fields, match.group("message")


def _parse_dnsmasq(line: str) -> dict[str, Any]:
    """Parse a dnsmasq DNS/DHCP syslog line into flat fields."""
    fields, message = _syslog_prefix(line, "dnsmasq")
    if not message:
        return {}
    fields["message"] = message
    dhcp = _DNSMASQ_DHCP.match(message)
    if dhcp is not None:
        fields.update(
            {key: value for key, value in dhcp.groupdict().items() if value is not None}
        )
        return fields
    query = _DNSMASQ_QUERY.match(message)
    if query is None:
        return fields
    action = query.group("action")
    fields["dns_action"] = action
    if query.group("query_type"):
        fields["query_type"] = query.group("query_type")
    rest = query.group("rest")
    if action == "query":
        q = _DNSMASQ_QUERY_FROM.match(rest)
        if q is not None:
            fields["query"] = q.group("query")
            fields["client_ip"] = q.group("client_ip")
    elif action == "forwarded":
        q = _DNSMASQ_QUERY_TO.match(rest)
        if q is not None:
            fields["query"] = q.group("query")
            fields["server"] = q.group("server")
    else:
        q = _DNSMASQ_ANSWER.match(rest)
        if q is not None:
            fields["query"] = q.group("query")
            fields["answer"] = q.group("answer")
    return fields


def _parse_haproxy(line: str) -> dict[str, Any]:
    """Parse an HAProxy syslog HTTP log line into flat fields."""
    fields, message = _syslog_prefix(line, "haproxy")
    if not message:
        return {}
    fields["message"] = message
    match = _HAPROXY.match(message)
    if match is not None:
        for key, value in match.groupdict().items():
            if key == "rest":
                continue
            if value is not None:
                fields[key] = value
        if fields.get("status", "").isdigit():
            fields["status"] = int(fields["status"])
        req = _HTTP_REQUEST.search(message)
        if req is not None:
            request = req.group("request")
            fields["request"] = request
            parts = request.split()
            if len(parts) >= 3:
                fields["http_method"] = parts[0]
                fields["path"] = parts[1]
                fields["http_protocol"] = parts[2]
    return fields


def _parse_openvpn(line: str) -> dict[str, Any]:
    """Parse an OpenVPN syslog or application log line into flat fields."""
    fields, message = _syslog_prefix(line, "openvpn")
    if not message:
        app = _OPENVPN_APP.match(line)
        if app is None:
            return {}
        fields = {"timestamp": app.group("timestamp")}
        endpoint = app.group("client_endpoint")
        message = app.group("message")
        if ":" in endpoint:
            host, port = endpoint.rsplit(":", 1)
            fields["client_ip"] = host
            fields["client_port"] = port
    fields["message"] = message
    if "client_ip" not in fields:
        endpoint = re.match(
            r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d+)\s+", message
        )
        if endpoint is not None:
            fields["client_ip"] = endpoint.group("ip")
            fields["client_port"] = endpoint.group("port")
        else:
            inline = re.search(
                r"\b(?:from|with)\s+(?:\[AF_INET6?\]|\[AF_UNIX\])?"
                r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?",
                message,
            )
            if inline is not None:
                fields["client_ip"] = inline.group("ip")
                if inline.group("port"):
                    fields["client_port"] = inline.group("port")
    for marker, event in _OPENVPN_EVENTS:
        if marker in message:
            fields["event"] = event
            break
    cn = re.search(r"\bCN=(?P<cn>[^\s,]+)", message)
    if cn is not None:
        fields["common_name"] = cn.group("cn")
    return fields


def _parse_squid(line: str) -> dict[str, Any]:
    """Parse a Squid native access.log line into flat fields."""
    match = _SQUID.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        key: value for key, value in match.groupdict().items() if value is not None
    }
    if str(fields.get("bytes", "")).isdigit():
        fields["bytes"] = int(fields["bytes"])
    if str(fields.get("status_code", "")).isdigit():
        fields["status"] = int(fields["status_code"])
    url = fields.get("url", "")
    if url and url != "-":
        parsed = _SQUID_URL.match(url)
        if parsed is not None:
            fields["scheme"] = parsed.group("scheme")
            fields["host"] = parsed.group("host")
            fields["path"] = parsed.group("path") or "/"
        else:
            fields["path"] = url
    hierarchy = fields.get("hierarchy")
    if hierarchy and hierarchy != "-" and "/" in hierarchy:
        code, peer = hierarchy.split("/", 1)
        fields["hierarchy_code"] = code
        fields["peer"] = peer
    return fields


def _parse_cups_access(line: str) -> dict[str, Any]:
    """Parse a CUPS access_log line into flat fields."""
    match = _CUPS_ACCESS.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        key: value for key, value in match.groupdict().items() if value is not None
    }
    request = fields.pop("request", "")
    parts = request.split()
    if len(parts) >= 3:
        fields["method"] = parts[0]
        fields["path"] = parts[1]
        fields["protocol"] = parts[2]
    if str(fields.get("status", "")).isdigit():
        fields["status"] = int(fields["status"])
    return fields


def _parse_cups_error(line: str) -> dict[str, Any]:
    """Parse a CUPS error_log line into flat fields."""
    match = _CUPS_ERROR.match(line)
    if match is None:
        return {}
    levels = {"A": "alert", "C": "crit", "D": "debug", "E": "error",
              "I": "info", "N": "notice", "W": "warn"}
    return {
        "level": levels.get(match.group("level"), match.group("level")),
        "level_code": match.group("level"),
        "timestamp": match.group("timestamp"),
        "message": match.group("message"),
    }


def _parse_apt(line: str) -> dict[str, Any]:
    """Parse an apt history.log / term.log line into flat fields."""
    match = _APT_HISTORY.match(line)
    if match is None:
        return {}
    event = match.group("event")
    value = match.group("value").strip()
    fields: dict[str, Any] = {"event": event}
    if event in ("Start-Date", "End-Date", "Log started", "Log ended"):
        fields["timestamp"] = value
    elif event == "Commandline":
        fields["commandline"] = value
    elif event in ("Install", "Upgrade", "Remove", "Purge"):
        packages: list[str] = []
        old_versions: list[str] = []
        new_versions: list[str] = []
        for entry in re.finditer(r"([^\s,()]+)\s*\(([^)]*)\)", value):
            packages.append(entry.group(1))
            versions = [part.strip() for part in entry.group(2).split(",")]
            if event == "Upgrade" and len(versions) >= 2:
                old_versions.append(versions[0])
                new_versions.append(versions[1])
            elif versions:
                new_versions.append(versions[0])
        if packages:
            fields["packages"] = ", ".join(packages)
            fields["package_count"] = len(packages)
        if old_versions:
            fields["old_versions"] = ", ".join(old_versions)
        if new_versions:
            fields["new_versions"] = ", ".join(new_versions)
        fields["details"] = value
    else:
        fields["value"] = value
    return fields


def _parse_app(line: str) -> dict[str, Any]:
    """Parse generic timestamped application logs (libvirt, SoftEther, lynis)."""
    match = _APP_LOG.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        "timestamp": match.group("timestamp"),
        "message": match.group("message"),
    }
    level = re.search(r"<<(?P<level>[A-Z]+)>>", match.group("message"))
    if level is not None:
        fields["level"] = level.group("level").lower()
    return fields


def _parse_vpcflow(line: str) -> dict[str, Any]:
    """Parse an AWS VPC Flow Log v2 record into flat fields."""
    match = _VPCFLOW.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        key: value for key, value in match.groupdict().items() if value is not None
    }
    for key in ("version", "src_port", "dst_port", "packets", "bytes", "start", "end"):
        value = fields.get(key)
        if isinstance(value, str) and value.isdigit():
            fields[key] = int(value)
    proto = fields.get("protocol")
    if isinstance(proto, str) and proto in _PROTO_NAMES:
        fields["protocol_name"] = _PROTO_NAMES[proto]
    return fields


def _split_endpoint(value: str) -> tuple[str, str] | None:
    if not value or value == "-":
        return None
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return host, port
    if ":" in value:
        host, port = value.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return value, ""


def _parse_aws_alb(line: str) -> dict[str, Any]:
    """Parse an AWS ALB access log line into flat fields."""
    if not _ALB_PREFIX.match(line):
        return {}
    try:
        tokens = shlex.split(line)
    except ValueError:
        return {}
    if len(tokens) < 13:
        return {}
    fields: dict[str, Any] = {
        "request_type": tokens[0],
        "timestamp": tokens[1],
        "elb": tokens[2],
        "request_processing_time": tokens[5],
        "target_processing_time": tokens[6],
        "response_processing_time": tokens[7],
        "elb_status_code": tokens[8],
        "target_status_code": tokens[9],
        "received_bytes": tokens[10],
        "sent_bytes": tokens[11],
        "request": tokens[12],
    }
    client = _split_endpoint(tokens[3])
    if client is not None:
        fields["client_ip"], fields["client_port"] = client
    target = _split_endpoint(tokens[4])
    if target is not None:
        fields["target_ip"], fields["target_port"] = target
    if tokens[8].isdigit():
        fields["status"] = int(tokens[8])
    if len(tokens) > 13:
        fields["user_agent"] = tokens[13]
    if len(tokens) > 14:
        fields["ssl_cipher"] = tokens[14]
    if len(tokens) > 15:
        fields["ssl_protocol"] = tokens[15]
    if len(tokens) > 16:
        fields["target_group_arn"] = tokens[16]
    if len(tokens) > 17:
        fields["trace_id"] = tokens[17]
    if len(tokens) > 18:
        fields["domain_name"] = tokens[18]
    if len(tokens) > 22:
        fields["actions_executed"] = tokens[22]
    if len(tokens) > 24:
        fields["error_reason"] = tokens[24]
    parts = tokens[12].split()
    if len(parts) >= 3:
        fields["method"] = parts[0]
        raw_url = parts[1]
        parsed = _SQUID_URL.match(raw_url)
        if parsed is not None:
            fields["scheme"] = parsed.group("scheme")
            fields["host"] = parsed.group("host")
            fields["path"] = parsed.group("path") or "/"
        else:
            fields["path"] = raw_url
        fields["http_protocol"] = parts[2]
    for key in ("received_bytes", "sent_bytes"):
        if str(fields.get(key, "")).isdigit():
            fields[key] = int(fields[key])
    return fields


def _parse_xorg(line: str) -> dict[str, Any]:
    """Parse an Xorg log line into flat fields."""
    match = _XORG.match(line)
    if match is None:
        return {}
    fields: dict[str, Any] = {
        "timestamp": match.group("timestamp"),
        "message": match.group("message"),
    }
    level = re.match(r"^\((EE|WW|II|--)\)\s*", match.group("message"))
    if level is not None:
        fields["level"] = {"EE": "error", "WW": "warn", "II": "info", "--": "info"}.get(
            level.group(1), level.group(1)
        )
    return fields


def _parse_alternatives(line: str) -> dict[str, Any]:
    """Parse an update-alternatives log line into flat fields."""
    match = _ALTERNATIVES.match(line)
    if match is None:
        return {}
    message = match.group("message")
    fields: dict[str, Any] = {
        "program": match.group("program"),
        "timestamp": match.group("timestamp"),
        "message": message,
    }
    action = re.match(r"^run with (?P<option>--\w+)\s*(?P<rest>.*)$", message)
    if action is not None:
        fields["option"] = action.group("option")
        tokens = action.group("rest").split()
        if action.group("option") == "--install" and len(tokens) >= 4:
            fields["link"] = tokens[0]
            fields["name"] = tokens[1]
            fields["path"] = tokens[2]
        elif action.group("option") == "--remove" and tokens:
            fields["name"] = tokens[0]
            if len(tokens) > 1:
                fields["path"] = tokens[1]
    return fields


def _enrich_syslog(fields: dict[str, Any]) -> None:
    """Extract structured auth fields from SSH, sudo, PAM and cron messages."""
    program = str(fields.get("program", ""))
    program_l = program.lower()
    message = str(fields.get("message", ""))
    if program_l.startswith("sshd"):
        for pattern, event in (
            (_SSHD_ACCEPTED, "accepted"),
            (_SSHD_FAILED, "failed"),
            (_SSHD_INVALID, "invalid_user"),
            (_SSHD_DISCONNECT, "disconnected"),
        ):
            match = pattern.match(message)
            if match is None:
                continue
            fields["auth_event"] = event
            groups = match.groupdict()
            if groups.get("user"):
                fields["user"] = groups["user"]
            if groups.get("ip"):
                fields["src_ip"] = groups["ip"]
            if groups.get("port"):
                fields["src_port"] = groups["port"]
            if groups.get("auth_method"):
                fields["auth_method"] = groups["auth_method"]
            break
    pam = _PAM_SESSION.search(message)
    if pam is not None:
        fields["pam_service"] = pam.group("pam_service")
        fields["session_action"] = pam.group("session_action")
        fields["user"] = pam.group("user")
        if pam.group("uid"):
            fields["uid"] = pam.group("uid")
        fields.setdefault("auth_event", f"session_{pam.group('session_action')}")
    elif "authentication failure" in message and "pam_unix(" in message:
        pam_fail = _PAM_FAILURE.search(message)
        if pam_fail is not None:
            fields["auth_event"] = "auth_failure"
            if pam_fail.group("pam_service"):
                fields["pam_service"] = pam_fail.group("pam_service")
            if pam_fail.group("user"):
                fields["user"] = pam_fail.group("user")
        rhost = re.search(r"\brhost=(\S+)", message)
        if rhost is not None:
            fields["src_ip"] = rhost.group(1)
    if program_l.startswith("sudo"):
        sudo = _SUDO_COMMAND.match(message)
        if sudo is not None:
            fields["auth_event"] = "sudo_command"
            fields["invoker"] = sudo.group("invoker").strip()
            fields["tty"] = sudo.group("tty").strip()
            fields["cwd"] = sudo.group("pwd").strip()
            fields["user"] = sudo.group("target").strip()
            fields["target_user"] = sudo.group("target").strip()
            fields["command"] = sudo.group("command").strip()
    if program_l.startswith("cron"):
        cron = _CRON_CMD.match(message)
        if cron is not None:
            fields["auth_event"] = "cron_command"
            fields["cron_event"] = cron.group("cron_event")
            fields["cron_command"] = cron.group("command")
            fields["user"] = cron.group("user")
            fields["command"] = cron.group("command")
    # Common user=... / uid=... / rhost=... key-value pairs in auth messages.
    for key in ("user", "uid", "rhost"):
        pattern = r"\buid=(\d+)" if key == "uid" else rf"\b{key}=(\S+)"
        match = re.search(pattern, message)
        if match is not None:
            fields.setdefault(key, match.group(1))
            if key == "rhost":
                fields.setdefault("src_ip", match.group(1))


def _has_text_value(value: Any) -> bool:
    """Whether an aliased field carries a usable (non-whitespace) value."""

    return value is not None and bool(str(value).strip())


# SQL words used by the comment-normaliser below to decide whether a
# ``/*...*/`` between two letter runs separates tokens or splits a keyword
# (sqlmap's ``randomcomments`` tamper inserts comments inside keywords).
_SQL_KEYWORDS = frozenset(
    """
    all alter analyse analysis and as ascii between benchmark by case cast
    char chr concat concat_ws convert create current_user database
    declare delete distinct drop dumpfile dual elt end exec execute exists
    exp extractvalue false floor for from group group_concat having hex if in
    information_schema insert into is join json_extract json_keys left like
    limit load_file make_set md5 mid not null offset on or order outfile
    pg_catalog pg_class pg_sleep pg_user procedure procedures rand replace
    select session_user set sha1 sleep substring substr system_user table then
    true truncate union unhex update updatexml user using values version when
    where waitfor xp_cmdshell
    """.split()
)
_U_ESCAPE_RE = re.compile(r"%u([0-9a-fA-F]{4})")
_PERCENT_LETTER_RE = re.compile(r"%([A-Za-z])")
_VERSIONED_COMMENT_RE = re.compile(r"/\*!\d*\s*(.*?)\*/", re.DOTALL)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE_RE = re.compile(r"\s+")
_QUOTE_TRANSLATION = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201a": "'",
        "\u201b": "'",
        "\u2032": "'",
        "\u02bc": "'",
        "\uff07": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u201e": '"',
        "\u201f": '"',
        "\u2033": '"',
        "\uff02": '"',
    }
)


def _strip_sql_comments(text: str) -> str:
    """Remove ``/*...*/`` comments without corrupting split SQL keywords.

    ``SEL/**/ECT`` becomes ``SELECT`` while ``SELECT/**/username`` keeps a
    space.  This handles ``randomcomments``/``space2comment`` tamper output
    while still leaving the surrounding token boundaries intact.
    """

    chunks: list[str] = []
    last_word = ""
    pos = 0

    def feed(segment: str) -> None:
        nonlocal last_word
        if not segment:
            return
        chunks.append(segment)
        trailing = re.search(r"[a-z0-9_]*$", segment)
        tail = trailing.group(0) if trailing else ""
        if tail and len(tail) == len(segment):
            last_word += tail
        else:
            last_word = tail

    for match in _BLOCK_COMMENT_RE.finditer(text):
        feed(text[pos : match.start()])
        pos = match.end()
        right_match = re.match(r"[a-z0-9_]+", text[pos:])
        right_word = right_match.group(0) if right_match else ""
        join = False
        if last_word and right_word:
            combined = last_word + right_word
            if (
                last_word not in _SQL_KEYWORDS
                and right_word not in _SQL_KEYWORDS
                and (
                    combined in _SQL_KEYWORDS
                    or any(keyword.startswith(combined) for keyword in _SQL_KEYWORDS)
                )
            ):
                join = True
        if not join:
            chunks.append(" ")
            last_word = ""
    feed(text[pos:])
    return "".join(chunks)


@lru_cache(maxsize=8192)
def _normalize_sql_text(raw: str) -> str:
    """Canonicalise a request target for SQL-injection detection.

    Undoes nested URL / ``%uXXXX`` / HTML / Unicode-quote encoding, lowercases,
    expands MySQL versioned comments, removes block comments and collapses
    whitespace/control characters.  This neutralises common automatic tamper
    transforms (random case, comments, whitespace substitutions, encoding
    layers) before the Sigma regexes run.
    """

    text = raw
    for _ in range(3):
        before = text
        text = _U_ESCAPE_RE.sub(
            lambda match: chr(int(match.group(1), 16)), text
        )
        text = unquote_plus(text)
        text = html.unescape(text)
        text = unicodedata.normalize("NFKC", text)
        if text == before:
            break
    text = text.translate(_QUOTE_TRANSLATION)
    # sqlmap's ``percentage`` tamper prefixes characters with '%' (e.g.
    # ``%S%E%L%E%C%T``); valid %XX escapes have already been decoded above.
    text = _PERCENT_LETTER_RE.sub(r"\1", text)
    text = text.lower()
    text = _VERSIONED_COMMENT_RE.sub(
        lambda match: " " + match.group(1).strip() + " ", text
    )
    text = _strip_sql_comments(text)
    text = _CONTROL_RE.sub(" ", text)
    return _WHITESPACE_RE.sub(" ", text).strip()


_HTTP_STATUS_KEYS = (
    "http_status",
    "status_code",
    "response_status",
    "sc-status",
    "status",
    "elb_status_code",
)
_RESPONSE_SIZE_KEYS = (
    "response_size",
    "body_bytes_sent",
    "sent_bytes",
    "sc-bytes",
    "bytes_read",
    "bytes",
    "size",
)
_WEB_CONTEXT_KEYS = (
    "method",
    "http_method",
    "cs-method",
    "path",
    "uri",
    "request",
    "request_uri",
    "user_agent",
)


def _as_nonnegative_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value.is_integer() and value >= 0 else None
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    return None


def _add_http_metrics(fields: dict[str, Any]) -> None:
    """Expose dedicated ``http_status`` / ``response_size`` fields.

    Web access logs (Apache/Nginx, HAProxy, Squid, CUPS, ALB, CSV/JSON
    exports) carry the response code and byte count under vendor-specific
    names. Normalising them once in the parser lets rules, metadata and the
    HTML report use the same two compact fields.
    """

    status: int | None = None
    for key in _HTTP_STATUS_KEYS:
        parsed = _as_nonnegative_int(fields.get(key))
        if parsed is not None and 100 <= parsed <= 599:
            status = parsed
            break
    if status is not None:
        fields["http_status"] = status

    web_context = status is not None or any(
        _has_text_value(fields.get(key)) for key in _WEB_CONTEXT_KEYS
    )
    if not web_context:
        return
    for key in _RESPONSE_SIZE_KEYS:
        parsed = _as_nonnegative_int(fields.get(key))
        if parsed is not None:
            fields["response_size"] = parsed
            return


def _add_aliases(fields: dict[str, Any]) -> None:
    for canonical, aliases in _ALIASES.items():
        value = fields.get(canonical)
        if not _has_text_value(value):
            value = None
            for alias in aliases:
                candidate = fields.get(alias)
                if _has_text_value(candidate):
                    value = candidate
                    break
        if not _has_text_value(value):
            continue
        fields.setdefault(canonical, value)
        for alias in aliases:
            fields.setdefault(alias, value)
    # URL-decoded request target for rules that need to normalise %XX
    # encoding and '+' separators, plus a broader SQL-oriented canonical form
    # (encoding layers, comments, whitespace, case) for injection rules.
    path = fields.get("path")
    if _has_text_value(path):
        fields.setdefault("path_decoded", unquote_plus(str(path)))
        fields.setdefault("path_sql", _normalize_sql_text(str(path)))
    # Same canonicalisation for the User-Agent header: tools can append or
    # inject SQL payloads there instead of (or in addition to) the URI.
    user_agent = fields.get("user_agent")
    if _has_text_value(user_agent):
        fields.setdefault("user_agent_sql", _normalize_sql_text(str(user_agent)))
    _add_http_metrics(fields)


_MONTH_NUMBERS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}
_WEB_TIME = re.compile(
    r"^(?P<day>\d{1,2})/(?P<month>[A-Za-z]{3})/(?P<year>\d{4})"
    r"[:\s](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:[.,](?P<fraction>\d+))?\s*(?P<zone>[+-]\d{2}:?\d{2}|[A-Za-z]{2,5})?$"
)
_PALO_TIME = re.compile(
    r"^(?P<year>\d{4})/(?P<month>\d{2})/(?P<day>\d{2})[ T]"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
)


def _parse_timezone(value: str | None) -> timezone:
    if not value:
        return UTC
    text = value.strip()
    upper = text.upper()
    if upper in ("UTC", "GMT", "Z"):
        return UTC
    if re.fullmatch(r"[+-]\d{4}", text):
        sign = 1 if text[0] == "+" else -1
        hours = int(text[1:3])
        minutes = int(text[3:5])
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    if re.fullmatch(r"[+-]\d{2}:\d{2}", text):
        sign = 1 if text[0] == "+" else -1
        hours = int(text[1:3])
        minutes = int(text[4:6])
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    return UTC


def _parse_time_value(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    if not text or text in ("-", "0"):
        return None
    # Unix epoch (Squid native access logs).
    if re.fullmatch(r"\d{9,}(?:\.\d+)?", text):
        try:
            return datetime.fromtimestamp(float(text), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    match = _WEB_TIME.match(text)
    if match is not None:
        month = _MONTH_NUMBERS.get(match.group("month").lower())
        if month is not None:
            fraction = (match.group("fraction") or "")[:6].ljust(6, "0")
            try:
                return datetime(
                    int(match.group("year")),
                    month,
                    int(match.group("day")),
                    int(match.group("hour")),
                    int(match.group("minute")),
                    int(match.group("second")),
                    int(fraction or 0),
                    tzinfo=_parse_timezone(match.group("zone")),
                )
            except ValueError:
                return None
    match = _PALO_TIME.match(text)
    if match is not None:
        try:
            return datetime(
                int(match.group("year")),
                int(match.group("month")),
                int(match.group("day")),
                int(match.group("hour")),
                int(match.group("minute")),
                int(match.group("second")),
                tzinfo=UTC,
            )
        except ValueError:
            return None
    normalised = text.replace(",", ".")
    if normalised.endswith(("Z", "z")):
        normalised = normalised[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError:
        parsed = None
    if parsed is not None:
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    # BSD syslog (no year) and ClamAV/ctime style stamps.
    try:
        parsed = datetime.strptime(
            f"{datetime.now(UTC).year} {text}", "%Y %b %d %H:%M:%S"
        )
        return parsed.replace(tzinfo=UTC)
    except ValueError:
        pass
    for fmt in ("%a %b %d %H:%M:%S %Y", "%Y %b %d %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return parsed.replace(tzinfo=UTC)
    return None


def parse_event_time(fields: dict[str, Any]) -> datetime | None:
    """Return the event timestamp parsed from log fields (or ``None``)."""

    for key in (
        "event_time",
        "timestamp",
        "time_local",
        "accept_date",
        "receive_time",
        "generated_time",
    ):
        parsed = _parse_time_value(fields.get(key))
        if parsed is not None:
            return parsed
    if fields.get("date") and fields.get("time"):
        parsed = _parse_time_value(f"{fields['date']} {fields['time']}")
        if parsed is not None:
            return parsed
    return None


# -- CSV log rows ------------------------------------------------------------

# Canonical field aliases exposed for CSV rows (in addition to the original
# columns and the last dotted segment of dotted headers). Matching is
# case-insensitive. They cover Fortigate-style firewall logs, Wazuh/Elastic
# exports and EvtxECmd timelines while preserving the raw columns for Sigma
# rules written against the native schema.
_CSV_CANONICAL_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": (
        "_time",
        "time",
        "datetime",
        "eventtime",
        "systemtime",
        "system_time",
        "@timestamp",
    ),
    "host": ("hostname", "devname", "computer", "agent_name", "agent.name"),
    "user": ("user", "username", "targetusername", "subjectusername", "account"),
    "src_ip": (
        "srcip",
        "src_ip",
        "sourceip",
        "source_ip",
        "remote_addr",
        "ipaddress",
        "sourceaddress",
        "source_address",
        "sourceaddr",
        "srcaddr",
        "saddr",
        "ipsrc",
        "src",
        "source",
    ),
    "dst_ip": (
        "dstip",
        "dst_ip",
        "destip",
        "dest_ip",
        "destinationip",
        "destination_ip",
        "destinationaddress",
        "destination_address",
        "destaddr",
        "dstaddr",
        "daddr",
        "ipdst",
        "dst",
        "dest",
        "destination",
    ),
    "src_port": (
        "srcport",
        "src_port",
        "sourceport",
        "source_port",
        "sport",
        "spt",
        "source_port_number",
        "porta_sorgente",
    ),
    "dst_port": (
        "dstport",
        "dst_port",
        "destport",
        "dest_port",
        "destinationport",
        "destination_port",
        "dport",
        "dpt",
        "destination_port_number",
        "porta_destinazione",
    ),
    "action": (
        "action",
        "azione",
        "decision",
        "outcome",
        "verdict",
        "disposition",
        "rule_action",
    ),
    "protocol": (
        "protocol",
        "proto",
        "protocol_name",
        "ipprotocol",
        "ip_protocol",
        "protocollo",
    ),
    "event_id": ("eventid", "event_id"),
}


def _compact_csv_key(name: str) -> str:
    """Normalize a CSV header for fuzzy canonical-field recognition."""

    return re.sub(r"[^0-9a-z]+", "", str(name).casefold())


_SRC_HEADER_WORDS = frozenset(
    {
        "src",
        "source",
        "sorgente",
        "origine",
        "origin",
        "saddr",
        "client",
        "local",
    }
)
_DST_HEADER_WORDS = frozenset(
    {
        "dst",
        "dest",
        "destination",
        "destinazione",
        "daddr",
        "remote",
        "server",
    }
)
_IP_HEADER_WORDS = frozenset({"ip", "addr", "address", "indirizzo"})
_ACTION_HEADER_WORDS = frozenset(
    {"action", "azione", "decision", "outcome", "verdict", "disposition"}
)
_PROTO_HEADER_WORDS = frozenset(
    {"protocol", "proto", "protocollo", "ipprotocol"}
)


def _classify_csv_header(header: str) -> str | None:
    """Map a well-known firewall-style CSV column name to a canonical field."""

    text = str(header)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    tokens = {
        token
        for token in re.split(r"[^0-9A-Za-z]+", spaced.casefold())
        if token
    }
    key = _compact_csv_key(text)
    if not key:
        return None
    has_port = (
        bool(tokens & {"port", "porta", "porte", "ports"})
        or "port" in key
        or "porta" in key
    )
    has_src = (
        bool(tokens & _SRC_HEADER_WORDS)
        or key.startswith(("src", "source", "saddr", "sorgente"))
        or key.endswith(("src", "sorgente"))
        or "sorgente" in key
        or "origine" in key
    )
    has_dst = (
        bool(tokens & _DST_HEADER_WORDS)
        or key.startswith(("dst", "dest", "daddr"))
        or key.endswith(("dst", "dest"))
        or "destinazione" in key
        or "destination" in key
        or "dst" in key
    )
    has_ip = (
        bool(tokens & _IP_HEADER_WORDS)
        or key.startswith(("ip", "ipaddr"))
        or key.endswith(("ip", "addr", "address", "indirizzo"))
        or "address" in key
        or "indirizzo" in key
    )
    if has_port:
        if key in ("sport", "spt"):
            return "src_port"
        if key in ("dport", "dpt"):
            return "dst_port"
        if has_src and not has_dst:
            return "src_port"
        if has_dst and not has_src:
            return "dst_port"
    if tokens & _ACTION_HEADER_WORDS or key in (
        "action",
        "azione",
        "ruleaction",
    ):
        return "action"
    if tokens & _PROTO_HEADER_WORDS or key.startswith(("proto", "protocollo")):
        return "protocol"
    if has_ip:
        if has_src and not has_dst:
            return "src_ip"
        if has_dst and not has_src:
            return "dst_ip"
    if key in ("source", "src", "sorgente", "origine"):
        return "src_ip"
    if key in ("destination", "dest", "dst", "destinazione"):
        return "dst_ip"
    return None


def prepare_csv_headers(raw: list[str]) -> list[str]:
    """Clean CSV header cells (strip BOM/whitespace, name empty columns)."""

    headers: list[str] = []
    for index, cell in enumerate(raw):
        # UTF-7 encoded exports can leave replacement characters in front of
        # the first cell when the BOM bytes are not valid UTF-16.
        text = (cell or "").strip().lstrip("\ufeff\ufffd")
        headers.append(text or f"column_{index + 1}")
    return headers


def _named_json_entries(items: list[Any]) -> list[tuple[str, str]]:
    """Extract ``{"@Name": ..., "#text": ...}`` style entries.

    XML-to-JSON exports (EvtxECmd ``EventData.Data`` arrays, .NET serializers)
    store event fields as a list of name/value objects instead of a map. Those
    values must become top-level Sigma fields or filters relying on them
    (``IpAddress``, ``Status``, ...) silently skip the real event values.
    """

    pairs: list[tuple[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            return []
        name = item.get("@Name") or item.get("Name") or item.get("name")
        value = item.get("#text")
        if value is None:
            value = item.get("Value", item.get("value"))
        if not isinstance(name, str) or not name or value is None:
            return []
        if isinstance(value, bool):
            text = "true" if value else "false"
        else:
            text = str(value)
        pairs.append((name, text))
    return pairs


def _json_object_fields(prefix: str, data: dict[str, Any], out: dict[str, Any]) -> None:
    for key, value in data.items():
        name = str(key)
        if isinstance(value, dict):
            _json_object_fields(f"{prefix}.{name}", value, out)
        elif isinstance(value, (list, tuple)):
            named = _named_json_entries(list(value))
            if named:
                for entry_name, entry_value in named:
                    out.setdefault(entry_name, entry_value)
                    out.setdefault(f"{prefix}.{name}.{entry_name}", entry_value)
                continue
            out.setdefault(
                f"{prefix}.{name}",
                ", ".join(
                    item if isinstance(item, str) else json.dumps(item, ensure_ascii=False)
                    for item in value
                ),
            )
            out.setdefault(name, out[f"{prefix}.{name}"])
        else:
            if isinstance(value, bool):
                text = "true" if value else "false"
            else:
                text = "" if value is None else str(value)
            out.setdefault(f"{prefix}.{name}", text)
            out.setdefault(name, text)


_DETAIL_COLUMNS = frozenset({"details", "extrafieldinfo"})


def _extract_embedded_fields(fields: dict[str, Any]) -> None:
    """Flatten ``Key: Value ¦ Key: Value`` cells from timeline exports.

    SIEM/timeline CSV exports (one row per event with a Details column) store
    EventData values as labelled text. Exposing them as normal fields lets
    Sigma filters (IP ranges, users, statuses) evaluate the real values instead
    of matching on EventID alone.
    """

    for header in list(fields):
        if header.lower() not in _DETAIL_COLUMNS:
            continue
        text = fields.get(header)
        if not isinstance(text, str) or ":" not in text:
            continue
        for segment in text.split("\u00a6"):
            if ":" not in segment:
                continue
            key, value = segment.split(":", 1)
            key = key.strip()
            value = value.strip()
            if not key or len(key) > 64:
                continue
            if not re.match(r"^[A-Za-z_][\w .@/-]*$", key):
                continue
            fields.setdefault(key, value)


def _find_field_value(fields: dict[str, Any], source: str) -> Any:
    if source in fields:
        return fields[source]
    source_lower = source.lower()
    for key, value in fields.items():
        if str(key).lower() == source_lower:
            return value
    return None


def csv_row_fields(
    headers: list[str],
    row: list[str],
    *,
    mapping: dict[str, str] | None = None,
    flatten_json: bool = True,
    auto_aliases: bool = True,
    aliases: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Convert one CSV row into a flat Sigma-friendly field mapping.

    The original header names are kept. With ``auto_aliases`` dotted header
    paths also expose their last segment (``_source.data.win.system.eventID``
    becomes ``eventID``) and common firewall/EDR columns receive canonical
    aliases; ``aliases`` adds custom canonical → source-name groups and
    ``mapping`` maps columns to explicit canonical fields.
    """

    fields: dict[str, Any] = {}
    for index, value in enumerate(row):
        header = headers[index] if index < len(headers) else f"column_{index + 1}"
        text = value if isinstance(value, str) else str(value)
        fields[header] = text
        stripped = text.strip()
        if flatten_json and stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                _json_object_fields(header, parsed, fields)
        if auto_aliases and "." in header:
            leaf = header.rsplit(".", 1)[-1].strip()
            if leaf and _has_text_value(text):
                fields.setdefault(leaf, text)

    if auto_aliases:
        _extract_embedded_fields(fields)

    lowered = {str(key).lower(): value for key, value in fields.items()}
    compact: dict[str, Any] = {}
    for key, value in lowered.items():
        if _has_text_value(value):
            compact.setdefault(_compact_csv_key(key), value)

    def _lookup(alias: str) -> Any:
        alias_l = alias.lower()
        value = lowered.get(alias_l)
        if not _has_text_value(value) and "." in alias_l:
            suffix = "." + alias_l
            for key, candidate in lowered.items():
                if key.endswith(suffix) and _has_text_value(candidate):
                    return candidate
        if not _has_text_value(value):
            value = compact.get(_compact_csv_key(alias_l))
        return value

    if auto_aliases:
        for canonical, canonical_aliases in _CSV_CANONICAL_ALIASES.items():
            if canonical in fields:
                continue
            for alias in canonical_aliases:
                value = _lookup(alias)
                if _has_text_value(value):
                    fields[canonical] = value
                    break
        for header in list(fields):
            if not _has_text_value(fields.get(header)):
                continue
            canonical = _classify_csv_header(header)
            if canonical is not None and not _has_text_value(fields.get(canonical)):
                fields[canonical] = fields[header]

    for canonical, canonical_aliases in (aliases or {}).items():
        for alias in canonical_aliases:
            value = _lookup(alias)
            if _has_text_value(value):
                fields[canonical] = value
                break

    if mapping:
        for source, target in mapping.items():
            if not target:
                continue
            value = _find_field_value(fields, source)
            if value is not None:
                fields[target] = value

    if auto_aliases:
        protocol = fields.get("protocol")
        if isinstance(protocol, str):
            proto = protocol.strip()
            if proto in _PROTO_NAMES:
                fields.setdefault("protocol_id", proto)
                fields["protocol"] = _PROTO_NAMES[proto]
        _add_aliases(fields)
    return fields

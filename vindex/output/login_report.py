"""Standalone reports for extracted login events (HTML, CSV, JSON)."""

# ruff: noqa: E501 - the HTML template is easier to read with inline CSS/JS.

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from vindex.branding import display_version
from vindex.core.logins import (
    LoginEvent,
    sorted_login_events,
    summarize_login_events,
)

LOGIN_CSV_FIELDS = [
    "timestamp",
    "timestamp_raw",
    "kind",
    "status",
    "user",
    "source_ip",
    "source_port",
    "host",
    "service",
    "method",
    "product",
    "event",
    "source_file",
    "line",
    "message",
]

REPORT_FORMATS = ("html", "csv", "json")
KIND_LABELS = {
    "admin": "Administrative",
    "vpn": "VPN",
    "system": "System",
}
STATUS_LABELS = {
    "success": "Success",
    "failure": "Failure",
    "logout": "Logout",
}


def _iso(timestamp: datetime | None) -> str:
    return timestamp.astimezone(UTC).isoformat() if timestamp else ""


def _display_time(timestamp: datetime | None, fallback: str = "") -> str:
    if timestamp is None:
        return fallback
    return timestamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def render_login_csv(events: Iterable[LoginEvent]) -> str:
    """Render login events as a CSV document (header always present)."""

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=LOGIN_CSV_FIELDS)
    writer.writeheader()
    for event in sorted_login_events(events):
        writer.writerow(
            {
                "timestamp": _iso(event.timestamp),
                "timestamp_raw": event.timestamp_raw,
                "kind": event.kind,
                "status": event.status,
                "user": event.user,
                "source_ip": event.source_ip,
                "source_port": event.source_port,
                "host": event.host,
                "service": event.service,
                "method": event.method,
                "product": event.product,
                "event": event.event,
                "source_file": event.source_file,
                "line": event.line,
                "message": event.message,
            }
        )
    return buffer.getvalue()


def render_login_json(
    events: Iterable[LoginEvent],
    *,
    summary: dict[str, Any] | None = None,
    target: str = "",
) -> str:
    """Render login events and their summary as a structured JSON report."""

    ordered = sorted_login_events(events)
    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "target": target,
        "summary": summary if summary is not None else summarize_login_events(ordered),
        "events": [event.to_dict() for event in ordered],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def _attr(value: Any) -> str:
    return escape(str(value or ""), quote=True)


def _event_search(event: LoginEvent) -> str:
    return " ".join(
        [
            event.timestamp_raw,
            event.kind,
            event.status,
            event.user,
            event.source_ip,
            event.source_port,
            event.host,
            event.service,
            event.method,
            event.product,
            event.event,
            event.source_file,
            str(event.line),
            event.message,
        ]
    ).lower()


def _account_search(account: dict[str, Any]) -> str:
    return " ".join(
        [
            str(account.get("kind") or ""),
            str(account.get("user") or ""),
            " ".join(str(item) for item in account.get("sources") or []),
            " ".join(str(item) for item in account.get("hosts") or []),
            " ".join(str(item) for item in account.get("services") or []),
            " ".join(str(item) for item in account.get("products") or []),
        ]
    ).lower()


def _kind_badge(kind: str) -> str:
    label = KIND_LABELS.get(kind, kind or "?")
    return f'<span class="badge kind-{_attr(kind)}">{escape(label)}</span>'


def _status_badge(status: str) -> str:
    label = STATUS_LABELS.get(status, status or "?")
    return f'<span class="badge status-{_attr(status)}">{escape(label)}</span>'


def _account_rows(summary: dict[str, Any]) -> str:
    rows: list[str] = []
    for account in summary.get("accounts", []):
        kind = str(account.get("kind") or "")
        rows.append(
            "<tr data-kind=\"{kind}\" data-search=\"{search}\">"
            "<td class=\"user\">{user}</td>"
            "<td>{kind_badge}</td>"
            "<td class=\"num\">{total}</td>"
            "<td class=\"num ok\">{success}</td>"
            "<td class=\"num bad\">{failure}</td>"
            "<td class=\"num\">{logout}</td>"
            "<td>{last}</td>"
            "<td>{sources}</td>"
            "<td>{hosts}</td>"
            "<td>{services}</td>"
            "</tr>".format(
                kind=_attr(kind),
                search=_attr(_account_search(account)),
                user=escape(str(account.get("user") or "(unknown)")),
                kind_badge=_kind_badge(kind),
                total=escape(str(account.get("total", 0))),
                success=escape(str(account.get("success", 0))),
                failure=escape(str(account.get("failure", 0))),
                logout=escape(str(account.get("logout", 0))),
                last=escape(
                    str(account.get("last_seen") or account.get("last_failure") or "")
                ),
                sources=escape(", ".join(account.get("sources") or [])[:200]),
                hosts=escape(", ".join(account.get("hosts") or [])[:200]),
                services=escape(", ".join(account.get("services") or [])[:200]),
            )
        )
    return "\n".join(rows)


def _event_rows(events: list[LoginEvent]) -> str:
    rows: list[str] = []
    for event in events:
        port = f":{event.source_port}" if event.source_port else ""
        location = (
            f"{event.source_file}:{event.line}"
            if event.source_file
            else str(event.line or "")
        )
        rows.append(
            "<tr data-kind=\"{kind}\" data-status=\"{status}\" data-search=\"{search}\">"
            "<td class=\"ts\">{when}</td>"
            "<td>{kind_badge}</td>"
            "<td>{status_badge}</td>"
            "<td class=\"user\">{user}</td>"
            "<td>{ip}</td>"
            "<td>{host}</td>"
            "<td>{service}</td>"
            "<td>{method}</td>"
            "<td>{product}</td>"
            "<td>{event_name}</td>"
            "<td class=\"loc\">{loc}</td>"
            "<td class=\"msg\">{message}</td>"
            "</tr>".format(
                kind=_attr(event.kind),
                status=_attr(event.status),
                search=_attr(_event_search(event)),
                when=escape(_display_time(event.timestamp, event.timestamp_raw)),
                kind_badge=_kind_badge(event.kind),
                status_badge=_status_badge(event.status),
                user=escape(event.user),
                ip=escape(f"{event.source_ip}{port}"),
                host=escape(event.host),
                service=escape(event.service),
                method=escape(event.method),
                product=escape(event.product),
                event_name=escape(event.event),
                loc=escape(location),
                message=escape(event.message),
            )
        )
    return "\n".join(rows)


def _source_rows(summary: dict[str, Any]) -> str:
    rows: list[str] = []
    for source in summary.get("sources", [])[:50]:
        rows.append(
            "<tr><td>{ip}</td><td class=\"num\">{total}</td><td>{users}</td>"
            "<td>{kinds}</td></tr>".format(
                ip=escape(str(source.get("ip") or "")),
                total=escape(str(source.get("total") or 0)),
                users=escape(", ".join(source.get("users") or [])[:300]),
                kinds=escape(", ".join(source.get("kinds") or [])),
            )
        )
    return "\n".join(rows)


def render_login_html(
    events: Iterable[LoginEvent],
    *,
    summary: dict[str, Any] | None = None,
    target: str = "",
    title: str = "Vindex login report",
    max_events: int = 5000,
) -> str:
    """Render a self-contained, filterable HTML report of login events."""

    all_events = sorted_login_events(events)
    if summary is None:
        summary = summarize_login_events(all_events)
    display_events = list(reversed(all_events))  # newest first
    total_events = len(display_events)
    truncated = bool(max_events and total_events > max_events)
    if truncated:
        display_events = display_events[:max_events]

    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    total = int(summary.get("total", total_events))
    kind_cards = []
    for kind in ("admin", "vpn", "system"):
        stats = (summary.get("by_kind") or {}).get(kind) or {}
        kind_cards.append(
            "<div class=\"card kind-card\">"
            "<div class=\"card-title\">{label}</div>"
            "<div class=\"card-value\">{total}</div>"
            "<div class=\"card-sub\">ok {ok} · fail {fail} · out {logout}</div>"
            "</div>".format(
                label=escape(KIND_LABELS.get(kind, kind)),
                total=escape(str(stats.get("total", 0))),
                ok=escape(str(stats.get("success", 0))),
                fail=escape(str(stats.get("failure", 0))),
                logout=escape(str(stats.get("logout", 0))),
            )
        )
    first_seen = escape(str(summary.get("first_seen") or "—"))
    last_seen = escape(str(summary.get("last_seen") or "—"))
    note = ""
    if truncated:
        note = (
            f'<p class="note">Showing the most recent {len(display_events):,} of '
            f"{total_events:,} events. Export CSV/JSON for the full set or raise "
            "<code>--max-events</code> (0 = unlimited).</p>"
        )
    else:
        note = f'<p class="note">Showing {len(display_events):,} of {total_events:,} events.</p>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title>
<style>
:root {{
  --bg: #f6f7f9; --panel: #ffffff; --ink: #1b2430; --muted: #627083;
  --line: #dce1e8; --accent: #e07a1f; --ok: #1f8a4c; --bad: #c0392b;
  --admin: #7c3aed; --vpn: #0f76b5; --system: #475569;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--ink);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
header {{ background: #111827; color: #f8fafc; padding: 22px 28px; }}
header .brand {{ font-size: 12px; letter-spacing: .08em; text-transform: uppercase;
  color: #f59e0b; font-weight: 700; }}
header h1 {{ margin: 6px 0 8px; font-size: 24px; }}
header .meta {{ color: #cbd5e1; font-size: 12px; }}
main {{ max-width: 1500px; margin: 0 auto; padding: 22px 24px 40px; }}
h2 {{ font-size: 17px; margin: 26px 0 10px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px; margin-top: 18px; }}
.card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 14px 16px; }}
.card-title {{ font-size: 12px; color: var(--muted); text-transform: uppercase;
  letter-spacing: .05em; }}
.card-value {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
.card-sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
.kind-card {{ border-top: 4px solid var(--system); }}
.panel {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 14px 16px; overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--line);
  vertical-align: top; }}
th {{ position: sticky; top: 0; background: #f1f5f9; font-size: 11px;
  text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
td.ok {{ color: var(--ok); }} td.bad {{ color: var(--bad); }}
td.user {{ font-weight: 600; }}
td.ts {{ white-space: nowrap; }}
td.loc {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px;
  color: var(--muted); max-width: 260px; overflow-wrap: anywhere; }}
td.msg {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px;
  max-width: 520px; overflow-wrap: anywhere; color: #334155; }}
tr[data-kind="admin"] td:first-child {{ box-shadow: inset 3px 0 0 var(--admin); }}
tr[data-kind="vpn"] td:first-child {{ box-shadow: inset 3px 0 0 var(--vpn); }}
tr[data-kind="system"] td:first-child {{ box-shadow: inset 3px 0 0 var(--system); }}
.badge {{ display: inline-block; padding: 1px 7px; border-radius: 999px;
  font-size: 11px; font-weight: 600; white-space: nowrap; }}
.kind-admin {{ background: #ede9fe; color: var(--admin); }}
.kind-vpn {{ background: #dbeafe; color: var(--vpn); }}
.kind-system {{ background: #e2e8f0; color: var(--system); }}
.status-success {{ background: #dcfce7; color: var(--ok); }}
.status-failure {{ background: #fee2e2; color: var(--bad); }}
.status-logout {{ background: #f1f5f9; color: var(--muted); }}
.controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 0 0 12px; align-items: center; }}
.controls input, .controls select {{ padding: 7px 9px; border: 1px solid var(--line);
  border-radius: 7px; background: #fff; font-size: 13px; }}
.controls input[type="search"] {{ min-width: 260px; flex: 1 1 260px; }}
.note {{ color: var(--muted); font-size: 12px; margin: 8px 0 0; }}
code {{ background: #eef2f7; padding: 1px 4px; border-radius: 4px; }}
@media print {{ header {{ background: #fff; color: #111; }}
  header .meta, header .brand {{ color: #444; }} .controls {{ display: none; }}
  body {{ background: #fff; }} .panel, .card {{ border-color: #bbb; }} }}
</style>
</head>
<body>
<header>
  <div class="brand">Vindex · Login extraction</div>
  <h1>{escape(title)}</h1>
  <div class="meta">Target: {escape(target or "—")} &nbsp;·&nbsp; Generated: {generated} &nbsp;·&nbsp; vindex {escape(display_version())}</div>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="card-title">Total events</div><div class="card-value">{total}</div><div class="card-sub">{int(summary.get("unique_users", 0))} account(s)</div></div>
    <div class="card"><div class="card-title">Success</div><div class="card-value" style="color:var(--ok)">{int(summary.get("success", 0))}</div></div>
    <div class="card"><div class="card-title">Failure</div><div class="card-value" style="color:var(--bad)">{int(summary.get("failure", 0))}</div></div>
    <div class="card"><div class="card-title">Logout</div><div class="card-value">{int(summary.get("logout", 0))}</div></div>
    <div class="card"><div class="card-title">Period</div><div class="card-sub" style="margin-top:8px">{first_seen}<br>→ {last_seen}</div></div>
  </div>

  <h2>Categories</h2>
  <div class="cards">
    {''.join(kind_cards)}
  </div>

  <h2>Accounts</h2>
  <div class="panel">
    <div class="controls">
      <input id="accountSearch" type="search" placeholder="Filter accounts (user, source, host, service)…">
    </div>
    <table id="accounts">
      <thead><tr>
        <th>User</th><th>Category</th><th>Total</th><th>Success</th><th>Failure</th>
        <th>Logout</th><th>Last seen (UTC)</th><th>Sources</th><th>Hosts</th><th>Services</th>
      </tr></thead>
      <tbody>
{_account_rows(summary)}
      </tbody>
    </table>
  </div>

  <h2>Login events</h2>
  <div class="panel">
    <div class="controls">
      <input id="eventSearch" type="search" placeholder="Search events (user, IP, host, message)…">
      <select id="kindFilter">
        <option value="">All categories</option>
        <option value="admin">Administrative</option>
        <option value="vpn">VPN</option>
        <option value="system">System</option>
      </select>
      <select id="statusFilter">
        <option value="">All statuses</option>
        <option value="success">Success</option>
        <option value="failure">Failure</option>
        <option value="logout">Logout</option>
      </select>
      <span class="note" id="eventCount"></span>
    </div>
    <table id="events">
      <thead><tr>
        <th>Time</th><th>Category</th><th>Status</th><th>User</th><th>Source</th>
        <th>Host</th><th>Service</th><th>Method</th><th>Product</th><th>Event</th>
        <th>Location</th><th>Message</th>
      </tr></thead>
      <tbody>
{_event_rows(display_events)}
      </tbody>
    </table>
    {note}
  </div>

  <h2>Top sources</h2>
  <div class="panel">
    <table id="sources">
      <thead><tr><th>Source IP</th><th>Events</th><th>Users</th><th>Categories</th></tr></thead>
      <tbody>
{_source_rows(summary)}
      </tbody>
    </table>
  </div>
</main>
<script>
(function () {{
  function apply() {{
    var q = (document.getElementById('eventSearch').value || '').toLowerCase();
    var k = document.getElementById('kindFilter').value;
    var s = document.getElementById('statusFilter').value;
    var rows = document.querySelectorAll('#events tbody tr');
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {{
      var r = rows[i];
      var ok = (!q || (r.dataset.search || '').indexOf(q) !== -1)
        && (!k || r.dataset.kind === k)
        && (!s || r.dataset.status === s);
      r.style.display = ok ? '' : 'none';
      if (ok) shown++;
    }}
    document.getElementById('eventCount').textContent = shown + ' shown';
    var aq = (document.getElementById('accountSearch').value || '').toLowerCase();
    var arows = document.querySelectorAll('#accounts tbody tr');
    for (var j = 0; j < arows.length; j++) {{
      var ar = arows[j];
      ar.style.display = (!aq || (ar.dataset.search || '').indexOf(aq) !== -1) ? '' : 'none';
    }}
  }}
  ['eventSearch', 'kindFilter', 'statusFilter', 'accountSearch'].forEach(function (id) {{
    var el = document.getElementById(id);
    if (el) el.addEventListener('input', apply);
    if (el) el.addEventListener('change', apply);
  }});
  apply();
}})();
</script>
</body>
</html>
"""
    return html


def infer_report_format(path: str | Path, explicit: str | None = None) -> str:
    """Resolve the report format from an explicit value or the file suffix."""

    if explicit:
        fmt = explicit.strip().lower()
        if fmt not in REPORT_FORMATS:
            raise ValueError(
                f"Unknown report format {explicit!r}. Available: "
                + ", ".join(REPORT_FORMATS)
            )
        return fmt
    suffix = Path(path).suffix.lower().lstrip(".")
    return suffix if suffix in REPORT_FORMATS else "html"


def write_login_report(
    path: str | Path,
    events: Iterable[LoginEvent],
    *,
    summary: dict[str, Any] | None = None,
    target: str = "",
    report_format: str | None = None,
    title: str | None = None,
    max_events: int = 5000,
) -> tuple[Path, str]:
    """Write a standalone login report; returns ``(path, format)``."""

    out_path = Path(path).expanduser()
    fmt = infer_report_format(out_path, report_format)
    event_list = list(events)
    if summary is None:
        summary = summarize_login_events(event_list)
    if fmt == "csv":
        text = render_login_csv(event_list)
    elif fmt == "json":
        text = render_login_json(event_list, summary=summary, target=target) + "\n"
    else:
        text = render_login_html(
            event_list,
            summary=summary,
            target=target,
            title=title or "Vindex login report",
            max_events=max_events,
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    return out_path, fmt

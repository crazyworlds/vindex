"""DFIR timeline HTML report: a self-contained, filterable view of the merged timeline CSV.

Reads the Timesketch-compatible timeline CSV produced by :mod:`vindex.core.timeline`
and renders it as a single HTML file that opens offline on an air-gapped workstation.

Design goals (mirroring :mod:`vindex.output.html`):

* **Self-contained.** No CDN, no web fonts, no build step: one ``.html`` file with
  embedded CSS and JavaScript.
* **Findings first.** Rows that carry a finding (a Sigma/YARA/IOC hit or a finding
  origin such as ``external``/``exports``/``ransomware``) are highlighted and can be
  isolated with the "findings only" filter.
* **Readable without JavaScript.** All events are rendered server-side in
  chronological order; host/channel/Event ID/origin filters and live text search are
  progressive enhancement.
* **Summary up front.** Stat cards (events, findings, hosts, channels, Event IDs,
  time range) give an analyst an immediate picture of the scope.
"""

from __future__ import annotations

import html as _html_mod
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.core.timeline import TIMELINE_COLUMNS, read_rows

_FINDING_ORIGINS = ("external", "exports", "ransomware")

_TABLE_COLUMNS = (
    "datetime",
    "host",
    "channel",
    "event_id",
    "provider",
    "user",
    "origin",
    "source_file",
    "sigma",
    "ioc",
    "yara",
    "message",
)

_NO_TIME = "9999-12-31T23:59:59.999999Z"


def _esc(value: Any) -> str:
    return _html_mod.escape(str(value), quote=True)


def _fmt_int(value: int) -> str:
    return f"{value:,}"


def _is_finding(row: dict[str, str]) -> bool:
    """A row carries a finding when a rule/IOC/YARA hit or a finding origin is set."""
    origin = row.get("origin", "")
    if origin.startswith(_FINDING_ORIGINS):
        return True
    return any(row.get(name, "") for name in ("sigma", "ioc", "yara"))


def _chip(label: str, value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    return f'<span class="chip">{_esc(label)} {_esc(value)}</span>'


TABLE_FIELDS = (
    "host",
    "channel",
    "event_id",
    "provider",
    "user",
    "origin",
    "source_file",
    "sigma",
    "ioc",
    "yara",
    "message",
    "summary",
)


def _search_text(row: dict[str, str]) -> str:
    parts = [row.get(name, "") for name in TABLE_FIELDS]
    return " ".join(parts).lower()


def _compute_stats(rows: list[dict[str, str]]) -> dict[str, Any]:
    hosts: Counter[str] = Counter()
    channels: Counter[str] = Counter()
    event_ids: Counter[str] = Counter()
    providers: Counter[str] = Counter()
    origins: Counter[str] = Counter()
    findings = 0
    timed: list[str] = []
    for row in rows:
        host = row.get("host", "")
        channel = row.get("channel", "")
        event_id = row.get("event_id", "")
        provider = row.get("provider", "")
        origin = row.get("origin", "")
        if host:
            hosts[host] += 1
        if channel:
            channels[channel] += 1
        if event_id:
            event_ids[event_id] += 1
        if provider:
            providers[provider] += 1
        if origin:
            origins[origin] += 1
        if _is_finding(row):
            findings += 1
        stamp = row.get("datetime", "")
        if stamp and stamp != _NO_TIME:
            timed.append(stamp)
    first_seen = min(timed) if timed else None
    last_seen = max(timed) if timed else None
    return {
        "total": len(rows),
        "findings": findings,
        "hosts": len(hosts),
        "channels": len(channels),
        "event_ids": len(event_ids),
        "providers": len(providers),
        "origins": len(origins),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "top_hosts": hosts.most_common(10),
        "top_channels": channels.most_common(10),
        "top_event_ids": event_ids.most_common(10),
        "top_origins": origins.most_common(10),
    }


class TimelineReportWriter:
    """Build a self-contained HTML DFIR report from a merged timeline CSV."""

    def __init__(
        self,
        timeline_path: Path | str,
        out_path: Path | str,
        *,
        title: str = "Vindex — DFIR timeline report",
        meta: dict[str, Any] | None = None,
    ) -> None:
        self.timeline_path = Path(timeline_path)
        self.out_path = Path(out_path)
        self.title = title
        self.meta = dict(meta or {})
        self.out_path.parent.mkdir(parents=True, exist_ok=True)

    def write(self) -> int:
        """Render the timeline CSV to HTML. Returns the number of event rows."""
        rows = list(read_rows(self.timeline_path))
        stats = _compute_stats(rows)
        html = self._render(rows, stats)
        self.out_path.write_text(html, encoding="utf-8")
        return len(rows)

    # -- rendering -------------------------------------------------------

    def _header_meta(self) -> str:
        parts: list[str] = []
        run_id = self.meta.get("run_id")
        if run_id:
            parts.append(f'<span class="meta"><b>Run ID:</b> {_esc(run_id)}</span>')
        scope = self.meta.get("scope")
        if scope:
            parts.append(f'<span class="meta"><b>Scope:</b> {_esc(scope)}</span>')
        since = self.meta.get("since")
        until = self.meta.get("until")
        if since or until:
            parts.append(
                f'<span class="meta"><b>Window:</b> {_esc(since or "")} &rarr; '
                f'{_esc(until or "")}</span>'
            )
        source = self.meta.get("source_csv") or str(self.timeline_path)
        parts.append(f'<span class="meta"><b>Source:</b> {_esc(source)}</span>')
        generated = self.meta.get("generated_at") or datetime.now(UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        parts.append(f'<span class="meta"><b>Generated:</b> {_esc(generated)}</span>')
        return "".join(parts)

    def _stat_card(self, label: str, value: str, kind: str = "") -> str:
        return (
            f'<div class="stat-card {kind}">'
            f'<div class="stat-value">{_esc(value)}</div>'
            f'<div class="stat-label">{_esc(label)}</div>'
            f"</div>"
        )

    def _stats_html(self, stats: dict[str, Any]) -> str:
        cards = [
            self._stat_card("Eventi", _fmt_int(stats["total"])),
            self._stat_card("Findings", _fmt_int(stats["findings"]), "finding"),
            self._stat_card("Host", _fmt_int(stats["hosts"])),
            self._stat_card("Canali", _fmt_int(stats["channels"])),
            self._stat_card("Event ID", _fmt_int(stats["event_ids"])),
        ]
        if stats["first_seen"] and stats["last_seen"]:
            cards.append(
                self._stat_card(
                    "Intervallo",
                    f"{stats['first_seen']} &rarr; {stats['last_seen']}",
                    "time",
                )
            )
        return f'<div class="stats">{"".join(cards)}</div>'

    def _breakdown_html(self, stats: dict[str, Any]) -> str:
        blocks: list[str] = []

        def block(title: str, items: list[tuple[str, int]]) -> str:
            if not items:
                return ""
            rows = "".join(
                f'<tr><td>{_esc(name)}</td><td class="num">{_fmt_int(count)}</td></tr>'
                for name, count in items
            )
            return (
                f'<details class="block"><summary>{_esc(title)}</summary>'
                f'<table class="compact"><thead><tr><th>Valore</th><th>N.</th></tr></thead>'
                f"<tbody>{rows}</tbody></table></details>"
            )

        blocks.append(block("Host", stats["top_hosts"]))
        blocks.append(block("Canali", stats["top_channels"]))
        blocks.append(block("Event ID", stats["top_event_ids"]))
        blocks.append(block("Origine", stats["top_origins"]))
        return "".join(blocks)

    def _filters_html(self) -> str:
        return f"""
<div class="filters">
  <form id="timelineFilters" onchange="return false;" oninput="return false;">
    <label><input type="checkbox" id="findingOnly" /> Mostra solo i finding</label>
    <input type="text" id="fHost" placeholder="Filtra per host" list="dHost" />
    <input type="text" id="fChannel" placeholder="Filtra per canale" list="dChannel" />
    <input type="text" id="fEventId" placeholder="Filtra per Event ID" list="dEventId" />
    <input type="text" id="fOrigin" placeholder="Filtra per origine" list="dOrigin" />
    <input type="text" id="fSearch" placeholder="Cerca nel testo (host, canale, messaggio, …)" />
    <button type="button" id="fClear">Azzera filtri</button>
  </form>
  <datalist id="dHost"></datalist>
  <datalist id="dChannel"></datalist>
  <datalist id="dEventId"></datalist>
  <datalist id="dOrigin"></datalist>
  <div class="filterStats">
    Visibili: <b id="statEvents">0</b> eventi &middot;
    <b id="statFindings">0</b> finding
  </div>
</div>
"""

    def _row_html(self, row: dict[str, str], index: int) -> str:
        finding = _is_finding(row)
        row_cls = "event-row finding" if finding else "event-row"
        cells: list[str] = []
        for name in _TABLE_COLUMNS:
            cells.append(f'<td class="col-{name}">{_esc(row.get(name, ""))}</td>')
        chips = "".join(
            _chip(label, row.get(key, ""))
            for label, key in (("σ", "sigma"), ("IOC", "ioc"), ("YARA", "yara"))
        )
        search = _search_text(row)
        attrs = (
            f'data-host="{_esc(row.get("host",""))}"'
            f' data-channel="{_esc(row.get("channel",""))}"'
            f' data-eventid="{_esc(row.get("event_id",""))}"'
            f' data-provider="{_esc(row.get("provider",""))}"'
            f' data-user="{_esc(row.get("user",""))}"'
            f' data-origin="{_esc(row.get("origin",""))}"'
            f' data-sourcefile="{_esc(row.get("source_file",""))}"'
            f' data-sigma="{_esc(row.get("sigma",""))}"'
            f' data-ioc="{_esc(row.get("ioc",""))}"'
            f' data-yara="{_esc(row.get("yara",""))}"'
            f' data-message="{_esc(row.get("message",""))}"'
            f' data-summary="{_esc(row.get("summary",""))}"'
            f' data-finding="{1 if finding else 0}"'
            f' data-search="{_esc(search)}"'
        )
        chips_html = f'<span class="finding-chips">{chips}</span>' if chips else ""
        return f'<tr class="{row_cls}" {attrs}>{"".join(cells)}{chips_html}</tr>'

    def _table_html(self, rows: list[dict[str, str]]) -> str:
        thead = "".join(
            f'<th class="col-{name}">{_esc(name)}</th>' for name in _TABLE_COLUMNS
        )
        body = "".join(self._row_html(row, i) for i, row in enumerate(rows))
        return (
            '<table class="timeline" id="timelineTable">'
            f"<thead><tr>{thead}</tr></thead>"
            f"<tbody>{body}</tbody>"
            "</table>"
        )

    def _script_html(self, datalists: dict[str, list[str]]) -> str:
        def options(key: str, values: list[str]) -> str:
            return "".join(f'<option value="{_esc(v)}">{_esc(v)}</option>' for v in values)

        return f"""
<script>
(function(){{
  var rows = document.querySelectorAll('#timelineTable tbody tr.event-row');
  var findingOnly = document.getElementById('findingOnly');
  var fHost = document.getElementById('fHost');
  var fChannel = document.getElementById('fChannel');
  var fEventId = document.getElementById('fEventId');
  var fOrigin = document.getElementById('fOrigin');
  var fSearch = document.getElementById('fSearch');
  var fClear = document.getElementById('fClear');
  var statEvents = document.getElementById('statEvents');
  var statFindings = document.getElementById('statFindings');
  function apply(){{
    var fo = findingOnly.checked;
    var h = (fHost.value || '').toLowerCase();
    var c = (fChannel.value || '').toLowerCase();
    var e = (fEventId.value || '').toLowerCase();
    var o = (fOrigin.value || '').toLowerCase();
    var s = (fSearch.value || '').toLowerCase();
    var ve = 0, vf = 0;
    rows.forEach(function(row){{
      var match = (!fo || row.dataset.finding === '1')
        && (row.dataset.host || '').indexOf(h) !== -1
        && (row.dataset.channel || '').indexOf(c) !== -1
        && (row.dataset.eventid || '').indexOf(e) !== -1
        && (row.dataset.origin || '').indexOf(o) !== -1
        && (row.dataset.search || '').indexOf(s) !== -1;
      row.style.display = match ? '' : 'none';
      if (match) {{
        ve++;
        if (row.dataset.finding === '1') vf++;
      }}
    }});
    statEvents.textContent = ve.toLocaleString();
    statFindings.textContent = vf.toLocaleString();
  }}
  [findingOnly, fHost, fChannel, fEventId, fOrigin, fSearch].forEach(function(el){{
    el.addEventListener('input', apply);
  }});
  fClear.addEventListener('click', function(){{
    findingOnly.checked = false;
    fHost.value = '';
    fChannel.value = '';
    fEventId.value = '';
    fOrigin.value = '';
    fSearch.value = '';
    apply();
  }});
  apply();
}})();
</script>
{datalists.get('host', '')}
{datalists.get('channel', '')}
{datalists.get('event_id', '')}
{datalists.get('origin', '')}
"""

    def _render(self, rows: list[dict[str, str]], stats: dict[str, Any]) -> str:
        datalists = {
            "host": [name for name, _ in stats["top_hosts"]],
            "channel": [name for name, _ in stats["top_channels"]],
            "event_id": [name for name, _ in stats["top_event_ids"]],
            "origin": [name for name, _ in stats["top_origins"]],
        }
        return f"""<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(self.title)}</title>
<style>
{self._css()}
</style>
</head>
<body>
<div class="shell">
  <header class="banner">
    <h1>{_esc(self.title)}</h1>
    <div class="bmeta">{self._header_meta()}</div>
  </header>
  {self._stats_html(stats)}
  <div class="breakdown">{self._breakdown_html(stats)}</div>
  {self._filters_html()}
  <p class="note">
    I {_fmt_int(stats['total'])} eventi sono elencati in ordine cronologico. Le righe con un
    finding (sigma, IOC o YARA, oppure provenienza esterna/esportazione/ransomware) sono
    evidenziate. I dati completi si trovano nel file CSV sorgente.
  </p>
  {self._table_html(rows)}
  {self._script_html(datalists)}
</div>
</body>
</html>"""

    @staticmethod
    def _css() -> str:
        return """
* {{ box-sizing: border-box; }}
body {{
  font-family: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  margin: 0; background: #f5f7fa; color: #1f2937; line-height: 1.45;
}}
.shell {{ max-width: 1400px; margin: 24px auto; padding: 0 16px; }}
.banner {{ border-bottom: 2px solid #cbd5e1; padding-bottom: 12px; margin-bottom: 16px; }}
.banner h1 {{ margin: 0 0 8px 0; font-size: 1.4rem; letter-spacing: -0.2px; }}
.banner .bmeta {{ font-size: 0.86rem; color: #475569; display: flex; gap: 16px; flex-wrap: wrap; }}
.banner .bmeta span.meta {{ white-space: nowrap; }}
.stats {{ display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 16px; }}
.stat-card {{
  background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 14px;
  min-width: 140px; text-align: center;
}}
.stat-card.finding {{ border-left: 4px solid #ef4444; }}
.stat-card.time {{ border-left: 4px solid #0ea5e9; }}
.stat-value {{ font-size: 1.6rem; font-weight: 700; color: #111827; }}
.stat-card.finding .stat-value {{ color: #ef4444; }}
.stat-label {{ font-size: 0.78rem; color: #64748b; text-transform: uppercase; letter-spacing: 0.4px; }}
.breakdown {{ margin-bottom: 16px; }}
.breakdown .block {{ margin-bottom: 8px; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; }}
.breakdown summary {{
  padding: 8px 12px; font-weight: 600; font-size: 0.9rem; cursor: pointer; outline: none;
  list-style: none;
}}
.breakdown summary::marker {{ display: none; }}
.breakdown table.compact {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
.breakdown table.compact th {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #e2e8f0; }}
.breakdown table.compact td {{ padding: 5px 10px; border-bottom: 1px solid #f1f5f9; }}
.breakdown table.compact td.num {{ text-align: right; }}
.filters {{
  background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 16px;
  margin-bottom: 16px; display: flex; gap: 10px; flex-wrap: wrap; align-items: center;
}}
.filters form {{ display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }}
.filters label {{ font-size: 0.85rem; color: #334155; display: flex; align-items: center; gap: 6px; }}
.filters input {{ padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 0.87rem; min-width: 150px; }}
.filters button {{ padding: 6px 14px; border: 1px solid #cbd5e1; border-radius: 6px; background: #f8fafc; color: #334155; cursor: pointer; font-size: 0.87rem; }}
.filters button:hover {{ background: #e2e8f0; }}
.filterStats {{ margin-top: 8px; font-size: 0.87rem; color: #475569; }}
.note {{ font-size: 0.86rem; color: #475569; margin: 0 0 12px 0; }}
table.timeline {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; font-size: 0.84rem; }}
table.timeline th {{
  background: #f1f5f9; border-bottom: 1px solid #e2e8f0; text-align: left; padding: 7px 10px;
  font-weight: 600; font-size: 0.78rem; color: #475569; position: sticky; top: 0; z-index: 2;
}}
table.timeline td {{ padding: 6px 10px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
table.timeline tbody tr {{ transition: background 0.05s; }}
table.timeline tbody tr:nth-child(even) {{ background: #fafbfc; }}
table.timeline tbody tr.finding {{ border-left: 4px solid #ef4444; background: #fef2f2; }}
table.timeline tbody tr.finding:nth-child(even) {{ background: #fee2e2; }}
.col-datetime {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; }}
.col-host, .col-channel, .col-eventid, .col-provider, .col-user, .col-origin {{ white-space: nowrap; }}
.col-sourcefile {{ max-width: 240px; overflow: hidden; text-overflow: ellipsis; font-family: ui-monospace, monospace; font-size: 0.78rem; }}
.col-message {{ max-width: 420px; }}
.finding-chips {{ margin-top: 4px; }}
.chip {{
  display: inline-block; background: #eef2ff; border: 1px solid #c7d2fe; border-radius: 10px;
  padding: 1px 8px; font-size: 0.76rem; color: #3730a3; margin-right: 6px; margin-bottom: 3px;
}}
</style>
"""


def write_timeline_report(
    timeline_path: Path | str,
    out_path: Path | str,
    *,
    title: str = "Vindex — DFIR timeline report",
    meta: dict[str, Any] | None = None,
) -> int:
    """Convenience: render ``timeline_path`` to an HTML report at ``out_path``.

    Returns the number of event rows rendered.
    """
    writer = TimelineReportWriter(timeline_path, out_path, title=title, meta=meta)
    return writer.write()

"""HTML output handler: a self-contained, filterable DFIR report.

The report is a single ``.html`` file with no external dependencies (no CDN, no
web fonts, no build step), so it opens offline on an air-gapped workstation.

Design goals (informed by DFIR review workflows):

* **Evidence is the result of the locator.** Each finding has a *How to find it*
  panel (the reproducible locator: a ``SELECT ... WHERE pk`` for SQL, or the
  ``path:line`` + SHA-256 for files/logs) and an *Evidence* panel that shows the
  **result of that locator** — the actual detected row/data, not the rule's own
  metadata.
* **Readable without JavaScript.** Findings, locators and evidence are rendered
  server-side. Severity filtering and the open/close-all controls are
  progressive enhancement.
* **Compact by default.** Every collapsible panel is closed initially; an
  *Open all / Close all* control expands them in one click.

The whole document is written once on ``finalize`` (matches are accumulated in
memory), like the SARIF handler.
"""

from __future__ import annotations

import base64
import json
from html import escape
from pathlib import Path
from typing import Any

from vindex.branding import ICON_SVG
from vindex.exceptions import OutputError
from vindex.models import RuleMatch, ScanResult
from vindex.output.base import AbstractOutputHandler

_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_SEV_CLASS = {
    "CRITICAL": "crit",
    "HIGH": "high",
    "MEDIUM": "med",
    "LOW": "low",
    "INFO": "info",
}


class HTMLHandler(AbstractOutputHandler):
    """Accumulates matches and writes a filterable HTML report on finalize."""

    def __init__(self, path: str, title: str = "Vindex scan report") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.title = title
        self._matches: list[RuleMatch] = []

    def write_match(self, match: RuleMatch) -> None:
        self._matches.append(match)

    def write_result(self, result: ScanResult) -> None:
        # Findings are self-contained; the summary is derived from the matches
        # themselves at finalize time.
        pass

    def finalize(self) -> None:
        rows = [self._row(m) for m in self._matches]
        # Stable, review-friendly order: severity, then table, then timestamp.
        rows.sort(key=lambda r: (_SEVERITIES.index(r["severity"])
                                 if r["severity"] in _SEVERITIES else len(_SEVERITIES),
                                 r["table"], r["timestamp"] or ""))
        summary = self._summary(rows)
        html = _render(self.title, rows, summary)
        try:
            self.path.write_text(html, encoding="utf-8")
        except OSError as exc:
            raise OutputError(f"Failed to write HTML report: {exc}") from exc

    @staticmethod
    def _row(match: RuleMatch) -> dict[str, Any]:
        meta = match.meta or {}
        return {
            "rule_id": match.rule_id,
            "rule_type": match.rule_type,
            "rule_name": match.rule_name,
            "severity": (match.severity or "INFO").upper(),
            "tags": match.tags,
            "meta": meta,
            "matched_data": match.matched_data,
            # The actual detected row (result of the locator query), when the
            # scanner captured it. Falls back to matched_data for file/log rules.
            "row_data": meta.get("row_data"),
            "row_pk": match.row_pk,
            "table": match.table,
            "timestamp": match.timestamp.isoformat() if match.timestamp else None,
        }

    @staticmethod
    def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
        by_severity = {sev: 0 for sev in _SEVERITIES}
        for row in rows:
            sev = row["severity"]
            by_severity[sev] = by_severity.get(sev, 0) + 1
        return {"total": len(rows), "by_severity": by_severity}


# -- rendering helpers ------------------------------------------------------


def _esc(value: Any) -> str:
    return escape(str(value), quote=True)


def _sql_ident(name: str) -> str:
    return "`" + name.replace("`", "``") + "`"


def _sql_literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def _locator(row: dict[str, Any]) -> tuple[str, str, str]:
    """Return (kind, title, body) describing where the finding lives.

    ``kind`` is one of ``sql``, ``file``, ``log`` or ``other`` and drives the
    small hint label shown next to the locator.
    """

    meta = row.get("meta") or {}
    path = meta.get("file") or meta.get("path")

    # Files / logs modules carry a filesystem path in meta.
    if path:
        line = meta.get("line")
        sha = meta.get("sha256")
        location = f"{path}:{line}" if line not in (None, "") else str(path)
        parts = [f"File: {location}"]
        if line not in (None, ""):
            parts.append(f"Re-read line: sed -n '{line}p' {path}")
        if sha:
            parts.append(f"SHA-256: {sha}")
        kind = "log" if line not in (None, "") else "file"
        return kind, "How to find it (file / log)", "\n".join(parts)

    # SQL module: build a reproducible query from table + primary key.
    table = row.get("table") or ""
    if table.startswith("scenario:"):
        return "other", "Correlation scenario", table[len("scenario:"):]

    schema = meta.get("schema")
    pk_columns = meta.get("pk_columns") or ["id"]
    pk_value = row.get("row_pk")

    where_parts: list[str] = []
    if isinstance(pk_value, dict):
        for col in pk_columns:
            if col in pk_value:
                where_parts.append(f"{_sql_ident(col)} = {_sql_literal(pk_value[col])}")
    elif len(pk_columns) == 1:
        where_parts.append(f"{_sql_ident(pk_columns[0])} = {_sql_literal(pk_value)}")
    elif pk_value is not None:
        # Composite key but only a scalar value is known.
        where_parts.append(f"/* row_pk = {_sql_literal(pk_value)} */")

    qualified = f"{_sql_ident(schema)}.{_sql_ident(table)}" if schema else _sql_ident(table)
    if where_parts:
        query = f"SELECT * FROM {qualified} WHERE " + " AND ".join(where_parts) + ";"
    else:
        query = f"SELECT * FROM {qualified} /* row_pk = {_sql_literal(pk_value)} */;"
    return "sql", "How to find it (SQL)", query


def _kv_rows(data: dict[str, Any], empty_msg: str) -> str:
    if not data:
        return f'<tr><td class="ev-empty" colspan="2">{empty_msg}</td></tr>'
    out: list[str] = []
    for key, value in data.items():
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        else:
            rendered = str(value)
        out.append(
            f'<tr><th>{_esc(key)}</th>'
            f'<td><pre class="val">{_esc(rendered)}</pre></td></tr>'
        )
    return "".join(out)


def _evidence_source(row: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Return (data, kind_label) for the Evidence panel.

    The evidence is the *result of the locator*: the detected row for SQL, or
    the matched content for file/log rules.
    """

    if row.get("row_data"):
        return row["row_data"], "result of the query"
    return row.get("matched_data") or {}, "matched content"


def _finding_html(row: dict[str, Any]) -> str:
    sev = row["severity"]
    sev_cls = _SEV_CLASS.get(sev, "info")
    kind, loc_title, loc_body = _locator(row)
    tags = "".join(f'<span class="tag">{_esc(t)}</span>' for t in (row.get("tags") or []))
    ts = row.get("timestamp") or ""
    rule_id = row["rule_id"]
    rule_name = row["rule_name"] or rule_id
    rule_id_line = f'<div class="frule mono">{_esc(rule_id)}</div>' if row["rule_name"] else ""
    table = row["table"] or "&mdash;"

    ev_data, ev_kind = _evidence_source(row)
    evidence_block = (
        f'<details class="block ev">'
        f'<summary>Evidence <span class="kind">{_esc(ev_kind)}</span></summary>'
        f'<table class="evtable">{_kv_rows(ev_data, "No data captured for this finding.")}</table>'
        f'</details>'
    )

    return f"""
<article class="finding" data-sev="{_esc(sev)}">
  <div class="fhead">
    <span class="badge b-{sev_cls}">{_esc(sev)}</span>
    <span class="fname">{_esc(rule_name)}</span>
    <span class="chip">{_esc(row['rule_type'])}</span>
    <span class="fmeta mono">{_esc(table)} &middot; pk {_esc(row['row_pk'])} &middot; {_esc(ts)}</span>
  </div>
  {rule_id_line}
  <div class="ftags">{tags}</div>
  <details class="block loc">
    <summary>{_esc(loc_title)} <span class="kind">{_esc(kind)}</span></summary>
    <div class="codewrap"><pre class="code">{_esc(loc_body)}</pre>
      <button class="copy" type="button">Copy</button></div>
  </details>
  {evidence_block}
</article>"""


def _render(title: str, rows: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    sev_cards = "".join(
        f'<div class="card {_SEV_CLASS[sev]}"><div class="n">{summary["by_severity"][sev]}</div>'
        f'<div class="l">{sev.capitalize()}</div></div>'
        for sev in _SEVERITIES
    )
    sev_boxes = "".join(
        f'<label><input type="checkbox" class="sevbox" value="{sev}" checked>'
        f'<span class="badge b-{_SEV_CLASS[sev]}">{sev}</span></label>'
        for sev in _SEVERITIES
    )
    findings = "".join(_finding_html(r) for r in rows) or (
        '<p class="empty">No findings were produced by this scan.</p>'
    )
    title_html = escape(title)
    total = summary["total"]
    icon_b64 = base64.b64encode(ICON_SVG.encode("utf-8")).decode("ascii")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title_html}</title>
<link rel="icon" href="data:image/svg+xml;base64,{icon_b64}">
<style>
  :root {{
    --bg:#0f1419; --panel:#161c24; --panel-2:#1d2530; --border:#2a3340;
    --text:#e6edf3; --muted:#8b98a5; --accent:#4493f8;
    --critical:#b62324; --high:#d1242f; --medium:#d4a72c; --low:#2f81f7; --info:#6e7681;
  }}
  *{{box-sizing:border-box;}}
  body{{margin:0;font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    background:var(--bg);color:var(--text);font-size:14px;line-height:1.45;}}
  header{{padding:14px 24px;background:var(--panel);border-bottom:1px solid var(--border);
    display:flex;align-items:center;gap:14px;}}
  header .brand{{width:46px;height:46px;flex:0 0 auto;line-height:0;}}
  header .brand svg{{width:100%;height:100%;display:block;}}
  header h1{{font-size:18px;margin:0;font-weight:600;}}
  header .gen{{color:var(--muted);font-size:12px;margin-top:3px;}}
  main{{padding:20px 24px 80px;max-width:1200px;margin:0 auto;}}
  .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin-bottom:18px;}}
  .card{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;}}
  .card .n{{font-size:26px;font-weight:700;line-height:1;}}
  .card .l{{color:var(--muted);font-size:12px;margin-top:6px;text-transform:uppercase;letter-spacing:.04em;}}
  .card.crit .n{{color:var(--critical);}} .card.high .n{{color:var(--high);}}
  .card.med .n{{color:var(--medium);}} .card.low .n{{color:var(--low);}} .card.info .n{{color:var(--info);}}
  .filters{{position:sticky;top:0;z-index:5;background:var(--panel);border:1px solid var(--border);
    border-radius:8px;padding:14px 16px;margin-bottom:18px;display:flex;gap:16px;flex-wrap:wrap;align-items:flex-end;}}
  .filters .group{{display:flex;flex-direction:column;gap:6px;}}
  .filters label{{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em;}}
  .sev-toggles{{display:flex;gap:10px;flex-wrap:wrap;}}
  .sev-toggles label{{display:flex;align-items:center;gap:6px;color:var(--text);text-transform:none;letter-spacing:0;font-size:13px;cursor:pointer;}}
  .btns{{display:flex;gap:8px;}}
  .btns button{{background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:6px;
    padding:7px 12px;font-size:13px;cursor:pointer;}}
  .btns button:hover{{border-color:var(--accent);color:var(--accent);}}
  .count{{color:var(--muted);margin-left:auto;font-size:13px;}}
  .finding{{background:var(--panel);border:1px solid var(--border);border-left-width:4px;border-radius:8px;
    padding:14px 16px;margin-bottom:14px;}}
  .finding[data-sev=CRITICAL]{{border-left-color:var(--critical);}}
  .finding[data-sev=HIGH]{{border-left-color:var(--high);}}
  .finding[data-sev=MEDIUM]{{border-left-color:var(--medium);}}
  .finding[data-sev=LOW]{{border-left-color:var(--low);}}
  .finding[data-sev=INFO]{{border-left-color:var(--info);}}
  .fhead{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;}}
  .fname{{font-weight:600;font-size:15px;}}
  .chip{{background:var(--panel-2);border:1px solid var(--border);border-radius:4px;padding:1px 7px;font-size:11px;color:var(--muted);}}
  .fmeta{{color:var(--muted);font-size:12px;margin-left:auto;}}
  .frule{{color:var(--muted);font-size:12px;margin:4px 0;}}
  .ftags{{margin:6px 0;}}
  .tag{{display:inline-block;background:var(--panel-2);border:1px solid var(--border);border-radius:4px;
    padding:1px 6px;margin:1px 4px 1px 0;font-size:11px;color:var(--muted);}}
  .badge{{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;color:#fff;}}
  .b-crit{{background:var(--critical);}} .b-high{{background:var(--high);}}
  .b-med{{background:var(--medium);color:#1a1a1a;}} .b-low{{background:var(--low);}} .b-info{{background:var(--info);}}
  .block{{margin-top:10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);}}
  .block>summary{{cursor:pointer;padding:8px 12px;font-size:12px;font-weight:600;color:var(--text);
    text-transform:uppercase;letter-spacing:.05em;list-style:none;display:flex;align-items:center;gap:8px;}}
  .block>summary::-webkit-details-marker{{display:none;}}
  .block>summary::before{{content:"▸";color:var(--muted);font-size:11px;transition:transform .12s;}}
  .block[open]>summary::before{{transform:rotate(90deg);}}
  .block>summary .kind{{text-transform:none;letter-spacing:0;background:var(--panel-2);border:1px solid var(--border);
    border-radius:4px;padding:0 6px;font-size:10px;color:var(--muted);font-weight:400;}}
  .block .evtable{{border:none;border-radius:0;}}
  .codewrap{{position:relative;margin:0 12px 12px;}}
  pre.code{{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px;
    margin:0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    font-size:12.5px;color:#9fe0a0;}}
  .copy{{position:absolute;top:8px;right:8px;background:var(--panel-2);color:var(--text);
    border:1px solid var(--border);border-radius:5px;padding:3px 9px;font-size:11px;cursor:pointer;}}
  .copy:hover{{border-color:var(--accent);color:var(--accent);}}
  table.evtable{{width:100%;border-collapse:collapse;background:var(--bg);border:1px solid var(--border);border-radius:6px;overflow:hidden;}}
  .block table.evtable{{margin:0 12px 12px;width:calc(100% - 24px);}}
  .evtable th{{text-align:left;vertical-align:top;background:var(--panel-2);color:var(--muted);font-weight:600;
    padding:8px 12px;border-bottom:1px solid var(--border);white-space:nowrap;font-size:12px;width:1%;}}
  .evtable td{{padding:8px 12px;border-bottom:1px solid var(--border);}}
  .evtable tr:last-child th,.evtable tr:last-child td{{border-bottom:none;}}
  .evtable .ev-empty{{color:var(--muted);font-style:italic;}}
  pre.val{{margin:0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    font-size:12.5px;max-height:260px;overflow:auto;}}
  .mono{{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;}}
  .empty{{color:var(--muted);text-align:center;padding:40px;}}
</style>
</head>
<body>
<header>
  <div class="brand">{ICON_SVG}</div>
  <div class="head-text">
    <h1>{title_html}</h1>
    <div class="gen">{total} finding(s) &middot; generated {escape(_now())}</div>
  </div>
</header>
<main>
  <section class="cards">
    <div class="card"><div class="n">{total}</div><div class="l">Total findings</div></div>
    {sev_cards}
  </section>
  <section class="filters">
    <div class="group">
      <label>Severity</label>
      <div class="sev-toggles">{sev_boxes}</div>
    </div>
    <div class="group">
      <label>Panels</label>
      <div class="btns">
        <button type="button" id="openAll">Open all</button>
        <button type="button" id="closeAll">Close all</button>
      </div>
    </div>
    <span class="count" id="count">{total} / {total} shown</span>
  </section>
  <section id="findings">
{findings}
  </section>
  <p class="empty" id="empty" hidden>No findings match the current filters.</p>
</main>
<script>
(function(){{
  "use strict";
  var arts = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var boxes = Array.prototype.slice.call(document.querySelectorAll('.sevbox'));
  var count = document.getElementById('count');
  var empty = document.getElementById('empty');
  function apply(){{
    var n = 0;
    var sev = {{}};
    boxes.forEach(function(b){{ sev[b.value] = b.checked; }});
    arts.forEach(function(a){{
      var ok = (sev[a.getAttribute('data-sev')] !== false);
      a.style.display = ok ? '' : 'none';
      if (ok) n++;
    }});
    count.textContent = n + ' / ' + arts.length + ' shown';
    empty.hidden = n !== 0;
  }}
  boxes.forEach(function(b){{ b.addEventListener('change', apply); }});
  function setAll(open){{
    Array.prototype.forEach.call(document.querySelectorAll('.finding details'), function(d){{ d.open = open; }});
  }}
  var openAll = document.getElementById('openAll');
  var closeAll = document.getElementById('closeAll');
  if (openAll) openAll.addEventListener('click', function(){{ setAll(true); }});
  if (closeAll) closeAll.addEventListener('click', function(){{ setAll(false); }});
  Array.prototype.forEach.call(document.querySelectorAll('.copy'), function(btn){{
    btn.addEventListener('click', function(){{
      var code = btn.parentNode.querySelector('code, pre.code');
      if (!code) return;
      var done = function(){{ btn.textContent = 'Copied'; setTimeout(function(){{ btn.textContent = 'Copy'; }}, 1200); }};
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(code.textContent).then(done, function(){{}});
      }} else {{
        var r = document.createRange(); r.selectNodeContents(code);
        var s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
        try {{ document.execCommand('copy'); done(); }} catch (e) {{}}
      }}
    }});
  }});
}})();
</script>
</body>
</html>
"""


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


__all__ = ["HTMLHandler"]
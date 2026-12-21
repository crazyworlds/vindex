"""HTML report generator for scan findings stored in the unified SQLite DB.

Produces a single self-contained ``.html`` file (no external dependencies) with
a filterable findings table. Intended for post-scan report generation from
:class:`vindex.output.sqlite_db.SQLiteOutputDB` findings, not for live scan
output (use :class:`vindex.output.html.HTMLOutputHandler` for that).
"""

from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import Any

from vindex.branding import ICON_SVG, PROJECT_URL, display_version
from vindex.output.html import _SEVERITIES, _SEV_CLASS, _esc, _fmt_int

_NO_FINDINGS = (
    '<div class="empty">'
    "<p>No findings were produced by this scan.</p>"
    "</div>"
)

_SEVERITY_LABELS = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFO": "Info",
}


def _norm_severity(value: Any) -> str:
    sev = str(value or "INFO").upper()
    return sev if sev in _SEVERITIES else "INFO"


def _finding_row(f: dict[str, Any]) -> dict[str, Any]:
    """Normalize a DB finding dict into a display-friendly row."""
    tags_raw = f.get("tags") or "[]"
    meta_raw = f.get("meta") or "{}"
    matched_raw = f.get("matched_data") or "{}"
    try:
        tags = json.loads(tags_raw) if isinstance(tags_raw, str) else (tags_raw or [])
    except (json.JSONDecodeError, TypeError):
        tags = []
    try:
        meta = json.loads(meta_raw) if isinstance(meta_raw, str) else (meta_raw or {})
    except (json.JSONDecodeError, TypeError):
        meta = {}
    try:
        matched = json.loads(matched_raw) if isinstance(matched_raw, str) else (matched_raw or {})
    except (json.JSONDecodeError, TypeError):
        matched = {}
    return {
        "rule_id": f.get("rule_id") or "",
        "rule_type": f.get("rule_type") or "",
        "rule_name": f.get("rule_name") or "",
        "severity": _norm_severity(f.get("severity")),
        "tags": [str(t) for t in tags if t is not None],
        "meta": meta if isinstance(meta, dict) else {},
        "matched_data": matched if isinstance(matched, dict) else {},
        "row_pk": f.get("row_pk") or "",
        "table": f.get("table_name") or f.get("table") or "",
        "origin": f.get("origin") or "",
        "timestamp": f.get("timestamp") or "",
        "source_file": f.get("source_file") or "",
    }


def _summary_html(total: int, by_severity: dict[str, int], by_origin: dict[str, int]) -> str:
    cards = []
    for sev in _SEVERITIES:
        count = by_severity.get(sev, 0)
        cls = _SEV_CLASS.get(sev, "info")
        label = _SEVERITY_LABELS.get(sev, sev)
        cards.append(
            f'<div class="card {cls}">'
            f'<div class="n">{_fmt_int(count)}</div>'
            f'<div class="l">{escape(label)}</div>'
            f'</div>'
        )
    sev_total = sum(by_severity.values()) or 1
    segments = "".join(
        f'<button type="button" class="sev-seg s-{_SEV_CLASS.get(sev, "info")}" '
        f'data-sev="{escape(sev)}" '
        f'style="width:{(by_severity.get(sev, 0) / sev_total * 100):.2f}%" '
        f'title="{escape(sev)}: {_fmt_int(by_severity.get(sev, 0))} '
        f'({(by_severity.get(sev, 0) / sev_total * 100):.1f}%)"></button>'
        for sev in _SEVERITIES
        if by_severity.get(sev, 0) > 0
    )
    sev_bar = (
        f'<div class="sev-bar" role="group" aria-label="Severity distribution">{segments}</div>'
        if segments
        else ""
    )
    origin_cards = "".join(
        f'<div class="ocard o-{escape(key)}">'
        f'<div class="on">{_fmt_int(by_origin.get(key, 0))}</div>'
        f'<div class="ol">{escape(key.upper())}</div>'
        f'</div>'
        for key in ("db", "files", "logs", "evtx", "ransomware")
        if by_origin.get(key, 0) > 0
    )
    return f"""
    <section class="summary">
      <h2>Summary</h2>
      <div class="sev-cards">{''.join(cards)}</div>
      {sev_bar}
      <div class="origin-cards">{origin_cards}</div>
      <p class="note">Total findings: {_fmt_int(total)}</p>
    </section>"""


def _filter_controls(by_severity: dict[str, int], by_rule: dict[str, int]) -> str:
    sev_filters = "".join(
        f'<label><input type="checkbox" class="sevbox" value="{escape(sev)}" checked>'
        f'<span class="badge b-{_SEV_CLASS.get(sev, "info")}">{escape(_SEVERITY_LABELS.get(sev, sev))}</span>'
        f'<span class="count">{_fmt_int(by_severity.get(sev, 0))}</span></label>'
        for sev in _SEVERITIES
    )
    rule_filters = "".join(
        f'<label><input type="checkbox" class="rulebox" value="{escape(name)}" checked>'
        f'<span class="mono">{escape(name)}</span>'
        f'<span class="count">{_fmt_int(count)}</span></label>'
        for name, count in sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))[:50]
    )
    return f"""
    <section class="filters">
      <h2>Filters</h2>
      <div class="filter-group">
        <strong>Severity</strong>
        {sev_filters}
      </div>
      <div class="filter-group">
        <strong>Rule (top 50)</strong>
        {rule_filters}
      </div>
      <div class="filter-group">
        <strong>Search</strong>
        <input type="text" id="q" placeholder="Filter by rule, table, value…">
      </div>
      <button type="button" id="clear">Clear filters</button>
    </section>"""


def _findings_table(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return _NO_FINDINGS
    header = (
        "<thead><tr>"
        "<th>Severity</th>"
        "<th>Rule</th>"
        "<th>Table</th>"
        "<th>Row PK</th>"
        "<th>Origin</th>"
        "<th>Timestamp</th>"
        "<th>Matched data</th>"
        "<th>Tags</th>"
        "</tr></thead>"
    )
    body = []
    for r in rows:
        matched = r.get("matched_data") or {}
        matched_text = ""
        if matched:
            items = []
            for k, v in list(matched.items())[:5]:
                text = v if isinstance(v, str) else json.dumps(v, default=str)
                items.append(f"{escape(str(k))}: {escape(text[:120])}")
            matched_text = " | ".join(items)
            if len(matched) > 5:
                matched_text += " …"
        tags = "".join(
            f'<span class="tag">{escape(t)}</span>' for t in (r.get("tags") or [])
        )
        sev_cls = _SEV_CLASS.get(r.get("severity", "INFO"), "info")
        body.append(
            "<tr class='finding-row' "
            f"data-sev='{escape(r.get('severity', 'INFO'))}' "
            f"data-rule='{escape(r.get('rule_name') or r.get('rule_id'))}' "
            f"data-origin='{escape(r.get('origin'))}'>"
            f"<td class='sev'><span class='badge b-{sev_cls}'>{escape(r.get('severity', 'INFO'))}</span></td>"
            f"<td class='mono'>{escape(r.get('rule_name') or r.get('rule_id'))}</td>"
            f"<td class='mono'>{escape(r.get('table'))}</td>"
            f"<td class='mono'>{escape(r.get('row_pk'))}</td>"
            f"<td>{escape(r.get('origin'))}</td>"
            f"<td class='mono'>{escape(r.get('timestamp'))}</td>"
            f"<td>{matched_text}</td>"
            f"<td>{tags}</td>"
            "</tr>"
        )
    return f"<table class='findings'>{header}<tbody>{''.join(body)}</tbody></table>"


def generate_html_report(
    findings: list[dict[str, Any]],
    scan_id: str,
    target: str,
    output_path: str | Path,
    *,
    title: str | None = None,
    max_findings: int | None = None,
) -> Path:
    """Generate a self-contained HTML report from DB findings.

    Parameters
    ----------
    findings:
        Finding dicts as returned by ``SQLiteOutputDB.get_findings_by_scan``.
    scan_id:
        Scan identifier (shown in the report header).
    target:
        Scan target (shown in the report header).
    output_path:
        Where to write the ``.html`` file.
    title:
        Optional report title. Defaults to ``Vindex Scan Report — <scan_id>``.
    max_findings:
        Cap the number of rendered findings (most severe first). ``None`` means
        no cap.

    Returns the output path.
    """
    rows = [_finding_row(f) for f in findings]

    if max_findings is not None and len(rows) > max_findings:
        order = {s: i for i, s in enumerate(_SEVERITIES)}
        rows.sort(key=lambda r: (order.get(r["severity"], len(_SEVERITIES)), r["timestamp"] or ""))
        rows = rows[:max_findings]

    from collections import Counter

    by_severity: Counter[str] = Counter()
    by_origin: Counter[str] = Counter()
    by_rule: Counter[str] = Counter()
    for r in rows:
        by_severity[r["severity"]] += 1
        by_origin[r["origin"] or "logs"] += 1
        by_rule[r.get("rule_name") or r.get("rule_id") or "unknown"] += 1

    total = len(rows)
    report_title = escape(title or f"Vindex Scan Report — {scan_id}")

    from collections import Counter as _C  # noqa: F841  (already imported above)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{report_title}</title>
<style>
:root{{--bg:#0b0c10;--card:#11131b;--border:#2a2f3e;--text:#e8eaed;--muted:#8b93a5;--accent:#38bdf8;--crit:#f87171;--high:#fb923c;--med:#fcd34d;--low:#4ade80;--info:#60a5fa;--font:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;}}
*{{box-sizing:border-box}}body{{margin:0;font-family:var(--font);background:var(--bg);color:var(--text);font-size:13px}}
a{{color:var(--accent);text-decoration:none}}a:hover{{text-decoration:underline}}
.container{{max-width:1400px;margin:0 auto;padding:24px}}
header{{display:flex;align-items:center;gap:16px;padding-bottom:24px;border-bottom:1px solid var(--border);margin-bottom:24px}}
.brand{{display:flex;align-items:center;gap:8px;font-weight:700;letter-spacing:.04em;color:var(--accent)}}
.brand svg{{width:24px;height:24px;display:block}}
h1{{font-size:18px;margin:0;font-weight:600}}
.sub{{color:var(--muted);font-size:12px}}
h2{{font-size:14px;margin:20px 0 10px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}}
.section{{margin-bottom:28px}}
.card-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:10px;margin-bottom:12px}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px;text-align:center}}
.card .n{{font-size:24px;font-weight:700;margin:4px 0}}
.card .l{{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}}
.crit .n{{color:var(--crit)}}.high .n{{color:var(--high)}}.med .n{{color:var(--med)}}.low .n{{color:var(--low)}}.info .n{{color:var(--info)}}
.sev-bar{{display:flex;gap:4px;margin-bottom:8px}}
.sev-seg{{flex:1;height:6px;border-radius:3px;border:none;cursor:pointer;opacity:.7}}
.sev-seg:hover{{opacity:1}}
.sev-s-crit{{background:var(--crit)}}.sev-s-high{{background:var(--high)}}.sev-s-med{{background:var(--med)}}.sev-s-low{{background:var(--low)}}.sev-s-info{{background:var(--info)}}
.origin-cards{{display:flex;gap:10px;flex-wrap:wrap}}
.ocard{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px;min-width:110px}}
.ocard .on{{font-size:18px;font-weight:700}}
.ocard .ol{{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}}
.note{{color:var(--muted);font-size:12px;margin-top:6px}}
.filters{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:20px}}
.filter-group{{display:inline-block;margin-right:18px;vertical-align:top}}
.filter-group strong{{display:block;font-size:11px;color:var(--muted);margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em}}
label{{display:block;font-size:12px;cursor:pointer;line-height:1.6}}
label input{{margin-right:6px}}
.badge{{display:inline-block;padding:1px 6px;border-radius:999px;font-size:11px;font-weight:600;letter-spacing:.03em}}
.b-crit{{background:#7f1d1d;color:#fecaca}}.b-high{{background:#9a3412;color:#fed7aa}}.b-med{{background:#713f12;color:#fde68a}}.b-low{{background:#14532d;color:#bbf7d0}}.b-info{{background:#1e3a8a;color:#bfdbfe}}
.count{{float:right;color:var(--muted);font-size:11px}}
input[type="text"]{{background:#0f1118;border:1px solid var(--border);color:var(--text);border-radius:6px;padding:6px 10px;width:260px}}
button#clear{{background:var(--card);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:6px 14px;cursor:pointer;font-size:12px}}
button#clear:hover{{border-color:var(--accent)}}
table.findings{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--border);border-radius:8px;overflow:hidden}}
table.findings th{{background:#151924;color:var(--muted);font-size:11px;text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);text-transform:uppercase;letter-spacing:.04em}}
table.findings td{{padding:8px 12px;border-bottom:1px solid var(--border);vertical-align:top}}
table.findings tr:last-child td{{border-bottom:none}}
table.findings tr.finding-row{{cursor:pointer}}
table.findings tr.finding-row:hover{{background:#141823}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12px}}
.tag{{display:inline-block;background:#1e2432;color:var(--muted);border-radius:4px;padding:1px 6px;margin:2px 2px 0 0;font-size:11px}}
.empty{{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:40px;text-align:center;color:var(--muted)}}
.sev{{white-space:nowrap}}
.footer{{margin-top:40px;padding-top:20px;border-top:1px solid var(--border);color:var(--muted);font-size:11px;display:flex;justify-content:space-between;align-items:center}}
</style>
</head>
<body>
<div class="container">
<header>
  <div class="brand">{ICON_SVG}<span>Vindex</span></div>
  <div>
    <h1>{report_title}</h1>
    <div class="sub">Scan ID: <span class="mono">{escape(scan_id)}</span> &middot; Target: <span class="mono">{escape(target)}</span></div>
  </div>
</header>

{_summary_html(total, dict(by_severity), dict(by_origin))}

{_filter_controls(dict(by_severity), dict(by_rule))}

<section class="section findings-section">
  <h2>Findings ({_fmt_int(total)})</h2>
  {_findings_table(rows)}
</section>

<script>
(function(){{
  const rows = document.querySelectorAll('tr.finding-row');
  const sevBoxes = document.querySelectorAll('input.sevbox');
  const ruleBoxes = document.querySelectorAll('input.rulebox');
  const q = document.getElementById('q');
  const clear = document.getElementById('clear');
  function matches(row, sevVals, ruleVals, query){{
    const sev = row.dataset.sev || '';
    const rule = (row.dataset.rule || '').toLowerCase();
    const origin = (row.dataset.origin || '').toLowerCase();
    const text = (rule + ' ' + origin + ' ' + row.innerText).toLowerCase();
    if (sevVals.length && !sevVals.includes(sev)) return false;
    if (ruleVals.length && !ruleVals.includes(rule)) return false;
    if (query && !text.includes(query.toLowerCase())) return false;
    return true;
  }}
  function filter(){{
    const sevVals = Array.from(sevBoxes).filter(cb => cb.checked).map(cb => cb.value);
    const ruleVals = Array.from(ruleBoxes).filter(cb => cb.checked).map(cb => cb.value);
    const query = q ? q.value : '';
    let shown = 0;
    rows.forEach(row => {{
      const ok = matches(row, sevVals, ruleVals, query);
      row.style.display = ok ? '' : 'none';
      if (ok) shown++;
    }});
    const info = document.getElementById('filter-info');
    if (info) info.textContent = shown + ' of ' + rows.length + ' findings shown';
  }}
  sevBoxes.forEach(cb => cb.addEventListener('change', filter));
  ruleBoxes.forEach(cb => cb.addEventListener('change', filter));
  if (q) q.addEventListener('input', filter);
  if (clear) clear.addEventListener('click', function(){{
    sevBoxes.forEach(cb => cb.checked = true);
    ruleBoxes.forEach(cb => cb.checked = true);
    if (q) q.value = '';
    filter();
  }});
  filter();
}})();
</script>

<div class="footer">
  <span>Vindex {escape(display_version())}</span>
  <span><a href="{escape(PROJECT_URL)}">{escape(PROJECT_URL)}</a></span>
</div>
</div>
</body>
</html>"""

    out = Path(output_path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out

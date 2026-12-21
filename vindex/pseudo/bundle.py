"""Compact anonymized triage bundles for LLM-assisted analysis.

This module is the counterpart of ``vindex ai decode``: instead of restoring
originals in an LLM response, it turns scan findings into a small,
token-budgeted packet (JSON or Markdown) that can be submitted to an LLM.

When a scan's mapping database is supplied, any known original values are
replaced with their pseudonyms before the packet is built, mirroring the
``*.ai.*`` twin produced by ``vindex scan --ai-report``. Inputs that are
already pseudonymized (``*.ai.*``) are passed through unchanged.
"""

from __future__ import annotations

import copy
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.ioc.export import load_findings
from vindex.pseudo.store import MappingStore

__all__ = [
    "build_ai_bundle",
    "build_ai_packet",
    "load_findings",
    "render_ai_bundle",
]

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_SEVERITY_RANK = {name: index for index, name in enumerate(_SEVERITY_ORDER)}
_AI_FORMATS = ("json", "markdown", "md", "text")
_DEFAULT_MAX_TOKENS = 8000
_MAX_STRING = 320
_MAX_ITEMS = 20
_MAX_DEPTH = 4
_MAX_FINDINGS = 2000


def _estimate_tokens(text: str) -> int:
    """Rough token estimate (about four characters per token)."""

    return max(1, (len(text) + 3) // 4)


def _compact(value: Any, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        collapsed = " ".join(value.split())
        if len(collapsed) > _MAX_STRING:
            return collapsed[: _MAX_STRING - 1] + "…"
        return collapsed
    if depth >= _MAX_DEPTH:
        text = json.dumps(value, ensure_ascii=False, default=str)
        if len(text) > _MAX_STRING:
            return text[: _MAX_STRING - 1] + "…"
        return text
    if isinstance(value, dict):
        items = list(value.items())[:_MAX_ITEMS]
        out: dict[str, Any] = {}
        for key, item in items:
            clean = _compact(item, depth + 1)
            if clean in (None, "", [], {}):
                continue
            out[str(key)] = clean
        return out
    if isinstance(value, (list, tuple)):
        items = list(value)[:_MAX_ITEMS]
        return [_compact(item, depth + 1) for item in items]
    text = str(value)
    return text if len(text) <= _MAX_STRING else text[: _MAX_STRING - 1] + "…"


def _compact_finding(finding: dict[str, Any]) -> dict[str, Any]:
    meta = finding.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    matched = finding.get("matched_data")
    if not isinstance(matched, dict):
        matched = {} if matched in (None, "") else {"value": matched}
    row_data = finding.get("row_data")
    if row_data is None:
        row_data = meta.get("row_data")
    origin = str(finding.get("origin") or meta.get("module") or "").lower()
    severity = str(finding.get("severity") or "INFO").upper()
    rule_name = str(finding.get("rule_name") or finding.get("rule_id") or "")
    rule_id = str(finding.get("rule_id") or "")

    # Drop the duplicate row_data copy and the output-only marker from meta.
    clean_meta = {
        key: value
        for key, value in meta.items()
        if key not in ("row_data", "_pseudonymized")
    }
    evidence_source = row_data if isinstance(row_data, dict) and row_data else matched
    evidence = _compact(evidence_source) if evidence_source else {}
    if row_data and isinstance(row_data, dict) and matched and row_data != matched:
        evidence = {
            "matched": _compact(matched),
            "row_data": _compact(row_data),
        }
    entry: dict[str, Any] = {
        "severity": severity,
        "module": origin or "unknown",
        "rule": rule_name,
        "rule_type": str(finding.get("rule_type") or ""),
    }
    if rule_id and rule_id != rule_name:
        entry["rule_id"] = rule_id
    table = str(finding.get("table") or "")
    if table:
        entry["table"] = table
    timestamp = finding.get("timestamp")
    if timestamp:
        entry["timestamp"] = str(timestamp)
    tags = finding.get("tags") or []
    if isinstance(tags, list) and tags:
        entry["tags"] = [str(tag) for tag in tags[:_MAX_ITEMS]]
    if evidence:
        entry["evidence"] = evidence
    compact_meta = _compact(clean_meta) if clean_meta else {}
    if compact_meta:
        entry["meta"] = compact_meta
    return entry


# -- anonymization via the scan mapping DB ----------------------------------


def _mapping_replacements(store: MappingStore) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Return ``(general pairs, pk map)`` from the scan mapping store.

    ``general pairs`` are ``(original, pseudo)`` sorted longest-first for
    substring replacement; ``pk map`` maps ``table:pk`` / ``pk`` composite
    originals to their pseudonyms so primary keys are handled per table.
    """

    grouped = store.export_all()
    general: dict[str, str] = {}
    pk_map: dict[str, str] = {}
    for category, mapping in grouped.items():
        for original, pseudo in mapping.items():
            if not original or not pseudo:
                continue
            if category == "pk":
                pk_map[original] = pseudo
            else:
                general.setdefault(original, pseudo)
    pairs = sorted(general.items(), key=lambda pair: -len(pair[0]))
    return pairs, pk_map


def _replace_pk_value(value: Any, table: str, pk_map: dict[str, str]) -> Any:
    if isinstance(value, dict):
        return {
            key: _replace_pk_value(item, table, pk_map)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_pk_value(item, table, pk_map) for item in value]
    if value is None:
        return None
    key = f"{table}:{value}" if table else str(value)
    if key in pk_map:
        return pk_map[key]
    return pk_map.get(str(value), value)


def _replace_text(text: str, pairs: list[tuple[str, str]]) -> str:
    if not text or not pairs:
        return text
    for original, pseudo in pairs:
        if original in text:
            text = text.replace(original, pseudo)
    return text


def _anonymize_value(value: Any, pairs: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        # Exact matches are safe for any length (e.g. short table names);
        # substring replacement requires a minimum length to avoid mangling
        # unrelated text with very short originals.
        for original, pseudo in pairs:
            if value == original:
                return pseudo
        for original, pseudo in pairs:
            if len(original) >= 4 and original in value:
                value = value.replace(original, pseudo)
        return value
    if isinstance(value, dict):
        return {key: _anonymize_value(item, pairs) for key, item in value.items()}
    if isinstance(value, list):
        return [_anonymize_value(item, pairs) for item in value]
    return value


def anonymize_findings(
    findings: list[dict[str, Any]],
    store: MappingStore,
) -> list[dict[str, Any]]:
    """Replace known original values in ``findings`` with mapping pseudonyms."""

    pairs, pk_map = _mapping_replacements(store)
    anonymized: list[dict[str, Any]] = []
    for finding in findings:
        item = copy.deepcopy(finding)
        table = str(item.get("table") or "")
        if "row_pk" in item:
            item["row_pk"] = _replace_pk_value(item["row_pk"], table, pk_map)
        meta = item.get("meta")
        if isinstance(meta, dict) and "row_pk" in meta:
            meta["row_pk"] = _replace_pk_value(meta["row_pk"], table, pk_map)
        item = _anonymize_value(item, pairs)
        anonymized.append(item)
    return anonymized


# -- packet building --------------------------------------------------------


def _packet_summary(
    findings: list[dict[str, Any]],
    total: int,
    shown: int,
) -> dict[str, Any]:
    severities: Counter[str] = Counter()
    modules: Counter[str] = Counter()
    types: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    tags: Counter[str] = Counter()
    for finding in findings:
        severity = str(finding.get("severity") or "INFO").upper()
        severities[severity] += 1
        meta = finding.get("meta") if isinstance(finding.get("meta"), dict) else {}
        module = str(finding.get("origin") or meta.get("module") or "unknown").lower()
        modules[module] += 1
        types[str(finding.get("rule_type") or "unknown")] += 1
        rules[str(finding.get("rule_name") or finding.get("rule_id") or "unknown")] += 1
        for tag in finding.get("tags") or []:
            tags[str(tag)] += 1
    return {
        "total_findings": total,
        "shown_findings": shown,
        "omitted_findings": max(0, total - shown),
        "by_severity": dict(severities),
        "by_module": dict(modules),
        "by_rule_type": dict(types),
        "top_rules": rules.most_common(10),
        "top_tags": tags.most_common(10),
    }


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda finding: _SEVERITY_RANK.get(
            str(finding.get("severity") or "INFO").upper(), len(_SEVERITY_ORDER)
        ),
    )


def build_ai_packet(
    findings: list[dict[str, Any]],
    *,
    scan_id: str | None = None,
    title: str | None = None,
    shown: int | None = None,
    pseudonymized: bool = False,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build the structured triage packet (without token-budget trimming)."""

    ordered = _sort_findings(findings)
    limit = len(ordered) if shown is None else max(0, min(shown, len(ordered)))
    selected = ordered[:limit]
    summary = _packet_summary(ordered, len(ordered), len(selected))
    packet: dict[str, Any] = {
        "schema": "vindex.ai-triage.v1",
        "generated_at": generated_at
        or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if title:
        packet["title"] = title
    if scan_id:
        packet["scan_id"] = scan_id
    packet["pseudonymized"] = bool(pseudonymized)
    packet["summary"] = summary
    packet["findings"] = [_compact_finding(finding) for finding in selected]
    return packet


def render_markdown(packet: dict[str, Any]) -> str:
    """Render a triage packet as compact Markdown."""

    lines = ["# Vindex AI triage bundle", ""]
    meta_bits: list[str] = []
    if packet.get("scan_id"):
        meta_bits.append(f"Scan: {packet['scan_id']}")
    if packet.get("generated_at"):
        meta_bits.append(f"Generated: {packet['generated_at']}")
    if packet.get("pseudonymized"):
        meta_bits.append("Pseudonymized: yes")
    if meta_bits:
        lines.append("- " + " · ".join(meta_bits))
    summary = packet.get("summary") or {}
    lines.append(
        f"- Findings: {summary.get('total_findings', 0)} total · "
        f"{summary.get('shown_findings', 0)} shown · "
        f"{summary.get('omitted_findings', 0)} omitted"
    )
    severities = summary.get("by_severity") or {}
    if severities:
        lines.append(
            "- Severity: "
            + " · ".join(
                f"{sev} {severities[sev]}"
                for sev in _SEVERITY_ORDER
                if sev in severities
            )
        )
    modules = summary.get("by_module") or {}
    if modules:
        lines.append(
            "- Modules: " + " · ".join(f"{name} {count}" for name, count in modules.items())
        )
    top_rules = summary.get("top_rules") or []
    if top_rules:
        lines.append(
            "- Top rules: "
            + " · ".join(f"{name} ({count})" for name, count in top_rules[:5])
        )
    lines.append("")

    findings = packet.get("findings") or []
    if not findings:
        lines.append("_No findings in the selected budget._")
        return "\n".join(lines) + "\n"

    for index, finding in enumerate(findings, start=1):
        severity = finding.get("severity") or "INFO"
        rule = finding.get("rule") or "unknown"
        lines.append(f"## {index}. [{severity}] {rule}")
        attrs: list[str] = []
        if finding.get("module"):
            attrs.append(f"module `{finding['module']}`")
        if finding.get("rule_type"):
            attrs.append(f"type `{finding['rule_type']}`")
        if finding.get("table"):
            attrs.append(f"table `{finding['table']}`")
        if finding.get("timestamp"):
            attrs.append(f"time `{finding['timestamp']}`")
        if attrs:
            lines.append("- " + " · ".join(attrs))
        tags = finding.get("tags") or []
        if tags:
            lines.append("- Tags: " + ", ".join(str(tag) for tag in tags))
        if finding.get("rule_id"):
            lines.append(f"- Rule ID: `{finding['rule_id']}`")
        evidence = finding.get("evidence")
        if evidence:
            lines.append(
                "- Evidence: "
                + json.dumps(evidence, ensure_ascii=False, separators=(",", ":"), default=str)
            )
        meta = finding.get("meta")
        if meta:
            lines.append(
                "- Meta: "
                + json.dumps(meta, ensure_ascii=False, separators=(",", ":"), default=str)
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_ai_bundle(packet: dict[str, Any], output_format: str = "json") -> str:
    fmt = (output_format or "json").lower()
    if fmt == "json":
        return json.dumps(packet, ensure_ascii=False, separators=(",", ":"), default=str)
    if fmt in ("markdown", "md", "text"):
        return render_markdown(packet)
    raise ValueError(f"Unknown AI bundle format: {output_format}")


def build_ai_bundle(
    findings: list[dict[str, Any]],
    *,
    output_format: str = "json",
    max_tokens: int = _DEFAULT_MAX_TOKENS,
    scan_id: str | None = None,
    title: str | None = None,
    mapping: MappingStore | None = None,
    generated_at: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build a token-budgeted triage bundle.

    Returns ``(rendered_text, packet)`` where ``packet`` is the final
    (possibly trimmed) structured packet whose ``summary`` reflects omitted
    findings.
    """

    fmt = (output_format or "json").lower()
    if fmt not in _AI_FORMATS:
        raise ValueError(f"Unknown AI bundle format: {output_format}")
    normalized = list(findings)
    if mapping is not None:
        normalized = anonymize_findings(normalized, mapping)
    normalized = _sort_findings(normalized)
    if len(normalized) > _MAX_FINDINGS:
        normalized = normalized[:_MAX_FINDINGS]
    budget = max(1, int(max_tokens))

    def _variant(shown: int) -> tuple[str, dict[str, Any]]:
        packet = build_ai_packet(
            normalized,
            scan_id=scan_id,
            title=title,
            shown=shown,
            pseudonymized=mapping is not None,
            generated_at=generated_at,
        )
        return render_ai_bundle(packet, fmt), packet

    rendered, packet = _variant(len(normalized))
    if _estimate_tokens(rendered) <= budget:
        return rendered, packet

    # Binary search the largest number of findings that fits the budget.
    low, high = 0, len(normalized)
    best_rendered, best_packet = _variant(0)
    while low <= high:
        mid = (low + high) // 2
        candidate_rendered, candidate_packet = _variant(mid)
        if _estimate_tokens(candidate_rendered) <= budget:
            best_rendered, best_packet = candidate_rendered, candidate_packet
            low = mid + 1
        else:
            high = mid - 1
    if _estimate_tokens(best_rendered) <= budget:
        return best_rendered, best_packet

    # Even zero detailed findings may exceed the budget: shrink to a minimal
    # packet that still reports how many findings were omitted.
    minimal_packet: dict[str, Any] = {
        "schema": "vindex.ai-triage.v1",
        "summary": {
            "total_findings": len(normalized),
            "shown_findings": 0,
            "omitted_findings": len(normalized),
        },
        "findings": [],
    }
    minimal_rendered = render_ai_bundle(minimal_packet, fmt)
    if _estimate_tokens(minimal_rendered) <= budget:
        return minimal_rendered, minimal_packet
    if scan_id:
        candidate = {**minimal_packet, "scan_id": scan_id}
        candidate_rendered = render_ai_bundle(candidate, fmt)
        if _estimate_tokens(candidate_rendered) <= budget:
            return candidate_rendered, candidate
    # Last resort for extremely small budgets: drop the schema wrapper.
    minimal_packet.pop("schema", None)
    minimal_rendered = render_ai_bundle(minimal_packet, fmt)
    return minimal_rendered, minimal_packet


def load_ai_input(path: str | Path) -> list[dict[str, Any]]:
    """Load findings for an AI bundle from JSON/JSONL scan output."""

    return load_findings(path)

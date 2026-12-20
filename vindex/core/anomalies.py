"""Anomaly extraction over network/auth exports, plus IOC output.

A single streaming pass keeps bounded state per detector, so large exports
(millions of lines) are processed without holding them in memory. Detectors:

* ``inbound_allowed``  external source reaching internal hosts without a deny;
* ``rare_outbound``    internal host reaching an external address seen rarely;
* ``rare_country``     destination country seen rarely;
* ``fanout``           one source touching many distinct (destination, port);
* ``beaconing``        a (source, destination, port) repeating at a steady
                       interval (low coefficient of variation);
* ``denied_burst``     a source with many denied connections;
* ``volume``           a (source, destination) pair with a large sent volume.

Every finding names the evidence (counts, samples). The external addresses
involved are also written as IOCs in the vindex IOC CSV format, so they can be
fed back into any scan. Thresholds are parameters, not assumptions about one
incident.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vindex.core.exports import ExportEvent, network_of
from vindex.models import RuleMatch

PROVENANCE = "extract: derived export of network/auth logs, informational context"
IOC_COLUMNS = ["type", "value", "source", "tags", "severity", "meta_json"]
_BOUND = 200  # cap on per-key sample sets, keeps memory flat on large exports
_SEVERITY = {
    "inbound_allowed": "MEDIUM",
    "rare_outbound": "MEDIUM",
    "rare_country": "LOW",
    "fanout": "HIGH",
    "beaconing": "HIGH",
    "denied_burst": "LOW",
    "volume": "MEDIUM",
}


@dataclass
class AnomalyConfig:
    internal: list[str] = field(default_factory=list)
    rare_max: int = 2
    inbound_min: int = 5
    fanout_min: int = 50
    beacon_min: int = 20
    beacon_cv_max: float = 0.2
    beacon_min_interval: float = 5.0
    denied_min: int = 200
    volume_min_bytes: int = 500_000_000
    top: int = 50


@dataclass
class AnomalyReport:
    findings: list[RuleMatch]
    iocs: list[dict[str, str]]
    summary: dict[str, Any]


class AnomalyAnalyzer:
    def __init__(self, config: AnomalyConfig) -> None:
        self.cfg = config
        self.networks = [ipaddress.ip_network(net, strict=False) for net in config.internal]
        self.events = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.inbound: dict[str, dict[str, Any]] = {}
        self.outbound_dst: dict[str, dict[str, Any]] = {}
        self.countries: dict[str, Counter[str]] = defaultdict(Counter)
        self.country_examples: dict[str, list[str]] = defaultdict(list)
        self.fanout: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self.fanout_total: Counter[str] = Counter()
        self.fanout_flagged: set[str] = set()
        self.denied: Counter[str] = Counter()
        self.beacon: dict[tuple[str, str, str], list[float]] = {}
        self.volume: dict[tuple[str, str], int] = defaultdict(int)
        self.times: dict[tuple[str, str], list[datetime]] = {}

    def _internal(self, address: str) -> bool:
        return network_of(address, self.networks)

    def _mark(self, kind: str, label: str, when: datetime | None) -> None:
        if when is None:
            return
        slot = self.times.get((kind, label))
        if slot is None:
            self.times[(kind, label)] = [when, when]
            return
        if when < slot[0]:
            slot[0] = when
        if when > slot[1]:
            slot[1] = when

    def feed(self, event: ExportEvent) -> None:
        self.events += 1
        if event.when is not None:
            self.first = event.when if self.first is None else min(self.first, event.when)
            self.last = event.when if self.last is None else max(self.last, event.when)
        src, dst, port = event.src_ip, event.dst_ip, event.dst_port
        src_internal = bool(src) and self._internal(src)
        dst_internal = bool(dst) and self._internal(dst)
        if not src or not dst:
            return

        if not src_internal and dst_internal:
            self._inbound(event)
        if src_internal and not dst_internal:
            self._outbound(event)

        if event.denied:
            self.denied[src] += 1
            self._mark("denied_burst", src, event.when)
        self.fanout_total[src] += 1
        if src not in self.fanout_flagged:
            pairs = self.fanout[src]
            if len(pairs) < self.cfg.fanout_min:
                pairs.add((dst, port))
            else:
                self.fanout_flagged.add(src)
                self.fanout.pop(src, None)
                self._mark("fanout", src, event.when)

        if event.when is not None:
            # [events, last timestamp, interval mean, interval M2, intervals]
            stamp = event.when.timestamp()
            state = self.beacon.get((src, dst, port))
            if state is None:
                if len(self.beacon) < 2_000_000:
                    self.beacon[(src, dst, port)] = [1.0, stamp, 0.0, 0.0, 0.0]
            else:
                state[0] += 1
                interval = stamp - state[1]
                if interval > 0:
                    state[4] += 1
                    delta = interval - state[2]
                    state[2] += delta / state[4]
                    state[3] += delta * (interval - state[2])
                state[1] = stamp

        if event.sent:
            self.volume[(src, dst)] += event.sent
            self._mark("volume", f"{src}->{dst}", event.when)

    def _inbound(self, event: ExportEvent) -> None:
        state = self.inbound.setdefault(
            event.src_ip,
            {
                "count": 0,
                "allowed": 0,
                "ports": Counter(),
                "targets": set(),
                "country": event.src_country,
                "first": None,
                "last": None,
            },
        )
        state["count"] += 1
        if not event.denied:
            state["allowed"] += 1
        if len(state["ports"]) < _BOUND or event.dst_port in state["ports"]:
            state["ports"][event.dst_port] += 1
        if len(state["targets"]) < _BOUND:
            state["targets"].add(event.dst_ip)
        if event.when is not None:
            state["first"] = (
                event.when if state["first"] is None else min(state["first"], event.when)
            )
            state["last"] = event.when if state["last"] is None else max(state["last"], event.when)
            self._mark("inbound_allowed", event.src_ip, event.when)

    def _outbound(self, event: ExportEvent) -> None:
        state = self.outbound_dst.setdefault(
            event.dst_ip,
            {"count": 0, "sources": set(), "country": event.dst_country, "ports": Counter()},
        )
        state["count"] += 1
        if len(state["sources"]) < _BOUND:
            state["sources"].add(event.src_ip)
        if event.dst_port:
            state["ports"][event.dst_port] += 1
        self._mark("rare_outbound", event.dst_ip, event.when)
        if event.dst_country:
            self.countries[event.dst_country][event.dst_ip] += 1
            self._mark("rare_country", event.dst_country, event.when)
            if len(self.country_examples[event.dst_country]) < 10:
                self.country_examples[event.dst_country].append(event.dst_ip)

    # --- results -----------------------------------------------------------

    def report(self, source_names: list[str]) -> AnomalyReport:
        findings: list[RuleMatch] = []
        iocs: list[dict[str, str]] = []
        cfg = self.cfg
        now = self.first or datetime.now(UTC)

        def add(kind: str, label: str, meta: dict[str, Any], iocs_for: list[str]) -> None:
            key = json.dumps([kind, label], sort_keys=True)
            span = self.times.get((kind, label))
            if span is not None:
                meta = {"first_seen": _iso(span[0]), "last_seen": _iso(span[1]), **meta}
            findings.append(
                RuleMatch(
                    rule_id=f"anomaly:{kind}:{label}",
                    rule_type="ANOMALY",
                    rule_name=_TITLES[kind],
                    severity=_SEVERITY[kind],
                    tags=["anomaly", "extract", kind],
                    meta={
                        "module": "logs",
                        "anomaly": kind,
                        "subject": label,
                        "provenance": PROVENANCE,
                        **meta,
                    },
                    matched_data={"subject": label, "key": key},
                    table=", ".join(source_names),
                    origin="logs",
                    timestamp=now,
                )
            )
            for value in iocs_for:
                if _is_ip(value):
                    iocs.append(
                        {
                            "type": "ipv4" if ":" not in value else "ipv6",
                            "value": value,
                            "source": f"anomaly:{kind}",
                            "tags": f"extract,{kind}",
                            # Derived from an extract: context for the analyst, not a
                            # verified indicator. Native IOCs keep their own severity.
                            "severity": "LOW",
                            "meta_json": json.dumps({"subject": label}, ensure_ascii=False),
                        }
                    )

        # inbound: external sources reaching internal hosts without a deny
        ranked = sorted(self.inbound.items(), key=lambda item: -item[1]["allowed"])
        reported = 0
        for src, st in ranked:
            if st["allowed"] < cfg.inbound_min or reported >= cfg.top:
                break
            reported += 1
            add(
                "inbound_allowed",
                src,
                {
                    "allowed": st["allowed"],
                    "total": st["count"],
                    "targets": len(st["targets"]),
                    "dst_ports": dict(st["ports"].most_common(10)),
                    "country": st["country"],
                    "first_seen": _iso(st["first"]),
                    "last_seen": _iso(st["last"]),
                },
                [src],
            )

        # outbound: rare external destinations
        rare = [(dst, st) for dst, st in self.outbound_dst.items() if st["count"] <= cfg.rare_max]
        for dst, st in sorted(rare, key=lambda item: -item[1]["count"])[: cfg.top]:
            add(
                "rare_outbound",
                dst,
                {
                    "count": st["count"],
                    "sources": sorted(st["sources"])[:20],
                    "country": st["country"],
                    "dst_ports": dict(st["ports"]),
                },
                [dst],
            )

        # rare destination countries
        for country, counter in sorted(self.countries.items()):
            total = sum(counter.values())
            if total <= cfg.rare_max:
                add(
                    "rare_country",
                    country,
                    {"count": total, "addresses": sorted(counter)[:20]},
                    list(counter)[:20],
                )

        # fan-out: one source touching many distinct destination/port pairs
        for src in sorted(self.fanout_flagged):
            add(
                "fanout",
                src,
                {
                    "distinct_targets_over": cfg.fanout_min,
                    "events": self.fanout_total[src],
                    "internal": self._internal(src),
                },
                [] if self._internal(src) else [src],
            )

        # beaconing: steady repetition of one (source, destination, port)
        for (src, dst, port), (events, mean, cv, last) in self._beacons():
            label = f"{src}->{dst}:{port}"
            self._mark("beaconing", label, last)
            add(
                "beaconing",
                label,
                {
                    "events": int(events),
                    "mean_interval_s": round(mean, 2),
                    "cv": round(cv, 3),
                    "src": src,
                    "dst": dst,
                    "dst_port": port,
                },
                [dst] if not self._internal(dst) else [],
            )

        # denied bursts
        for src, count in self.denied.most_common():
            if count < cfg.denied_min:
                break
            add(
                "denied_burst",
                src,
                {"denied": count, "internal": self._internal(src)},
                [] if self._internal(src) else [src],
            )

        # volume: large sent volume to one destination
        for (src, dst), sent in sorted(self.volume.items(), key=lambda i: -i[1]):
            if sent < cfg.volume_min_bytes:
                break
            add(
                "volume",
                f"{src}->{dst}",
                {"sent_bytes": sent, "src": src, "dst": dst},
                [dst] if not self._internal(dst) else [],
            )

        summary = {
            "events": self.events,
            "first_seen": _iso(self.first),
            "last_seen": _iso(self.last),
            "inbound_sources": len(self.inbound),
            "outbound_destinations": len(self.outbound_dst),
            "findings": len(findings),
            "ioc_rows": len(iocs),
        }
        return AnomalyReport(findings=findings, iocs=_dedupe(iocs), summary=summary)

    def _beacons(
        self,
    ) -> list[tuple[tuple[str, str, str], tuple[float, float, float, datetime]]]:
        """Triples that repeat at a steady interval: (events, mean interval, CV, last)."""

        out = []
        for key, (events, last, mean, m2, intervals) in self.beacon.items():
            if events < self.cfg.beacon_min or intervals < 2:
                continue
            if mean < self.cfg.beacon_min_interval:
                continue
            stdev = math.sqrt(m2 / (intervals - 1))
            cv = stdev / mean
            if cv <= self.cfg.beacon_cv_max:
                out.append((key, (events, mean, cv, datetime.fromtimestamp(last, UTC))))
        return out


_TITLES = {
    "inbound_allowed": "External source reached internal hosts without a deny",
    "rare_outbound": "Rare outbound destination (seen only a few times)",
    "rare_country": "Rarely seen destination country",
    "fanout": "Single source touched many destinations/ports (scan pattern)",
    "beaconing": "Regular repeating connection (possible beaconing)",
    "denied_burst": "Burst of denied connections from one source",
    "volume": "Large outbound volume to one destination",
}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _iso(value: datetime | None) -> str:
    return value.isoformat(timespec="seconds") if value else ""


def _dedupe(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str, str]] = set()
    out = []
    for row in rows:
        key = (row["type"], row["value"], row["source"])
        if key not in seen:
            seen.add(key)
            out.append(row)
    return out


def write_iocs(rows: list[dict[str, str]], path: Path) -> int:
    """Write IOC rows in the vindex IOC CSV format (loadable by the IOC loader)."""

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=IOC_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def _parse_stamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def timeline_rows(report: AnomalyReport, source: str) -> list[dict[str, str]]:
    """Timeline rows for the anomaly findings: one row per anomaly at its first sight.

    The extract itself is not copied into the timeline (it can be millions of lines
    and is already a file); the anomalies derived from it are, so they line up with
    events from other sources. Rows are tagged ``exports:anomaly`` and carry the
    kind as event_id and the subject (address or pair) as host.
    """

    from vindex.core.timeline import build_row

    fallback = _parse_stamp(report.summary.get("first_seen"))
    rows: list[dict[str, str]] = []
    for finding in report.findings:
        meta = finding.meta
        kind = str(meta.get("anomaly", ""))
        subject = str(meta.get("subject", ""))
        when = _parse_stamp(meta.get("first_seen")) or _parse_stamp(meta.get("last_seen"))
        when = when or fallback
        detail = {
            key: value
            for key, value in meta.items()
            if key
            not in {
                "module",
                "anomaly",
                "subject",
                "provenance",
                "first_seen",
                "last_seen",
            }
        }
        summary = finding.rule_name
        if detail:
            summary += " · " + json.dumps(detail, sort_keys=True, ensure_ascii=False, default=str)
        rows.append(
            build_row(
                event_time=when,
                host=subject,
                channel="exports",
                event_id=kind,
                provider="vindex:exports",
                origin="exports:anomaly",
                source_file=source,
                summary=summary,
            )
        )
    return rows

"""Engine A — Network / Flow sensor.

eve.json --(SuricataFlowAggregator: 2 s / 100-flow windows)--> 41 NSL-KDD features
         --(HybridDetector: RF bundle + Suricata signature fusion)--> HybridAlert
         --(mapping.normalise)--> threat_score / severity / MITRE
         --(aggregate)--> one incident per (src, dst, dport, fusion, category)

Everything here is synchronous CPU work; the API runs it in a threadpool executor so the
event loop is never blocked.
"""
from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from .bundles import BundleRegistry
from .core.bundle import batch_drift
from .core.drift import psi_level
from .core.suricata_parser import SuricataFlowAggregator
from .mapping import normalise


@dataclass
class NetworkAnalysis:
    bundle: str
    flows: pd.DataFrame                       # one row per flow (CSV artefact)
    incidents: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


def parse_eve_lines(lines) -> tuple[list, list[dict], dict]:
    agg = SuricataFlowAggregator()
    records, feats = [], []
    counts: Counter = Counter()
    for line in lines:
        if not line.strip():
            continue
        counts["lines"] += 1
        if '"event_type":"alert"' in line or '"event_type": "alert"' in line:
            counts["alerts"] += 1
        res = agg.ingest_line(line)
        if res is not None:
            rec, feat = res
            records.append(rec)
            feats.append(feat)
    counts["flows"] = len(records)
    return records, feats, dict(counts)


def parse_eve_file(path: Path) -> tuple[list, list[dict], dict]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse_eve_lines(fh)


def _aggregate(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for r in rows:
        ft = r["five_tuple"]
        # One incident per attacker + service + verdict: a spam bot hitting 400 SMTP servers
        # is one incident with distinct_dest_ips=400, not 400 alerts (alert-fatigue control).
        key = (ft["src_ip"], ft["dest_port"], ft["proto"], r["fusion_type"], r["category"], r["signature"])
        g = groups.get(key)
        if g is None:
            g = dict(r)
            g.update(flow_count=0, first_seen=r["timestamp"], last_seen=r["timestamp"],
                     total_src_bytes=0, total_dst_bytes=0, src_ports=set(), dest_ips=set())
            groups[key] = g
        g["flow_count"] += 1
        g["first_seen"] = min(g["first_seen"], r["timestamp"])
        g["last_seen"] = max(g["last_seen"], r["timestamp"])
        g["total_src_bytes"] += r["src_bytes"]
        g["total_dst_bytes"] += r["dst_bytes"]
        g["src_ports"].add(ft["src_port"])
        g["dest_ips"].add(ft["dest_ip"])
        if r["threat_score"] > g["threat_score"]:   # keep the strongest flow as representative
            keep = {k: g[k] for k in ("flow_count", "first_seen", "last_seen", "total_src_bytes",
                                      "total_dst_bytes", "src_ports", "dest_ips")}
            g.update(r)
            g.update(keep)
    out = []
    for g in groups.values():
        ports = sorted(p for p in g.pop("src_ports") if p is not None)
        dests = sorted(d for d in g.pop("dest_ips") if d)
        g["distinct_src_ports"] = len(ports)
        g["sample_src_ports"] = ports[:10]
        g["distinct_dest_ips"] = len(dests)
        g["sample_dest_ips"] = dests[:10]
        out.append(g)
    out.sort(key=lambda x: (-x["threat_score"], -x["flow_count"]))
    return out


def analyze_records(registry: BundleRegistry, bundle: str, records: list, feats: list[dict],
                    parse_counts: dict | None = None, source: str = "eve") -> NetworkAnalysis:
    t0 = time.perf_counter()
    det = registry.detector(bundle)
    summary: dict = {"source": source, "bundle": bundle, "threshold": float(det.threshold),
                     **(parse_counts or {})}
    if not feats:
        summary.update(flows=0, incidents=0, fusion_counts={}, elapsed_sec=0.0, drift=None)
        return NetworkAnalysis(bundle, pd.DataFrame(), [], summary)

    alerts = det.evaluate_batch(records, feats)
    rows = [normalise(a, det.threshold, bundle) for a in alerts]

    feat_df = pd.DataFrame(feats)
    scores = np.array([r["ml_score"] for r in rows])
    drift = None
    if len(feat_df) >= 50 and det.bundle.get("input_profile"):
        d = batch_drift(det.bundle, feat_df, scores)
        drift = {**{k: (round(v, 4) if isinstance(v, float) else v) for k, v in d.items()},
                 "score_level": psi_level(d["score_psi"]),
                 "feature_level": psi_level(d["worst_feature_psi"])}

    flows = pd.DataFrame([{
        "timestamp": datetime.fromtimestamp(r["timestamp"], tz=timezone.utc).isoformat(),
        **r["five_tuple"], "service": r["service"], "flag": r["flag"], "duration": r["duration"],
        "src_bytes": r["src_bytes"], "dst_bytes": r["dst_bytes"],
        "fusion_type": r["fusion_type"], "original_fusion_type": r["original_fusion_type"],
        "severity": r["severity"], "threat_score": r["threat_score"], "ml_score": r["ml_score"],
        "ml_category": r["ml_category"], "signature": r["signature"] or "",
        "signature_is_noise": r["signature_is_noise"],
        "mitre": ",".join(t["id"] for t in r["mitre"]), "ml_reasons": " | ".join(r["ml_reasons"]),
    } for r in rows])

    incidents = _aggregate([r for r in rows if r["fusion_type"] != "BENIGN"])
    fusion_counts = dict(Counter(r["fusion_type"] for r in rows))
    summary.update(
        flows=len(rows), incidents=len(incidents), fusion_counts=fusion_counts,
        original_fusion_counts=dict(Counter(r["original_fusion_type"] for r in rows)),
        category_counts=dict(Counter(r["ml_category"] for r in rows if r["ml_alert"])),
        severity_counts=dict(Counter(i["severity"] for i in incidents)),
        noise_signatures_suppressed=sum(1 for r in rows if r["signature_is_noise"]),
        drift=drift, elapsed_sec=round(time.perf_counter() - t0, 3),
    )
    return NetworkAnalysis(bundle, flows, incidents, summary)


def analyze_eve(registry: BundleRegistry, bundle: str, eve_path: Path) -> NetworkAnalysis:
    records, feats, counts = parse_eve_file(Path(eve_path))
    return analyze_records(registry, bundle, records, feats, counts, source=Path(eve_path).name)


def incident_to_event(inc: dict) -> dict:
    """Map an aggregated incident onto ``threat_events`` columns."""
    ft = inc["five_tuple"]
    m = inc["mitre"]
    what = inc["signature"] if inc["fusion_type"] in ("SIGNATURE_MATCH", "CORROBORATED_ATTACK") and inc["signature"] \
        else f"RF bất thường ({inc['ml_category']}, điểm {inc['ml_score']:.2f})"
    n_dst = inc.get("distinct_dest_ips", 1)
    dst = ft["dest_ip"] if n_dst <= 1 else f"{n_dst} máy"
    summary = (f"{inc['fusion_type']}: {what} — {ft['src_ip']} → {dst}:{ft['dest_port']}/{ft['proto']}"
               f" ({inc['flow_count']} flow)")
    return {
        "layer": "network",
        "sensor": f"suricata+rf:{inc['bundle']}",
        "detection_type": inc["fusion_type"],
        "category": inc["category"],
        "threat_score": inc["threat_score"],
        "severity": inc["severity"],
        "source_ip": ft["src_ip"], "source_port": ft["src_port"],
        "dest_ip": ft["dest_ip"], "dest_port": ft["dest_port"], "protocol": ft["proto"],
        "event_time": datetime.fromtimestamp(inc["first_seen"], tz=timezone.utc),
        "mitre_technique": m[0]["id"] if m else None,
        "mitre_tactic": m[0]["tactic"] if m else None,
        "mitre": m,
        "summary": summary,
        "raw_details": {k: v for k, v in inc.items() if k not in ("timestamp",)},
    }

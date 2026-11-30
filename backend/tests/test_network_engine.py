"""Engine A — Network Hybrid NIDS on the eve.json samples shipped in the repo."""
from __future__ import annotations

import json

import pytest

from app.engines.network.analyzer import analyze_eve, incident_to_event, parse_eve_file, parse_eve_lines
from app.engines.network.core import config as C
from app.engines.network.mapping import is_noise_signature, ml_normalised

from .conftest import SAMPLES


def test_aggregator_produces_41_nsl_kdd_features():
    records, feats, counts = parse_eve_file(SAMPLES / "ssh_bruteforce_eve.json")
    assert counts["flows"] == len(records) == len(feats) > 0
    assert set(feats[0]) == set(C.FEATURES) and len(C.FEATURES) == 41
    assert all(0.0 <= f["serror_rate"] <= 1.0 for f in feats)


def test_alert_lines_attach_signature_to_flow():
    alert = {"event_type": "alert", "flow_id": 7, "src_ip": "1.2.3.4", "src_port": 4444, "dest_ip": "10.0.0.5",
             "dest_port": 22, "proto": "TCP", "alert": {"signature": "ET SCAN Potential SSH Scan", "category": "Attempted Information Leak", "severity": 2}}
    flow = {"event_type": "flow", "flow_id": 7, "src_ip": "1.2.3.4", "src_port": 4444, "dest_ip": "10.0.0.5",
            "dest_port": 22, "proto": "TCP", "app_proto": "ssh", "timestamp": "2026-11-01T10:00:01.000000+0000",
            "flow": {"pkts_toserver": 5, "pkts_toclient": 4, "bytes_toserver": 900, "bytes_toclient": 1200,
                     "start": "2026-11-01T10:00:00.000000+0000", "end": "2026-11-01T10:00:01.000000+0000", "state": "closed"},
            "tcp": {"tcp_flags": "1f", "syn": True, "fin": True, "ack": True, "state": "closed"}}
    recs, feats, _ = parse_eve_lines([json.dumps(alert), json.dumps(flow)])
    assert len(recs) == 1 and recs[0].alert_signature == "ET SCAN Potential SSH Scan"
    assert feats[0]["service"] == "ssh"


def test_ssh_bruteforce_is_corroborated_and_mapped_to_mitre(registry):
    res = analyze_eve(registry, "fpr02", SAMPLES / "ssh_bruteforce_eve.json")
    assert res.summary["fusion_counts"].get("CORROBORATED_ATTACK", 0) >= 1
    top = res.incidents[0]
    assert top["fusion_type"] == "CORROBORATED_ATTACK" and top["severity"] == "CRITICAL"
    assert top["threat_score"] >= 0.9
    ids = {m["id"] for m in top["mitre"]}
    assert "T1110" in ids or "T1110.001" in ids
    assert top["ml_reasons"], "RF explanation (top features) must be present"


def test_botnet_is_detected_as_zero_day_and_aggregated(registry):
    res = analyze_eve(registry, "fpr02", SAMPLES / "ctu13_donbot_botnet_eve.json")
    s = res.summary
    assert s["fusion_counts"]["ZERO_DAY_ANOMALY"] / s["flows"] > 0.8
    assert s["incidents"] < s["flows"] / 50, "incident aggregation should collapse per-flow alerts"
    assert any(i["distinct_dest_ips"] > 10 for i in res.incidents)


def test_benign_capture_has_low_alert_rate(registry):
    res = analyze_eve(registry, "fpr02", SAMPLES / "ctu13_benign_eve.json")
    flagged = res.summary["flows"] - res.summary["fusion_counts"].get("BENIGN", 0)
    assert flagged / res.summary["flows"] < 0.03
    # decoder-noise signatures no longer inflate SIGNATURE_MATCH on checksum-offloaded captures
    assert res.summary["noise_signatures_suppressed"] > 0
    assert res.summary["fusion_counts"].get("SIGNATURE_MATCH", 0) <= res.summary["original_fusion_counts"].get("SIGNATURE_MATCH", 0)


def test_psi_drift_is_reported(registry):
    res = analyze_eve(registry, "fpr02", SAMPLES / "ctu13_neris_botnet_eve.json")
    d = res.summary["drift"]
    assert d and {"score_psi", "worst_feature", "worst_feature_psi", "score_level"} <= set(d)
    assert d["score_level"] in ("stable", "moderate", "major")


def test_incident_to_event_shape(registry):
    res = analyze_eve(registry, "fpr02", SAMPLES / "neutrino_exploit_kit_eve.json")
    ev = incident_to_event(res.incidents[0])
    assert ev["layer"] == "network" and 0 <= ev["threat_score"] <= 1
    assert ev["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert ev["raw_details"]["five_tuple"]["src_ip"] == ev["source_ip"]
    json.dumps(ev["raw_details"])            # must be JSONB-serialisable


@pytest.mark.parametrize("name", ["fpr02", "fpr05", "system_traffic_ids"])
def test_all_bundles_describe(registry, name):
    info = registry.describe(name)
    assert 0 < info["threshold"] < 1 and info["fpr_budget"] in (0.02, 0.05)


def test_mapping_helpers():
    assert is_noise_signature("SURICATA TCPv4 invalid checksum", "Generic Protocol Command Decode")
    assert not is_noise_signature("ET SCAN Potential SSH Scan", "Attempted Information Leak")
    assert ml_normalised(0.8546, 0.8546) == pytest.approx(0.5)
    assert ml_normalised(0.0, 0.85) == 0.0 and ml_normalised(1.0, 0.85) == 1.0
    xs = [ml_normalised(x / 100, 0.75) for x in range(101)]
    assert xs == sorted(xs)

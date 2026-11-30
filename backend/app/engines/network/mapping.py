"""Normalise a ``HybridAlert`` into the platform's threat model (score, severity, MITRE).

Improvement over the original fusion rule: Suricata *decoder / stream* events
("SURICATA TCPv4 invalid checksum", "SURICATA STREAM ...") are protocol hygiene, not
attack signatures. On captures with checksum offloading (CTU-13) nearly every flow
carries one, which made the original detector label benign flows ``SIGNATURE_MATCH``
/ HIGH. They are kept as evidence but no longer count as a signature hit.
"""
from __future__ import annotations

import re
from typing import Any

from app.core.scoring import clamp01, mitre_list, severity_from_score

NOISE_SIGNATURE = re.compile(
    r"^SURICATA (STREAM|TCPv4 invalid checksum|TCPv6 invalid checksum|UDPv4 invalid checksum|"
    r"ICMPv4 invalid checksum|IPv4 invalid checksum|Applayer|QUIC|TLS invalid|HTTP unable|"
    r"FRAG|zero length padN|packet)", re.I)
NOISE_CATEGORY = {"generic protocol command decode"}

CATEGORY_MITRE = {
    "Probe": ["T1046"],
    "DoS": ["T1498"],
    "R2L": ["T1110"],
    "U2R": ["T1068"],
}
SIGNATURE_MITRE = [
    (re.compile(r"scan|nmap|masscan|sweep", re.I), ["T1046", "T1595"]),
    (re.compile(r"brute|ssh.*(login|auth)|ftp.*(login|pass)|password", re.I), ["T1110.001"]),
    (re.compile(r"exploit.?kit|EK |landing|drive.?by|flash|java.*exploit", re.I), ["T1189", "T1203"]),
    (re.compile(r"cnc|c2|botnet|trojan|malware|checkin|beacon|donbot|neris", re.I), ["T1071", "T1071.001"]),
    (re.compile(r"flood|dos\b|ddos", re.I), ["T1498"]),
    (re.compile(r"shellcode|exploit|overflow", re.I), ["T1190"]),
    (re.compile(r"download|executable|\.exe|pe32", re.I), ["T1105"]),
]
CATEGORY_FLOOR = {"U2R": 0.80, "R2L": 0.70, "DoS": 0.60, "Probe": 0.50}
SURICATA_SEV_SCORE = {1: 0.85, 2: 0.75, 3: 0.62}


def is_noise_signature(signature: str | None, category: str | None) -> bool:
    if not signature:
        return True
    return bool(NOISE_SIGNATURE.search(signature)) or (category or "").strip().lower() in NOISE_CATEGORY


def ml_normalised(ml_score: float, threshold: float) -> float:
    """Piecewise-linear calibration that maps the bundle's FPR-budget threshold to 0.5."""
    thr = min(max(threshold, 1e-6), 1 - 1e-6)
    if ml_score >= thr:
        return clamp01(0.5 + 0.5 * (ml_score - thr) / (1 - thr))
    return clamp01(0.5 * ml_score / thr)


def normalise(alert: Any, threshold: float, bundle_name: str) -> dict:
    rec = alert.record
    sig, sig_cat = rec.alert_signature, rec.alert_category
    noise = is_noise_signature(sig, sig_cat)
    has_sig = bool(sig) and not noise
    ml_hit = bool(alert.ml_alert)
    ml_n = ml_normalised(float(alert.ml_score), threshold)
    category = str(alert.ml_category)

    if has_sig and ml_hit:
        fusion = "CORROBORATED_ATTACK"
        score = 0.90 + 0.10 * clamp01((ml_n - 0.5) * 2)
    elif has_sig:
        fusion = "SIGNATURE_MATCH"
        score = max(SURICATA_SEV_SCORE.get(int(rec.alert_severity or 3), 0.62), min(ml_n, 0.89))
        score = min(score, 0.89)
    elif ml_hit:
        fusion = "ZERO_DAY_ANOMALY"
        score = min(max(ml_n, CATEGORY_FLOOR.get(category, 0.5)), 0.89)
    else:
        fusion = "BENIGN"
        score = min(ml_n, 0.49)

    techniques: list[str] = []
    if ml_hit and category in CATEGORY_MITRE:
        techniques += CATEGORY_MITRE[category]
    if has_sig:
        for rx, ids in SIGNATURE_MITRE:
            if rx.search(sig or "") or rx.search(sig_cat or ""):
                techniques += ids
        if not techniques:
            techniques.append("T1190")
    mitre = mitre_list(*techniques)

    display_cat = category if ml_hit else (sig_cat or "Signature") if has_sig else "normal"
    return {
        "fusion_type": fusion,
        "original_fusion_type": alert.fusion_type,
        "threat_score": round(clamp01(score), 4),
        "severity": severity_from_score(score) if fusion != "BENIGN" else "LOW",
        "category": display_cat,
        "ml_score": round(float(alert.ml_score), 4),
        "ml_score_normalised": round(ml_n, 4),
        "ml_alert": ml_hit,
        "ml_category": category,
        "ml_reasons": list(alert.ml_reasons or []),
        "signature": sig,
        "signature_category": sig_cat,
        "signature_severity": rec.alert_severity,
        "signature_is_noise": bool(sig) and noise,
        "mitre": mitre,
        "five_tuple": {"src_ip": rec.src_ip, "src_port": rec.src_port, "dest_ip": rec.dest_ip,
                       "dest_port": rec.dest_port, "proto": rec.proto},
        "service": rec.service, "flag": rec.flag,
        "duration": round(float(rec.duration), 3),
        "src_bytes": int(rec.src_bytes), "dst_bytes": int(rec.dst_bytes),
        "timestamp": float(rec.timestamp),
        "bundle": bundle_name,
    }

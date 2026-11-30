"""Bộ phát hiện xâm nhập mạng lai (Hybrid NIDS Detection Engine).

Hợp nhất kiểm tra theo chữ ký của Suricata với phát hiện bất thường bằng học máy
thành một động cơ phát hiện mối đe dọa thống nhất.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from . import config as C
from .bundle import explain_record, load_bundle, score_records
from .suricata_parser import FlowRecord


class HybridAlert:
    """Represents a unified detection result for a network flow."""

    def __init__(
        self,
        record: FlowRecord,
        ml_score: float,
        ml_alert: bool,
        ml_category: str,
        ml_severity: str,
        ml_reasons: List[str],
    ):
        self.record = record
        self.ml_score = ml_score
        self.ml_alert = ml_alert
        self.ml_category = ml_category
        self.ml_severity = ml_severity
        self.ml_reasons = ml_reasons

        # Correlation logic
        self.has_signature = bool(record.alert_signature)
        self.has_ml_anomaly = ml_alert

        if self.has_signature and self.has_ml_anomaly:
            self.fusion_type = "CORROBORATED_ATTACK"  # Highest confidence
            self.final_severity = "CRITICAL"
        elif self.has_signature:
            self.fusion_type = "SIGNATURE_MATCH"
            self.final_severity = "HIGH"
        elif self.has_ml_anomaly:
            self.fusion_type = "ZERO_DAY_ANOMALY"    # ML detected what rules missed
            self.final_severity = ml_severity.upper()
        else:
            self.fusion_type = "BENIGN"
            self.final_severity = "NORMAL"

    def to_dict(self) -> Dict[str, Any]:
        """Convert alert to serializable dictionary."""
        return {
            "timestamp": self.record.timestamp,
            "src_ip": self.record.src_ip,
            "src_port": self.record.src_port,
            "dest_ip": self.record.dest_ip,
            "dest_port": self.record.dest_port,
            "proto": self.record.proto,
            "service": self.record.service,
            "flag": self.record.flag,
            "duration": round(self.record.duration, 3),
            "src_bytes": self.record.src_bytes,
            "dst_bytes": self.record.dst_bytes,
            "fusion_type": self.fusion_type,
            "final_severity": self.final_severity,
            "signature": self.record.alert_signature,
            "signature_category": self.record.alert_category,
            "ml_score": round(self.ml_score, 4),
            "ml_category": self.ml_category,
            "ml_severity": self.ml_severity,
            "ml_reasons": self.ml_reasons,
        }


class HybridDetector:
    """Evaluates flow feature records using the trained ML model bundle and correlates with Suricata."""

    def __init__(self, bundle_path: Optional[Path] = None, threshold: Optional[float] = None):
        self.bundle = load_bundle(bundle_path)
        self.threshold = threshold or self.bundle["threshold"]

    def evaluate_flow(self, record: FlowRecord, feature_dict: Dict[str, Any]) -> HybridAlert:
        """Score a single flow record and generate a HybridAlert."""
        df = pd.DataFrame([feature_dict])
        res = score_records(self.bundle, df, threshold=self.threshold)
        r = res.iloc[0]

        reasons = []
        if r["alert"]:
            reasons = explain_record(self.bundle, df.iloc[0], top=3)

        return HybridAlert(
            record=record,
            ml_score=float(r["score"]),
            ml_alert=bool(r["alert"]),
            ml_category=str(r["category"]),
            ml_severity=str(r["severity"]),
            ml_reasons=reasons,
        )

    def evaluate_batch(
        self, records: List[FlowRecord], feature_rows: List[Dict[str, Any]]
    ) -> List[HybridAlert]:
        """Score a batch of flows for high throughput."""
        if not feature_rows:
            return []

        df = pd.DataFrame(feature_rows)
        res = score_records(self.bundle, df, threshold=self.threshold)
        alerts = []

        for i, rec in enumerate(records):
            r = res.iloc[i]
            reasons = []
            if r["alert"]:
                reasons = explain_record(self.bundle, df.iloc[i], top=3)

            alert = HybridAlert(
                record=rec,
                ml_score=float(r["score"]),
                ml_alert=bool(r["alert"]),
                ml_category=str(r["category"]),
                ml_severity=str(r["severity"]),
                ml_reasons=reasons,
            )
            alerts.append(alert)

        return alerts

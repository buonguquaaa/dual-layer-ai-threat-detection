"""Engine B — Web / HTTP sensor: features -> RuleEngine + ONNX ensemble -> blended threat score.

Score blending
    ml   = w_ae*AE + w_rf*RF + w_if*IF, calibrated so the FPR-budget operating point = 0.5
           (weights learned on the calibration split, or the fixed spec 0.4/0.4/0.2)
    rule = strongest matched rule (+0.03 per extra rule)
    threat_score = clip(max(ml, rule) + 0.15 * min(ml, rule))
so a rule hit gives an interpretable floor, ML alone can raise unknown (zero-day) patterns,
and agreement between both is rewarded. HIGH >= 0.70, MEDIUM 0.50–0.69, LOW < 0.50
(CRITICAL >= 0.90 when signature and ML corroborate each other).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from app.core.scoring import clamp01, mitre_list, severity_from_score
from app.ml.ensemble import OnnxEnsemble

from .features import FEATURE_NAMES, build_vector
from .geoip import GeoIPResolver
from .log_parser import HttpRequest
from .rules import RuleEngine, rule_score
from .window import MemoryWindow, WindowStats

log = logging.getLogger(__name__)
ML_ONLY_MITRE = {"flood": "T1499", "default": "T1190"}


@dataclass
class WebDetection:
    req: HttpRequest
    features: dict
    window: WindowStats
    geo: dict
    ml_score: float | None
    components: dict
    rules: list[dict]
    rule_score: float
    threat_score: float
    severity: str
    detection_type: str
    category: str
    mitre: list[dict]

    def to_event(self) -> dict:
        r = self.req
        m = self.mitre
        rules_txt = ", ".join(x["name"] for x in self.rules) or "ML phát hiện bất thường"
        return {
            "layer": "web_http",
            "sensor": f"crs+onnx:{self.components.get('model_version', 'rules-only')}",
            "detection_type": self.detection_type,
            "category": self.category,
            "threat_score": round(self.threat_score, 4),
            "severity": self.severity,
            "source_ip": r.source_ip, "source_port": None, "dest_ip": None, "dest_port": None, "protocol": "HTTP",
            "http_method": r.method, "http_uri": r.uri[:4000], "http_status": r.status,
            "user_agent": (r.user_agent or "")[:1000], "country": self.geo.get("country"),
            "event_time": r.timestamp,
            "mitre_technique": m[0]["id"] if m else None, "mitre_tactic": m[0]["tactic"] if m else None, "mitre": m,
            "summary": f"{rules_txt} — {r.method} {r.uri[:120]} → {r.status} từ {r.source_ip}",
            "raw_details": {
                "request": {**r.to_dict(), "raw": r.raw[:2000], "body": (r.body or "")[:2000]},
                "matched_rules": self.rules, "rule_score": round(self.rule_score, 4),
                "ml_score": None if self.ml_score is None else round(self.ml_score, 4),
                "ml_components": {k: round(float(v), 4) for k, v in self.components.items() if k in ("ae", "rf", "if")},
                "model_version": self.components.get("model_version"),
                "window_60s": self.window.as_dict(), "geo": self.geo,
                "features": {k: round(float(v), 5) for k, v in self.features.items()},
            },
        }


class WebDetector:
    def __init__(self, model_dir: Path, window=None, geo: GeoIPResolver | None = None, rules: RuleEngine | None = None):
        self.model_dir = Path(model_dir)
        self.window = window or MemoryWindow(60)
        self.geo = geo or GeoIPResolver(None)
        self.rules = rules or RuleEngine()
        self.ensemble: OnnxEnsemble | None = None
        self.reload()

    def reload(self) -> str | None:
        try:
            self.ensemble = OnnxEnsemble.load(self.model_dir)
        except Exception as e:  # pragma: no cover - corrupted artefacts
            log.error("Failed to load web ensemble: %s", e)
            self.ensemble = None
        if self.ensemble:
            log.info("Web ensemble %s loaded", self.ensemble.version)
        return self.ensemble.version if self.ensemble else None

    async def analyze_batch(self, reqs: list[HttpRequest]) -> list[WebDetection]:
        if not reqs:
            return []
        prepared = []
        for r in reqs:                          # window updates must stay in arrival order
            ws = await self.window.aobserve(r.source_ip, r.timestamp.timestamp(), r.path, r.status, r.method)
            geo = self.geo.lookup(r.source_ip)
            vec, feats = build_vector(r, ws, geo)
            prepared.append((r, ws, geo, vec, feats))
        X = np.vstack([p[3] for p in prepared])
        if self.ensemble is not None:
            ml, comp = self.ensemble.score(X)
        else:
            ml, comp = None, {}
        out = []
        for i, (r, ws, geo, _, feats) in enumerate(prepared):
            comps = {k: float(v[i]) for k, v in comp.items()}
            if self.ensemble is not None:
                comps["model_version"] = self.ensemble.version
            out.append(self._decide(r, ws, geo.as_dict(), feats, None if ml is None else float(ml[i]), comps))
        return out

    def _decide(self, r, ws, geo, feats, ml, comps) -> WebDetection:
        matches = self.rules.evaluate(r, ws)
        rs = rule_score(matches)
        m = ml if ml is not None else 0.0
        score = clamp01(max(m, rs) + 0.15 * min(m, rs))
        sig = [x for x in matches if x.target != "window"]
        if sig and m >= 0.5:
            dtype = "CORROBORATED_ATTACK"
        elif matches:
            dtype = "RULE_MATCH"
        elif m >= 0.5:
            dtype = "ML_ANOMALY"
        else:
            dtype = "BENIGN"
        if dtype != "CORROBORATED_ATTACK":
            score = min(score, 0.89)              # CRITICAL requires rule + ML agreement
        top = max(matches, key=lambda x: x.score) if matches else None
        category = top.name if top else ("ML_ANOMALY" if m >= 0.5 else "normal")
        ids: list[str] = []
        for x in sorted(matches, key=lambda x: -x.score):
            ids.extend(x.mitre)
        if not ids and m >= 0.5:
            ids.append(ML_ONLY_MITRE["flood"] if ws.request_count >= 60 else ML_ONLY_MITRE["default"])
        return WebDetection(
            req=r, features=feats, window=ws, geo=geo, ml_score=ml, components=comps,
            rules=[x.as_dict() for x in matches], rule_score=rs, threat_score=score,
            severity=severity_from_score(score), detection_type=dtype, category=category, mitre=mitre_list(*ids),
        )


__all__ = ["WebDetector", "WebDetection", "FEATURE_NAMES"]

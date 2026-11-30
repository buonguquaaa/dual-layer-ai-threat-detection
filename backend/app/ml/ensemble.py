"""ONNX Runtime inference for the 3-model Web ensemble (no torch / sklearn needed at runtime)."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import numpy as np
import onnxruntime as ort

from .preprocess import Scaler, calibrate


def _session(path: Path) -> ort.InferenceSession:
    so = ort.SessionOptions()
    so.intra_op_num_threads = 1
    so.inter_op_num_threads = 1
    so.log_severity_level = 3
    return ort.InferenceSession(str(path), sess_options=so, providers=["CPUExecutionProvider"])


class OnnxEnsemble:
    def __init__(self, vdir: Path, meta: dict):
        self.vdir = Path(vdir)
        self.meta = meta
        self.version = meta["version"]
        self.weights = meta["weights"]
        self.threshold = float(meta.get("decision_threshold", 0.5))
        self.scaler = Scaler.from_dict(meta["scaler"])
        self.sess = {k: _session(self.vdir / f"{k}.onnx") for k in ("ae", "rf", "if")}
        self._lock = threading.Lock()

    @classmethod
    def from_parts(cls, vdir: Path, meta: dict) -> "OnnxEnsemble":
        return cls(vdir, meta)

    @classmethod
    def load(cls, model_dir: Path) -> "OnnxEnsemble | None":
        cur = Path(model_dir) / "current.json"
        if not cur.exists():
            return None
        version = json.loads(cur.read_text())["version"]
        vdir = Path(model_dir) / version
        return cls(vdir, json.loads((vdir / "metadata.json").read_text()))

    # raw model outputs -------------------------------------------------------------
    def raw_scores(self, Z: np.ndarray) -> dict[str, np.ndarray]:
        Z = np.ascontiguousarray(Z, dtype=np.float32)
        ae = self.sess["ae"].run(None, {"x": Z})[0].reshape(-1)
        rf_out = self.sess["rf"].run(None, {"x": Z})
        proba = rf_out[1] if len(rf_out) > 1 else rf_out[0]
        rf = np.asarray(proba)[:, 1] if np.asarray(proba).ndim == 2 else np.asarray(proba)
        if_out = self.sess["if"].run(None, {"x": Z})
        # skl2onnx IsolationForest outputs (label, decision_function); lower = more anomalous
        iso = -np.asarray(if_out[1]).reshape(-1)
        return {"ae": ae.astype(np.float64), "rf": rf.astype(np.float64), "if": iso.astype(np.float64)}

    def component_scores(self, Z: np.ndarray) -> dict[str, np.ndarray]:
        raw = self.raw_scores(Z)
        cal = self.meta.get("calibration", {})
        out = {"rf": np.clip(raw["rf"], 0, 1)}
        for k in ("ae", "if"):
            c = cal.get(k)
            out[k] = calibrate(raw[k] - c["base"], c["ref"]) if c else np.clip(raw[k], 0, 1)
        return out

    def blend(self, comp: dict[str, np.ndarray], calibrated: bool = True) -> np.ndarray:
        raw = sum(self.weights[k] * comp[k] for k in ("ae", "rf", "if"))
        t = self.meta.get("blend_threshold")
        if not calibrated or t is None:
            return raw
        # piecewise-linear: [0, t] -> [0, 0.5], [t, 1] -> [0.5, 1]  (monotone, keeps ranking / PR-AUC)
        return np.where(raw < t, 0.5 * raw / t, 0.5 + 0.5 * (raw - t) / (1 - t)).clip(0, 1)

    def score(self, X: np.ndarray) -> tuple[np.ndarray, dict[str, np.ndarray]]:
        Z = self.scaler.transform(np.atleast_2d(X))
        with self._lock:
            comp = self.component_scores(Z)
        return self.blend(comp), comp

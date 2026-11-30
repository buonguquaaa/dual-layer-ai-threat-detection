"""Feature preprocessing shared by training and ONNX inference (pure numpy, no sklearn at runtime)."""
from __future__ import annotations

import numpy as np

from app.engines.web.features import FEATURE_NAMES

LOG1P_FEATURES = ["path_length", "path_depth", "query_length", "query_param_count", "ua_length",
                  "attack_token_count", "win_request_count", "win_unique_paths", "win_mean_interarrival"]
LOG1P_IDX = np.array([FEATURE_NAMES.index(f) for f in LOG1P_FEATURES])
CLIP = 8.0


class Scaler:
    def __init__(self, mean: np.ndarray | None = None, scale: np.ndarray | None = None):
        self.mean, self.scale = mean, scale

    @staticmethod
    def _log(X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float64).copy()
        X[:, LOG1P_IDX] = np.log1p(np.clip(X[:, LOG1P_IDX], 0, None))
        return X

    def fit(self, X: np.ndarray) -> "Scaler":
        Z = self._log(X)
        self.mean = Z.mean(axis=0)
        self.scale = np.where(Z.std(axis=0) < 1e-6, 1.0, Z.std(axis=0))
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        Z = (self._log(X) - self.mean) / self.scale
        return np.clip(Z, -CLIP, CLIP).astype(np.float32)

    def to_dict(self) -> dict:
        return {"mean": self.mean.tolist(), "scale": self.scale.tolist(), "log1p": LOG1P_FEATURES, "clip": CLIP}

    @classmethod
    def from_dict(cls, d: dict) -> "Scaler":
        return cls(np.array(d["mean"]), np.array(d["scale"]))


def calibrate(raw: np.ndarray, ref: float) -> np.ndarray:
    """Monotone map of an anomaly score to [0, 1) with ``ref`` (benign p99) -> 0.5."""
    ref = max(float(ref), 1e-9)
    return 1.0 - np.exp(-np.log(2.0) * np.clip(raw, 0, None) / ref)

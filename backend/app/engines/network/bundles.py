"""Registry of trained Hybrid NIDS bundles (``outputs/models/*.joblib``)."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

from .core import install_alias

install_alias()

from .core.hybrid_detector import HybridDetector  # noqa: E402

ALIASES = {
    "fpr02": "system_traffic_ids_fpr02.joblib",
    "fpr05": "system_traffic_ids_fpr05.joblib",
    "system_traffic_ids": "system_traffic_ids.joblib",
}


@dataclass
class BundleInfo:
    name: str
    path: Path
    available: bool


class BundleRegistry:
    def __init__(self, model_dir: Path):
        self.model_dir = Path(model_dir)
        self._cache: dict[str, HybridDetector] = {}
        self._lock = threading.Lock()

    def list(self) -> list[BundleInfo]:
        out = [BundleInfo(n, self.model_dir / f, (self.model_dir / f).exists()) for n, f in ALIASES.items()]
        known = set(ALIASES.values())
        if self.model_dir.exists():
            for p in sorted(self.model_dir.glob("*.joblib")):
                if p.name not in known:
                    out.append(BundleInfo(p.stem, p, True))
        return out

    def resolve(self, name: str) -> Path:
        for b in self.list():
            if b.name == name or b.path.name == name:
                if not b.available:
                    raise FileNotFoundError(f"Bundle '{name}' not found at {b.path}")
                return b.path
        raise KeyError(f"Unknown bundle '{name}'. Available: {[b.name for b in self.list() if b.available]}")

    def detector(self, name: str) -> HybridDetector:
        with self._lock:
            if name not in self._cache:
                self._cache[name] = HybridDetector(self.resolve(name))
            return self._cache[name]

    def describe(self, name: str) -> dict:
        det = self.detector(name)
        b = det.bundle
        m = b.get("metrics", {}) or {}
        hold = m.get("holdout", {}) or {}
        val = m.get("validation", {}) or {}
        policy = str(b.get("policy", ""))
        return {
            "name": name,
            "file": self.resolve(name).name,
            "threshold": float(det.threshold),
            "policy": policy,
            "fpr_budget": _policy_budget(policy),
            "classes": list(b.get("classes", [])),
            "created": b.get("created"),
            "dataset": m.get("dataset"),
            "train_rows": m.get("train_rows"),
            "validation": {"recall": val.get("recall"), "fpr": val.get("fpr"), "n": val.get("n")},
            "holdout": {k: hold.get(k) for k in ("accuracy", "macro_f1", "weighted_f1", "alert_recall", "alert_fpr", "n")},
            "per_class": hold.get("per_class", {}),
            "confusion_matrix": hold.get("confusion_matrix"),
            "label_distribution": m.get("label_distribution", {}),
            "n_input_profile_features": len(b.get("input_profile", {}) or {}),
        }


def _policy_budget(policy: str) -> float | None:
    # train_hybrid_ids.py --fpr-budget 0.02 --suffix fpr02 -> policy "fpr_budget_02pct" (= 2 %)
    import re
    m = re.search(r"fpr_budget_(\d+)pct", policy)
    return int(m.group(1)) / 100 if m else None

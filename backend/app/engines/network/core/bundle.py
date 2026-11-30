"""The deployable artefact: fitted pipeline + alert threshold + monitoring reference.

Saved once by step s07 and loaded by the streaming simulation (s11) and detect.py.
Keeping preprocessing, threshold and reference statistics together is what makes
offline training and online inference consistent.
"""
from __future__ import annotations

import platform
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

import joblib
import numpy as np
import pandas as pd
import sklearn

from . import config as C
from .drift import profile_psi
from .features import features_only, log1p_nonneg


def normal_baseline(train_normal: pd.DataFrame) -> dict:
    """Per-feature statistics of normal traffic, used to explain why a record looks unusual."""
    base = {"numeric": {}, "categorical": {}}
    for col in C.NUMERIC:
        v = train_normal[col].to_numpy(dtype=float)
        if col in C.HEAVY_TAILED:
            v = log1p_nonneg(v)
        floor = 0.10 if col in C.HEAVY_TAILED else 0.05
        base["numeric"][col] = {"mean": float(v.mean()), "std": float(max(v.std(), floor)),
                                "median_raw": float(train_normal[col].median())}
    for col in C.CATEGORICAL:
        base["categorical"][col] = train_normal[col].astype(str).value_counts(normalize=True).to_dict()
    return base


def save_bundle(model, threshold: float, policy: str, input_profile: dict, score_ref: dict,
                baseline: dict, metrics: dict, path: Path | None = None) -> Path:
    path = Path(path or C.BUNDLE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": model, "threshold": float(threshold), "policy": policy,
        "classes": list(model.classes_), "features": C.FEATURES,
        "input_profile": input_profile, "score_profile": score_ref, "normal_baseline": baseline,
        "metrics": metrics,
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__},
    }
    joblib.dump(bundle, path, compress=3)
    return path


def load_bundle(path: Path | None = None) -> dict:
    if path is None:
        p_cand = C.MODEL_DIR / "system_traffic_ids.joblib"
        path = p_cand if p_cand.exists() else C.BUNDLE_PATH
    else:
        path = Path(path)
    if not path.exists():
        raise SystemExit(f"Model bundle not found at {path}. Train it first: python main.py")
    bundle = joblib.load(path)
    # Optimize inference speed and silence joblib thread-pool warnings on single samples
    model = bundle.get("model")
    if hasattr(model, "n_jobs"):
        model.n_jobs = 1
    elif hasattr(model, "steps"):
        for _, step in getattr(model, "steps", []):
            if hasattr(step, "n_jobs"):
                step.n_jobs = 1
    if "versions" in bundle and isinstance(bundle["versions"], dict):
        sk_ver = bundle["versions"].get("sklearn")
        if sk_ver and sk_ver != sklearn.__version__:
            print(f"[bundle] note: trained with scikit-learn {sk_ver}, "
                  f"running {sklearn.__version__}. Retrain if you see errors.")
    return bundle


def score_records(bundle: dict, df: pd.DataFrame, threshold: float | None = None) -> pd.DataFrame:
    """Score raw records -> attack score, alert flag, predicted category, severity."""
    model = bundle["model"]
    thr = bundle["threshold"] if threshold is None else threshold
    proba = model.predict_proba(features_only(df))

    # Column order of `proba` follows the CLASSIFIER's classes_, which is sorted
    # alphabetically (DoS, Probe, R2L, U2R, normal) and does NOT match the order of
    # bundle["classes"] (normal first). Indexing with the bundle order silently scored
    # P(DoS) instead of P(normal), which marked almost all benign traffic as attacks.
    model_classes = np.asarray(model.named_steps["clf"].classes_)
    normal_idx = int(np.where(model_classes == "normal")[0][0]) if "normal" in model_classes else 0
    attack_idx = np.array([i for i in range(len(model_classes)) if i != normal_idx])

    if len(attack_idx) > 0:
        score = 1.0 - proba[:, normal_idx]
        best_attack = model_classes[attack_idx][proba[:, attack_idx].argmax(axis=1)]
    else:
        score = proba[:, 0]
        best_attack = np.array(["anomaly"] * len(df))

    alert = score >= thr
    # Multi-class prediction: argmax over all columns, mapped through model_classes_.
    full_argmax = proba.argmax(axis=1)
    category = model_classes[full_argmax]
    return pd.DataFrame({
        "score": score,
        "alert": alert,
        "category": category,
        "severity": pd.Series(category).map(C.SEVERITY).fillna("medium").to_numpy(),
    }, index=df.index)


def explain_record(bundle: dict, row: pd.Series, top: int = 3) -> list[str]:
    """Top reasons a record deviates from the normal-traffic baseline (heuristic, not SHAP)."""
    base = bundle.get("normal_baseline")
    if not base or not isinstance(base, dict) or "numeric" not in base:
        reasons = []
        try:
            if float(row.get("src_bytes", 0)) > 50000:
                reasons.append(f"src_bytes={row.get('src_bytes', 0)} (lưu lượng gửi cao bất thường)")
            if float(row.get("dst_bytes", 0)) > 50000:
                reasons.append(f"dst_bytes={row.get('dst_bytes', 0)} (lưu lượng nhận cao bất thường)")
            if float(row.get("count", 0)) > 50:
                reasons.append(f"count={row.get('count', 0)} (tần suất kết nối dồn dập)")
            if str(row.get("flag", "")) in ("S0", "REJ", "RSTO"):
                reasons.append(f"flag={row.get('flag', '')} (bất thường bắt tay TCP)")
        except Exception:
            pass
        if not reasons:
            reasons.append("Độ lệch đặc trưng luồng được phát hiện bởi Random Forest")
        return reasons[:top]

    reasons = []
    for col, st in base["numeric"].items():
        if col not in row:
            continue
        try:
            x = float(row[col])
            v = float(log1p_nonneg(x)) if col in C.HEAVY_TAILED else x
            z = (v - st["mean"]) / max(st["std"], 1e-4)
            reasons.append((abs(z), f"{col}={x:g} (normal median {st['median_raw']:g})"))
        except Exception:
            pass
    for col, freq in base.get("categorical", {}).items():
        if col not in row:
            continue
        try:
            share = freq.get(str(row[col]), 0.0)
            if share < 0.01:
                reasons.append((4.0 + 4.0 * (0.01 - share) / 0.01,
                                f"{col}={row[col]} ({share:.2%} of normal traffic)"))
        except Exception:
            pass
    reasons.sort(key=lambda t: t[0], reverse=True)
    return [text for _, text in reasons[:top]]


def batch_drift(bundle: dict, df: pd.DataFrame, scores: np.ndarray) -> dict:
    """Label-free drift check for one batch: worst input-feature PSI and score PSI."""
    feature_psi = {f: profile_psi(p, df[f]) for f, p in bundle["input_profile"].items()}
    worst = max(feature_psi, key=feature_psi.get)
    return {"score_psi": profile_psi(bundle["score_profile"], scores),
            "worst_feature": worst, "worst_feature_psi": feature_psi[worst]}

"""Huan luyen he thong phat hien xam nhap mang, bo du lieu LAI.

Chay:
    python 1_training/train_hybrid_ids.py
    python 1_training/train_hybrid_ids.py --fast

Khac biet so voi ban CIC-only (da luu trong archive/legacy_trainer/):
  - Train tren CIC + CTU benign + CTU Donbot + Exploit Kit (khong chi CIC)
  - Chia tap theo NHOM 5-TUPLE dung chung, khong ro ri
  - Nguong chon theo NGAN SACH FPR tren validation, khong theo recall

Vi sao: mo hinh chi hoc CIC bat duoc 1,5% botnet Neris. Them CTU vao train dua
con so do len 70,0% voi FPR 2,06% (do bang giao thuc sach, chon nguong tren val).
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, roc_auc_score)
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent
if ROOT.name in ("1_training", "2_detection", "3_monitoring", "tools"):
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.bundle import normal_baseline
from ids_core.drift import build_profile, score_profile as make_score_profile
from ids_core.features import build_preprocessor
from ids_core.hybrid_dataset import build_hybrid_dataset

def paths_for(suffix: str = ""):
    """Duong dan output, co hau to de chay nhieu cau hinh ma khong ghi de.

    Vi du: --suffix _fpr05 -> system_traffic_ids_fpr05.joblib
    Khong hau to -> system_traffic_ids.joblib (dung cho menu va cac script danh gia).
    """
    out = C.MODEL_DIR / f"system_traffic_ids{suffix}.joblib"
    metric = C.METRIC_DIR / f"hybrid_ids_metrics{suffix}.json"
    return out, metric
CLASSES_5 = list(C.CLASSES)

FPR_BUDGET = 0.02
N_TREES = 300
MAX_DEPTH = 24
MIN_LEAF = 3


def _jsonable(obj):
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        return float(obj)
    return obj


def choose_threshold_at_fpr(y_binary: np.ndarray, score: np.ndarray,
                            fpr_budget: float) -> tuple[float, float, float]:
    """Chon nguong sao cho FPR <= ngan sach, recall cao nhat.

    Tra ve (threshold, recall, fpr). Day la quy tac dung cho IDS: chot ngan sach
    bao nham truoc, roi bao cao recall dat duoc. Quy tac nguoc lai (dat recall
    truoc) luon chon nguong cao nhat con dat va lam FPR vo dung.
    """
    candidates = np.unique(np.round(score, 4))
    best = (1.0 + 1e-9, 0.0, 0.0)
    for thr in candidates:
        pred = (score >= thr).astype(int)
        tn = int(((y_binary == 0) & (pred == 0)).sum())
        fp = int(((y_binary == 0) & (pred == 1)).sum())
        fn = int(((y_binary == 1) & (pred == 0)).sum())
        tp = int(((y_binary == 1) & (pred == 1)).sum())
        fpr = fp / max(tn + fp, 1)
        recall = tp / max(tp + fn, 1)
        if fpr <= fpr_budget and recall > best[1]:
            best = (float(thr), float(recall), float(fpr))
    return best


def main() -> None:
    fast = "--fast" in sys.argv
    seed = C.SEED
    fpr_budget = FPR_BUDGET
    suffix = ""
    if "--seed" in sys.argv:
        seed = int(sys.argv[sys.argv.index("--seed") + 1])
    if "--fpr-budget" in sys.argv:
        fpr_budget = float(sys.argv[sys.argv.index("--fpr-budget") + 1])
    if "--suffix" in sys.argv:
        suffix = str(sys.argv[sys.argv.index("--suffix") + 1])
        if suffix and not suffix.startswith("_"):
            suffix = "_" + suffix

    out_path, metric_path = paths_for(suffix)

    C.ensure_dirs()
    t_start = time.time()

    print("=" * 84)
    print(" HUAN LUYEN HE THONG PHAT HIEN XAM NHAP MANG — BO DU LIEU LAI")
    print("=" * 84)
    print(f"[*] seed={seed}  fpr_budget={fpr_budget:.2%}")

    train_df, val_df, test_df = build_hybrid_dataset(verbose=True, seed=seed)
    if fast:
        train_df = train_df.sample(n=min(len(train_df), 60_000), random_state=seed)
        print(f"[*] --fast: gioi han train con {len(train_df):,} dong")

    model = Pipeline([
        ("pre", build_preprocessor()),
        ("clf", RandomForestClassifier(
            n_estimators=N_TREES, max_depth=MAX_DEPTH, min_samples_leaf=MIN_LEAF,
            random_state=seed, n_jobs=-1, class_weight="balanced")),
    ])

    print("\n[*] Huan luyen...")
    t0 = time.time()
    model.fit(train_df[C.FEATURES], train_df["category"])
    print(f"[*] Xong trong {time.time() - t0:.1f}s")

    classes = np.asarray(model.named_steps["clf"].classes_)
    normal_idx = int(np.where(classes == "normal")[0][0])

    def score_of(df):
        return 1.0 - model.predict_proba(df[C.FEATURES])[:, normal_idx]

    val_score = score_of(val_df)
    val_binary = (val_df["category"] != "normal").astype(int).to_numpy()
    threshold, val_recall, val_fpr = choose_threshold_at_fpr(val_binary, val_score, fpr_budget)
    print(f"[*] Nguong chon tren validation (FPR <= {fpr_budget:.0%}): {threshold:.4f}")
    print(f"    validation recall={val_recall:.4f}  FPR={val_fpr:.4f}")

    print("\n[*] Danh gia tren tap test (chua tung dung de chon gi):")
    test_score = score_of(test_df)
    test_pred = model.predict(test_df[C.FEATURES])
    y = test_df["category"].to_numpy()

    acc = accuracy_score(y, test_pred)
    macro = f1_score(y, test_pred, labels=CLASSES_5, average="macro", zero_division=0)
    weighted = f1_score(y, test_pred, labels=CLASSES_5, average="weighted", zero_division=0)

    normal_mask = y == "normal"
    alert = test_score >= threshold
    test_fpr = float((alert & normal_mask).sum()) / max(int(normal_mask.sum()), 1)
    test_recall = float((alert & ~normal_mask).sum()) / max(int((~normal_mask).sum()), 1)

    print(f"    Accuracy     : {acc:.4f}")
    print(f"    Macro F1     : {macro:.4f}")
    print(f"    Weighted F1  : {weighted:.4f}")
    print(f"    Alert recall : {test_recall:.4f}")
    print(f"    Alert FPR    : {test_fpr:.4f}")
    print()
    print(classification_report(y, test_pred, labels=CLASSES_5, zero_division=0))

    per_class = {}
    for cls in CLASSES_5:
        m = y == cls
        if m.sum():
            per_class[cls] = {"support": int(m.sum()),
                              "recall": float((test_pred[m] == cls).mean())}

    train_normal = train_df.loc[train_df["category"] == "normal"]
    input_profile = build_profile(train_normal[C.FEATURES], C.NUMERIC, C.CATEGORICAL)
    score_profile = make_score_profile(val_score)
    baseline = normal_baseline(train_normal)

    metrics = {
        "classes": CLASSES_5,
        "chosen_threshold": round(float(threshold), 6),
        "policy": f"fpr_budget_{int(fpr_budget * 100)}pct",
        "validation": {"recall": round(val_recall, 4), "fpr": round(val_fpr, 4),
                       "n": int(len(val_df))},
        "holdout": {
            "accuracy": round(float(acc), 4),
            "macro_f1": round(float(macro), 4),
            "weighted_f1": round(float(weighted), 4),
            "alert_recall": round(float(test_recall), 4),
            "alert_fpr": round(float(test_fpr), 4),
            "per_class": per_class,
            "confusion_matrix": confusion_matrix(y, test_pred, labels=CLASSES_5).tolist(),
            "n": int(len(test_df)),
        },
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "test_rows": int(len(test_df)),
        "label_distribution": {k: int(v) for k, v in train_df["category"].value_counts().items()},
        "dataset": "CIC-IDS2017 + CTU-13 benign + CTU-13 Donbot + Exploit Kit",
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    bundle = {
        "model": model,
        "threshold": float(threshold),
        "policy": metrics["policy"],
        "classes": CLASSES_5,
        "features": list(C.FEATURES),
        "numeric_features": list(C.NUMERIC),
        "categorical_features": list(C.CATEGORICAL),
        "input_profile": input_profile,
        "score_profile": score_profile,
        "normal_baseline": baseline,
        "metrics": metrics,
        "created": metrics["created"],
        "source": "Hybrid: CIC-IDS2017 + CTU-13 + Exploit Kit",
    }

    joblib.dump(bundle, out_path, compress=3)
    metric_path.parent.mkdir(parents=True, exist_ok=True)
    metric_path.write_text(json.dumps(_jsonable(metrics), indent=2, ensure_ascii=False),
                           encoding="utf-8")

    print(f"[OK] Bundle : {out_path} ({out_path.stat().st_size / 1024 / 1024:.1f} MB)")
    print(f"[OK] Metrics: {metric_path}")
    print(f"Tong thoi gian: {time.time() - t_start:.1f}s")


if __name__ == "__main__":
    main()

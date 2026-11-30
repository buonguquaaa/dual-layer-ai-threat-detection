"""Quet nhieu seed de bao cao KHOANG thay vi mot diem.

Vi sao can:
Validation chi co khoang 200 luong sach, nen ngan sach FPR 2% tuong duong 4 luong.
Mot luong doi trang thai lam FPR doi ~0,5%. Vi vay nguong chot va ket qua tren
Neris dao dong manh giua cac lan chia. Bao cao mot con so duy nhat la khong trung thuc.

Script nay chay tren N seed, moi seed:
  - chia lai theo nhom 5-tuple
  - train
  - chot nguong theo ngan sach FPR tren validation
  - do recall/FPR tren test va recall tren Neris
Roi bao cao min / trung vi / max cho tung chi so.

Chay:
    python tools/multiseed_operating_point.py
    python tools/multiseed_operating_point.py --seeds 5
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.dataset import build_dataset
from ids_core.features import log1p_nonneg
from ids_core.suricata_parser import SuricataFlowAggregator

CTU_DIR = ROOT / "samples_pcap" / "ctu13_new" / "eve"
CACHE = ROOT / "outputs" / "extracted_flows"
NERIS_EVE = ROOT / "outputs" / "suricata_logs" / "pcap_ctu13_neris_botnet" / "eve.json"

FPR_BUDGET = 0.02


def load_with_keys(path: Path) -> pd.DataFrame:
    agg = SuricataFlowAggregator()
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            res = agg.ingest_line(line)
            if res is None:
                continue
            rec, feat = res
            feat["_group"] = (
                f"{rec.proto}|{rec.src_ip}:{rec.src_port}|{rec.dest_ip}:{rec.dest_port}"
            )
            rows.append(feat)
    return pd.DataFrame(rows)


def shared_split(frames, seed):
    groups = sorted({g for df in frames for g in df["_group"].unique()})
    arr = np.array(groups)
    rng = np.random.default_rng(seed)
    rng.shuffle(arr)
    n = len(arr)
    g_tr = set(arr[: int(n * 0.60)])
    g_va = set(arr[int(n * 0.60): int(n * 0.80)])
    g_te = set(arr[int(n * 0.80):])
    return [(df[df["_group"].isin(g_tr)].reset_index(drop=True),
             df[df["_group"].isin(g_va)].reset_index(drop=True),
             df[df["_group"].isin(g_te)].reset_index(drop=True)) for df in frames]


def build_preprocessor(feats):
    cats = [c for c in C.CATEGORICAL if c in feats]
    heavy = [c for c in C.HEAVY_TAILED if c in feats]
    bounded = [c for c in C.BOUNDED if c in feats]
    blocks = []
    if cats:
        blocks.append(("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cats))
    if heavy:
        blocks.append(("heavy", Pipeline([
            ("log1p", FunctionTransformer(log1p_nonneg, feature_names_out="one-to-one")),
            ("scale", StandardScaler())]), heavy))
    if bounded:
        blocks.append(("bounded", "passthrough", bounded))
    return ColumnTransformer(blocks, remainder="drop", verbose_feature_names_out=False)


def ensure(df, feats):
    df = df.copy()
    for c in feats:
        if c not in df.columns:
            df[c] = "-" if c in C.CATEGORICAL else 0
    return df


def choose_threshold(y_bin, score, budget):
    best = (1.0 + 1e-9, 0.0, 0.0)
    for thr in np.unique(np.round(score, 4)):
        pred = (score >= thr).astype(int)
        tn = int(((y_bin == 0) & (pred == 0)).sum())
        fp = int(((y_bin == 0) & (pred == 1)).sum())
        fn = int(((y_bin == 1) & (pred == 0)).sum())
        tp = int(((y_bin == 1) & (pred == 1)).sum())
        fpr = fp / max(tn + fp, 1)
        rec = tp / max(tp + fn, 1)
        if fpr <= budget and rec > best[1]:
            best = (float(thr), float(rec), float(fpr))
    return best


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=5)
    parser.add_argument("--fpr-budget", type=float, default=FPR_BUDGET)
    args = parser.parse_args()

    feats = list(C.FEATURES)
    cic_train, _ = build_dataset(verbose=False)
    benign = ensure(load_with_keys(CTU_DIR / "normal_benign_ctu13_eve.json"), feats)
    benign["category"] = "normal"
    donbot = ensure(load_with_keys(CTU_DIR / "donbot_eve.json"), feats)
    donbot["category"] = "R2L"
    neris = ensure(load_with_keys(NERIS_EVE), feats)

    ek_frames = [joblib.load(CACHE / f"{n}_flows.joblib")
                 for n in ("2013-06-18-Neutrino-EK-traffic", "2013-07-08-DotkaChef-EK-traffic",
                           "2013-07-21-Blackhole-EK-traffic")
                 if (CACHE / f"{n}_flows.joblib").exists()]
    ek = ensure(pd.concat(ek_frames, ignore_index=True), feats) if ek_frames else None

    print("=" * 92)
    print(f" QUET {args.seeds} SEED — NGAN SACH FPR {args.fpr_budget:.0%} TREN VALIDATION")
    print("=" * 92)

    rows = []
    for seed in range(args.seeds):
        (b_tr, b_va, b_te), (d_tr, d_va, d_te) = shared_split([benign, donbot], seed)

        parts = [cic_train[feats + ["category"]],
                 b_tr[feats + ["category"]],
                 d_tr[feats + ["category"]]]
        if ek is not None and "category" in ek.columns:
            parts.append(ek[feats + ["category"]])
        train_df = pd.concat(parts, ignore_index=True)

        model = Pipeline([
            ("pre", build_preprocessor(feats)),
            ("clf", RandomForestClassifier(n_estimators=200, max_depth=24, min_samples_leaf=3,
                                           random_state=seed, n_jobs=-1, class_weight="balanced")),
        ])
        model.fit(train_df[feats], train_df["category"])

        classes = np.asarray(model.named_steps["clf"].classes_)
        ni = int(np.where(classes == "normal")[0][0])

        def score(df):
            return 1.0 - model.predict_proba(ensure(df, feats)[feats])[:, ni]

        b_va_s, d_va_s = score(b_va), score(d_va)
        y_va = np.r_[np.zeros(len(b_va_s)), np.ones(len(d_va_s))]
        thr, val_rec, val_fpr = choose_threshold(y_va, np.r_[b_va_s, d_va_s], args.fpr_budget)

        b_te_s, d_te_s, n_s = score(b_te), score(d_te), score(neris)
        row = {
            "seed": seed,
            "threshold": thr,
            "val_benign_n": len(b_va_s),
            "val_fpr": val_fpr,
            "test_fpr": float((b_te_s >= thr).mean()),
            "test_donbot_recall": float((d_te_s >= thr).mean()),
            "neris_recall": float((n_s >= thr).mean()),
        }
        rows.append(row)
        print(f"  seed={seed}  thr={thr:.2f}  valFPR={val_fpr:.4f}  "
              f"testFPR={row['test_fpr']:.4f}  testRec={row['test_donbot_recall']:.4f}  "
              f"NERIS={row['neris_recall']:.4f}")

    df = pd.DataFrame(rows)
    print()
    print("=" * 92)
    print(" KHOANG DAO DONG")
    print("=" * 92)
    for col in ("threshold", "test_fpr", "test_donbot_recall", "neris_recall"):
        s = df[col]
        print(f"  {col:<20} min={s.min():.4f}  med={s.median():.4f}  max={s.max():.4f}")

    print()
    print("  Diem van hanh de bao cao: trung vi cua tung chi so, kem khoang min-max.")
    print("  Khong bao cao mot con so duy nhat, vi validation chi co ~200 luong sach.")

    out = ROOT / "outputs" / "metrics" / f"multiseed_fpr{int(args.fpr_budget * 100):02d}.csv"
    df.to_csv(out, index=False, encoding="utf-8-sig")
    print(f"\n[OK] {out}")
    print("     Ten file co ngan sach FPR de lan chay khac khong ghi de.")


if __name__ == "__main__":
    main()

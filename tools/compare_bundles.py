"""So sanh hai bundle (hai ngan sach FPR) tren CUNG mot tap test.

Muc dich: ban chon chay ca hai ngan sach de so. Script nay doc hai bundle va
bao cao canh nhau tren cung tap test cua build_hybrid_dataset, tach rieng phan
CIC / CTU benign / CTU Donbot, va them recall tren Neris (botnet khac nam khac).

Chay:
    python tools/compare_bundles.py
    python tools/compare_bundles.py --a outputs/models/system_traffic_ids_fpr02.joblib ^
                                    --b outputs/models/system_traffic_ids_fpr05.joblib
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.bundle import load_bundle
from ids_core.hybrid_dataset import build_hybrid_dataset
from ids_core.suricata_parser import SuricataFlowAggregator

NERIS_EVE = ROOT / "outputs" / "suricata_logs" / "pcap_ctu13_neris_botnet" / "eve.json"


def load_neris() -> pd.DataFrame:
    agg = SuricataFlowAggregator()
    rows = []
    with open(NERIS_EVE, encoding="utf-8", errors="replace") as f:
        for line in f:
            res = agg.ingest_line(line)
            if res is not None:
                rows.append(res[1])
    df = pd.DataFrame(rows)
    for c in C.FEATURES:
        if c not in df.columns:
            df[c] = "-" if c in C.CATEGORICAL else 0
    return df


def score_bundle(bundle: dict, df: pd.DataFrame) -> np.ndarray:
    model = bundle["model"]
    classes = np.asarray(model.named_steps["clf"].classes_)
    normal_idx = int(np.where(classes == "normal")[0][0])
    return 1.0 - model.predict_proba(df[C.FEATURES])[:, normal_idx]


def report(name: str, bundle: dict, test_df: pd.DataFrame, neris: pd.DataFrame) -> dict:
    thr = float(bundle["threshold"])
    src = test_df["__source"].to_numpy()
    y = test_df["category"].to_numpy()
    score = score_bundle(bundle, test_df)
    alert = score >= thr

    def block(mask):
        normal = y[mask] == "normal"
        attack = ~normal
        return {
            "n": int(mask.sum()),
            "recall": float((alert[mask] & attack).sum()) / max(int(attack.sum()), 1),
            "fpr": float((alert[mask] & normal).sum()) / max(int(normal.sum()), 1),
        }

    b = block(src == "ctu_benign")
    d = block(src == "ctu_donbot")
    c = block(src == "cic")

    n_score = score_bundle(bundle, neris)
    neris_recall = float((n_score >= thr).mean())

    print()
    print("=" * 84)
    print(f" {name}   (nguong {thr:.4f})")
    print("=" * 84)
    print(f"  CIC        : n={c['n']:>6,}  recall={c['recall']:.4f}  FPR={c['fpr']:.4f}")
    print(f"  CTU Donbot : n={d['n']:>6,}  recall={d['recall']:.4f}  FPR={d['fpr']:.4f}")
    print(f"  CTU benign : n={b['n']:>6,}  recall={b['recall']:.4f}  FPR={b['fpr']:.4f}")
    print(f"  NERIS      : n={len(neris):>6,}  recall={neris_recall:.4f}  "
          f"(botnet khac nam khac)")

    return {
        "bundle": name,
        "threshold": thr,
        "cic_recall": c["recall"],
        "cic_fpr": c["fpr"],
        "donbot_recall": d["recall"],
        "benign_fpr": b["fpr"],
        "neris_recall": neris_recall,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--a", default=str(C.MODEL_DIR / "system_traffic_ids_fpr02.joblib"))
    parser.add_argument("--b", default=str(C.MODEL_DIR / "system_traffic_ids_fpr05.joblib"))
    args = parser.parse_args()

    path_a, path_b = Path(args.a), Path(args.b)
    missing = [str(p) for p in (path_a, path_b) if not p.exists()]
    if missing:
        print("Khong tim thay bundle:")
        for m in missing:
            print("  ", m)
        print()
        print("Chay train hai cau hinh truoc:")
        print("  python 1_training/train_hybrid_ids.py --fpr-budget 0.02 --suffix fpr02")
        print("  python 1_training/train_hybrid_ids.py --fpr-budget 0.05 --suffix fpr05")
        return

    print("Dang nap tap test va capture Neris...")
    _, _, test_df = build_hybrid_dataset(verbose=False)
    neris = load_neris()
    print(f"  test={len(test_df):,} | neris={len(neris):,}")

    rows = []
    for name, path in ((f"A: {path_a.stem}", path_a), (f"B: {path_b.stem}", path_b)):
        rows.append(report(name, load_bundle(path), test_df, neris))

    df = pd.DataFrame(rows)
    print()
    print("=" * 84)
    print(" SO SANH")
    print("=" * 84)
    print(df.round(4).to_string(index=False))

    a, b = df.iloc[0], df.iloc[1]
    print()
    print(f"  Chenh lech Neris recall : {b['neris_recall'] - a['neris_recall']:+.4f}")
    print(f"  Chenh lech FPR          : {b['benign_fpr'] - a['benign_fpr']:+.4f}")
    print()
    print("  Doc bang: muc tieu la recall >= 0.70 tren Neris (botnet khac nam khac).")
    print("  FPR la danh doi phai tra, khong phai rang buoc cung: do duoc cho thay")
    print("  70% Neris can khoang 5% FPR tren bo du lieu hien co.")
    print("  Neu khong cau hinh nao dat ca hai, phai chon danh doi va ghi ro trong bao cao.")

    out = ROOT / "outputs" / "metrics" / "bundle_comparison.csv"
    df.to_csv(out, index=False, encoding="utf-8-sig")
    print(f"\n[OK] {out}")


if __name__ == "__main__":
    main()

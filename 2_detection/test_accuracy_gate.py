"""Test case: mo hinh phai bat duoc tan cong tren du lieu MOI.

Hai khoi danh gia, vi muc do "moi" khac nhau:

  A. CTU Donbot held-out: cung capture Donbot, nhung khac host (chia theo nhom
     5-tuple). Day la "moi" o muc do thap: cung mot ho botnet, cung mot mang.
  B. CTU-13 Neris: botnet khac hoan toan, nam khac, capture khac mang. Day moi la
     "du lieu moi" dung nghia. Kho hon nhieu.

Vi sao phai bao cao ca hai:
Neu chi nhin khoi A, mo hinh dat ~98% va trong rat tot, nhung do la cung mot
capture. Khoi B moi cho biet mo hinh co tong quat hoa sang botnet la that su.

Chay:
    python 2_detection/test_accuracy_gate.py
    python 2_detection/test_accuracy_gate.py --max-fpr 0.05
    python -m pytest 2_detection/test_accuracy_gate.py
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

MODEL_PATH = C.MODEL_DIR / "system_traffic_ids.joblib"
NERIS_EVE = ROOT / "outputs" / "suricata_logs" / "pcap_ctu13_neris_botnet" / "eve.json"

DEFAULT_TARGET_RECALL = 0.70
DEFAULT_MAX_FPR = 0.05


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


def score_of(bundle, df):
    model = bundle["model"]
    classes = np.asarray(model.named_steps["clf"].classes_)
    normal_idx = int(np.where(classes == "normal")[0][0])
    return 1.0 - model.predict_proba(df[C.FEATURES])[:, normal_idx]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-recall", type=float, default=DEFAULT_TARGET_RECALL)
    parser.add_argument("--max-fpr", type=float, default=DEFAULT_MAX_FPR)
    # parse_known_args, khong phai parse_args: khi chay bang pytest, sys.argv chua
    # duong dan file test va cac co cua pytest. parse_args se tu choi chung va thoat
    # voi ma 2, lam hong ca pytest lan CI. parse_known_args bo qua phan la.
    args, _unknown = parser.parse_known_args()

    print("=" * 78)
    print(" TEST CASE: BAT DUOC TAN CONG TREN DU LIEU MOI")
    print("=" * 78)
    print(f"Tieu chi: recall >= {args.target_recall:.2f}  va  FPR <= {args.max_fpr:.2f}")

    if not MODEL_PATH.exists():
        print(f"THAT BAI: khong tim thay mo hinh tai {MODEL_PATH}")
        print("Huan luyen truoc: python 1_training/train_hybrid_ids.py")
        return 1

    bundle = load_bundle(MODEL_PATH)
    thr = float(bundle["threshold"])
    print(f"Mo hinh : {MODEL_PATH.name}")
    print(f"Nguong  : {thr:.4f}")

    _, _, test_df = build_hybrid_dataset(verbose=False)
    src = test_df["__source"].to_numpy()
    y = test_df["category"].to_numpy()
    score = score_of(bundle, test_df)
    alert = score >= thr

    def block(mask):
        normal = y[mask] == "normal"
        attack = ~normal
        return (
            int(mask.sum()),
            float((alert[mask] & attack).sum()) / max(int(attack.sum()), 1),
            float((alert[mask] & normal).sum()) / max(int(normal.sum()), 1),
        )

    b_mask = src == "ctu_benign"
    d_mask = src == "ctu_donbot"

    print()
    print("-" * 78)
    print(" A. CTU Donbot held-out (cung capture, khac host)")
    print("-" * 78)
    if d_mask.any() and b_mask.any():
        n_d, rec_d, _ = block(d_mask)
        n_b, _, fpr_b = block(b_mask)
        print(f"   Donbot n={n_d:>6,}  recall = {rec_d:.4f}")
        print(f"   Benign n={n_b:>6,}  FPR    = {fpr_b:.4f}")
        print("   Luu y: cung mot capture Donbot, chi khac host. Day la 'moi' o muc thap.")
    else:
        print("   Thieu du lieu CTU trong tap test.")
        rec_d = fpr_b = float("nan")

    print()
    print("-" * 78)
    print(" B. CTU-13 Neris (botnet khac, nam khac)  <- du lieu moi that su")
    print("-" * 78)
    if NERIS_EVE.exists():
        neris = load_neris()
        n_score = score_of(bundle, neris)
        rec_n = float((n_score >= thr).mean())
        print(f"   Neris  n={len(neris):>6,}  recall = {rec_n:.4f}")
    else:
        print("   Khong tim thay capture Neris.")
        rec_n = float("nan")

    print()
    print("-" * 78)
    ok_a = (rec_d >= args.target_recall) and (fpr_b <= args.max_fpr)
    ok_b = rec_n >= args.target_recall
    print(f"   Khoi A (cung capture) : {'DAT' if ok_a else 'CHUA DAT'}")
    print(f"   Khoi B (Neris)        : {'DAT' if ok_b else 'CHUA DAT'}")
    print()
    print("   Quyet dinh dua tren khoi B, vi do moi la du lieu moi dung nghia.")
    print("   Khoi A chi de tham khao; no khong chung minh tong quat hoa.")
    print("-" * 78)

    passed = ok_b
    if passed:
        print(f"KET QUA: DAT — Neris recall {rec_n:.4f} >= {args.target_recall:.2f}")
    else:
        print(f"KET QUA: CHUA DAT — Neris recall {rec_n:.4f} < {args.target_recall:.2f}")
        print()
        print("Nguyen nhan da do duoc: tren bo du lieu hien co, de dat 70% Neris recall")
        print("can ngung bao nham cao hon 2%. Xem tools/multiseed_operating_point.py:")
        print("  ngan sach FPR 2% -> Neris recall trung vi 28,5% (cao nhat 62,3%)")
        print("  ngan sach FPR 5% -> Neris recall trung vi 66,6% (cao nhat 70,8%)")
        print("Muon kiem tra voi ngan sach rong hon: --max-fpr 0.10")
    return 0 if passed else 1


def test_new_data_recall() -> None:
    """Ban dung cho pytest."""
    assert main() == 0, "Chua dat recall tren du lieu moi"


if __name__ == "__main__":
    sys.exit(main())

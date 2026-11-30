"""Classify Raw Network Logs directly with Machine Learning IDS.

Accepts RAW logs (such as Suricata eve.json, Zeek-style telemetry, or streaming lines),
extracts flow features on the fly, and runs ML inference to output alerts.

Usage:
  python classify_raw_log.py "eve.json"
  python classify_raw_log.py "eve.json" --threshold 0.5
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent
if ROOT.name in ("1_training", "2_detection", "3_monitoring", "tools"):
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.bundle import load_bundle
from ids_core.suricata_parser import SuricataFlowAggregator


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    DIM = "\033[2m"


def classify_raw_log_file(log_path: str, threshold: float = None, limit: int = None):
    path = Path(log_path)
    if not path.is_absolute():
        path = ROOT / path

    if not path.exists():
        print(f"{Color.RED}Lỗi: File log thô '{log_path}' không tồn tại!{Color.RESET}")
        return

    print(f"{Color.CYAN}{'=' * 95}{Color.RESET}")
    print(f"{Color.BOLD}  CHƯƠNG TRÌNH PHÂN LOẠI NHẬT KÝ THÔ (RAW LOGS) BẰNG MACHINE LEARNING IDS{Color.RESET}")
    print(f"{Color.DIM}  Đọc từng dòng log thô -> Bóc tách đặc trưng thời gian thực -> AI phân loại{Color.RESET}")
    print(f"{Color.CYAN}{'=' * 95}{Color.RESET}")

    # Load Model Bundle (load_bundle resolves the default path and validates versions)
    model_path = C.MODEL_DIR / "system_traffic_ids.joblib"
    if not model_path.exists():
        print(f"{Color.RED}Lỗi: không tìm thấy mô hình tại {model_path}. "
              f"Chạy trước: python 1_training/train_hybrid_ids.py{Color.RESET}")
        return

    print(f"[*] Nạp mô hình AI từ: {model_path.name} ...", end=" ", flush=True)
    bundle = load_bundle(model_path)
    model = bundle["model"]
    chosen_thr = threshold if threshold is not None else bundle.get("threshold", 0.5)
    classes = bundle.get("classes", ["normal", "DoS", "Probe", "R2L", "U2R"])
    num_features = bundle.get("numeric_features", [])
    cat_features = bundle.get("categorical_features", [])
    print(f"{Color.GREEN}Xong!{Color.RESET} (Ngưỡng cảnh báo: {chosen_thr:.4f})")

    aggregator = SuricataFlowAggregator()
    # Column order of predict_proba follows the CLASSIFIER's classes_ (alphabetical),
    # not bundle["classes"], so the normal column must be looked up there.
    model_classes = list(model.named_steps["clf"].classes_)
    normal_idx = model_classes.index("normal") if "normal" in model_classes else 0

    header = (
        f"{Color.BOLD}{'THỜI GIAN':<10} {'NGUỒN -> ĐÍCH':<32} {'GIAO THỨC':<12} "
        f"{'KẾT LUẬN AI':<18} {'ĐIỂM NGUY CƠ':<14} {'GHI CHÚ / HÀNH VI'}{Color.RESET}"
    )
    print(f"\n{header}")
    print(f"{Color.DIM}{'-' * 95}{Color.RESET}")

    total_lines = 0
    total_flows = 0
    total_alerts = 0
    alert_by_cat = {}
    t0 = time.perf_counter()

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue
            total_lines += 1

            parsed = aggregator.ingest_line(line_str)
            if parsed is None:
                continue

            rec, features = parsed
            total_flows += 1

            # Prepare feature vector for ML
            feat_row = pd.DataFrame([features])
            for col in num_features:
                if col not in feat_row.columns:
                    feat_row[col] = 0.0
                else:
                    feat_row[col] = pd.to_numeric(feat_row[col], errors="coerce").fillna(0.0)

            for col in cat_features:
                if col not in feat_row.columns:
                    feat_row[col] = "-"
                else:
                    feat_row[col] = feat_row[col].astype(str).fillna("-")

            # Inference
            proba = model.predict_proba(feat_row)[0]
            pred_cat = model.predict(feat_row)[0]
            attack_score = float(1.0 - proba[normal_idx])

            is_alert = attack_score >= chosen_thr
            if is_alert:
                total_alerts += 1
                alert_by_cat[pred_cat] = alert_by_cat.get(pred_cat, 0) + 1

            # Format line
            ts = datetime.fromtimestamp(rec.timestamp).strftime("%H:%M:%S")
            src_dst = f"{rec.src_ip}:{rec.src_port} -> {rec.dest_ip}:{rec.dest_port}"
            if len(src_dst) > 31:
                src_dst = src_dst[:28] + "..."

            proto_srv = f"{rec.proto.upper()}/{rec.service}"

            if is_alert:
                cat_tag = f"{Color.BOLD}{Color.RED}[!] {pred_cat}{Color.RESET}"
                score_tag = f"{Color.RED}{attack_score:.2%}{Color.RESET}"
                note = f"{Color.YELLOW}Lưu lượng bất thường (Byte: {rec.src_bytes:,} / Dur: {rec.duration:.2f}s){Color.RESET}"
            else:
                cat_tag = f"{Color.GREEN}[v] {pred_cat}{Color.RESET}"
                score_tag = f"{Color.DIM}{attack_score:.2%}{Color.RESET}"
                note = f"{Color.DIM}Lưu lượng sạch bình thường{Color.RESET}"

            print(f"{ts:<10} {src_dst:<32} {proto_srv:<12} {cat_tag:<27} {score_tag:<22} {note}")

            if limit and total_flows >= limit:
                break

    elapsed = time.perf_counter() - t0
    print(f"{Color.DIM}{'-' * 95}{Color.RESET}")
    print(f"\n{Color.BOLD}TỔNG KẾT PHÂN LOẠI NHẬT KÝ THÔ:{Color.RESET}")
    print(f"  * Tổng số dòng log đã đọc : {total_lines:,} dòng")
    print(f"  * Tổng số luồng kết nối  : {total_flows:,} flows")
    print(f"  * Thời gian phân tích     : {elapsed:.2f} giây ({total_flows / max(elapsed, 1e-5):,.0f} flows/s)")
    print(f"  * Số cảnh báo phát hiện   : {Color.RED}{total_alerts:,}{Color.RESET} ({total_alerts / max(total_flows, 1):.2%})")
    if alert_by_cat:
        print("  * Phân bố tấn công:")
        for cat, count in alert_by_cat.items():
            print(f"      - {cat:<10}: {count:,} vụ")
    print(f"{Color.CYAN}{'=' * 95}{Color.RESET}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Classify RAW Network Logs with ML IDS")
    parser.add_argument("log_file", help="Path to raw log file (e.g. eve.json)")
    parser.add_argument("--threshold", type=float, default=None, help="Alert score threshold")
    parser.add_argument("--limit", type=int, default=None, help="Max flows to classify")
    args = parser.parse_args()
    classify_raw_log_file(args.log_file, threshold=args.threshold, limit=args.limit)

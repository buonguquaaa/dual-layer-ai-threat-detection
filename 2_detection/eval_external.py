"""External Cross-Dataset Validator — Đánh giá năng lực tổng quát hóa của mô hình Hybrid IDS.

Quy trình chuẩn mực khoa học:
  1. Input: PCAP độc lập, eve.json thô, hoặc CSV flow đã trích xuất.
  2. Bóc tách 41 đặc trưng: Dùng đúng SuricataFlowAggregator (đồng bộ 100% với pipeline lúc train).
  3. Dự đoán: Nạp mô hình trained pipeline (system_traffic_ids.joblib) để phân loại 5 lớp:
     ['normal', 'DoS', 'Probe', 'R2L', 'U2R'].
  4. Đối chiếu Ground Truth:
     - Cách A (Khớp 5-Tuple & Timestamp): Nếu cung cấp file nhãn chính thức (--ground-truth file.binetflow/csv).
     - Cách B (Bộ kiểm thử đơn mục tiêu): Nếu cung cấp nhãn xác thực của toàn bộ capture (--label benign/dos/r2l...).
  5. Tính toán bộ Metrics chuẩn: Multi-class 5x5 Confusion Matrix, Macro/Weighted F1, Recall/Precision từng họ, False Alarm Rate.

Cách dùng:
    # 1. Chạy trên 1 file PCAP với nhãn xác thực (VD: capture sạch 100% của ĐH Séc):
    python 2_detection/eval_external.py samples_pcap/ctu13_new/normal-20110817.pcap --label normal

    # 2. Chạy trên PCAP có file Ground Truth chính thức (.binetflow hoặc .csv) so khớp 5-Tuple:
    python 2_detection/eval_external.py capture.pcap --ground-truth capture.binetflow

    # 3. Chạy trên file eve.json đã phân tích sẵn:
    python 2_detection/eval_external.py outputs/suricata_logs/pcap_<tên_pcap>/eve.json --label normal
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import warnings
from datetime import datetime
from pathlib import Path

warnings.filterwarnings("ignore")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, f1_score, precision_score,
                             recall_score)

from ids_core import config as C
from ids_core.bundle import batch_drift, load_bundle, score_records
from ids_core.suricata_engine import SuricataEngine
from ids_core.suricata_parser import SuricataFlowAggregator

CLASSES_5 = ["normal", "DoS", "Probe", "R2L", "U2R"]

# Ánh xạ phân loại học thuật chuẩn (Taxonomy Mapping) từ các nhãn dataset quốc tế sang 5 lớp
LABEL_TO_5CLASS = {
    # Normal / Benign
    "normal": "normal",
    "benign": "normal",
    "background": "normal",
    "clean": "normal",
    # DoS / DDoS
    "dos": "DoS",
    "ddos": "DoS",
    "slowloris": "DoS",
    "hulk": "DoS",
    "goldeneye": "DoS",
    "heartbleed": "DoS",
    "neptune": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "udpstorm": "DoS",
    "apache2": "DoS",
    "mailbomb": "DoS",
    "processtable": "DoS",
    # Probe / Reconnaissance
    "probe": "Probe",
    "scan": "Probe",
    "portscan": "Probe",
    "ipsweep": "Probe",
    "nmap": "Probe",
    "satan": "Probe",
    "saint": "Probe",
    "mscan": "Probe",
    "reconnaissance": "Probe",
    # R2L (Remote to Local / Botnet / Brute-force / Spam)
    "r2l": "R2L",
    "botnet": "R2L",
    "spam": "R2L",
    "c2": "R2L",
    "patator": "R2L",
    "ftp_patator": "R2L",
    "ssh_patator": "R2L",
    "guess_passwd": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "snmpguess": "R2L",
    "snmpgetattack": "R2L",
    "httptunnel": "R2L",
    "backdoor": "R2L",
    "generic": "R2L",
    "worms": "R2L",
    # U2R (User to Root / Exploits / Web Attacks)
    "u2r": "U2R",
    "exploit": "U2R",
    "exploits": "U2R",
    "sql_injection": "U2R",
    "sqli": "U2R",
    "xss": "U2R",
    "infiltration": "U2R",
    "buffer_overflow": "U2R",
    "rootkit": "U2R",
    "shellcode": "U2R",
    "fuzzers": "U2R",
}


class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    DIM     = "\033[2m"


def _fmt(s: str, color: str) -> str:
    return f"{color}{Color.BOLD}{s}{Color.RESET}"


def make_5tuple_key(src_ip: str, dst_ip: str, src_port: int | str, dst_port: int | str, proto: str) -> tuple:
    """Tạo khóa 5-Tuple 2 chiều (Bidirectional) chuẩn để so khớp flow."""
    p_src = int(src_port) if str(src_port).isdigit() else 0
    p_dst = int(dst_port) if str(dst_port).isdigit() else 0
    ep1 = (str(src_ip).strip(), p_src)
    ep2 = (str(dst_ip).strip(), p_dst)
    endpoints = sorted([ep1, ep2])
    return (endpoints[0][0], endpoints[0][1], endpoints[1][0], endpoints[1][1], str(proto).strip().lower())


def parse_ground_truth_file(gt_path: Path) -> dict:
    """Đọc file Ground Truth chính thức (.binetflow hoặc .csv) và tạo bảng tra cứu 5-Tuple."""
    print(f"[*] Đang nạp và lập chỉ mục 5-Tuple từ file Ground Truth: {gt_path.name}...")
    gt_map = {}
    total_lines = 0

    with open(gt_path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = None
        for row in reader:
            if not row or not any(row):
                continue
            if header is None:
                header = [h.strip().lower() for h in row]
                continue

            total_lines += 1
            row_dict = {header[i]: row[i].strip() for i in range(min(len(header), len(row)))}

            # Hỗ trợ định dạng binetflow của Argus/CTU-13
            # (StartTime, Dur, Proto, SrcAddr, Sport, Dir, DstAddr, Dport, State, ..., Label)
            src_ip = row_dict.get("srcaddr") or row_dict.get("src_ip") or row_dict.get("saddr") or ""
            dst_ip = row_dict.get("dstaddr") or row_dict.get("dest_ip") or row_dict.get("daddr") or ""
            src_port = row_dict.get("sport") or row_dict.get("src_port") or 0
            dst_port = row_dict.get("dport") or row_dict.get("dest_port") or 0
            proto = row_dict.get("proto") or row_dict.get("protocol") or "tcp"
            raw_label = row_dict.get("label") or row_dict.get("attack_cat") or ""

            if not src_ip or not dst_ip or not raw_label:
                continue

            key = make_5tuple_key(src_ip, dst_ip, src_port, dst_port, proto)
            clean_label = raw_label.replace("flow=", "").strip().lower()

            # Lưu nhãn vào bảng băm 5-Tuple
            gt_map[key] = clean_label

    print(f"    -> Lập chỉ mục thành công: {len(gt_map):,} khóa 5-Tuple từ {total_lines:,} dòng dữ liệu.")
    return gt_map


def map_raw_label_to_5class(raw_label: str) -> str:
    """Ánh xạ nhãn thô từ Ground Truth sang 1 trong 5 lớp chuẩn của mô hình."""
    lbl = raw_label.strip().rstrip(".").lower()
    if not lbl or lbl == "normal" or "background" in lbl or "benign" in lbl:
        return "normal"

    # Kiểm tra trực tiếp trong từ điển
    if lbl in LABEL_TO_5CLASS:
        return LABEL_TO_5CLASS[lbl]

    # Kiểm tra theo từ khóa thành phần
    for k, v in LABEL_TO_5CLASS.items():
        if k in lbl:
            return v

    return "R2L" if "botnet" in lbl or "spam" in lbl else "DoS"


def ingest_eve(eve_path: Path) -> tuple[list, list]:
    """Parse eve.json bằng đúng SuricataFlowAggregator để tái tạo 41 feature đồng nhất lúc train."""
    aggregator = SuricataFlowAggregator()
    records, feature_rows = [], []
    size = eve_path.stat().st_size
    bar_len = 20

    print(f"\n  → Đang bóc tách 41 đặc trưng bằng SuricataFlowAggregator từ: {eve_path.name} ({size / 1e6:.1f} MB)")
    t0 = time.time()
    curr = 0
    last_ui = 0.0

    with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f, 1):
            curr += len(line)
            if '"event_type":"flow"' in line or '"event_type":"netflow"' in line:
                res = aggregator.ingest_line(line)
                if res:
                    rec, feat = res
                    records.append(rec)
                    feature_rows.append(feat)
            if i % 15000 == 0:
                now = time.time()
                if now - last_ui >= 0.4:
                    last_ui = now
                    pct = min(99.9, curr / max(size, 1) * 100)
                    speed = curr / max(now - t0, 0.001)
                    eta = (size - curr) / max(speed, 1)
                    filled = int(pct / 100 * bar_len)
                    bar = "█" * filled + "░" * (bar_len - filled)
                    SuricataEngine.safe_write(
                        f"\r  [{bar}] {pct:5.1f}% | "
                        f"Flows: {len(records):,} | "
                        f"ETA: {eta:.0f}s   "
                    )

    elapsed = time.time() - t0
    SuricataEngine.safe_write(
        f"\r  [{'█' * bar_len}] 100.0% | "
        f"Flows: {len(records):,} | Xong ({elapsed:.1f}s)        \n"
    )
    return records, feature_rows


def evaluate_dataset(
    dataset_name: str,
    records: list,
    feature_rows: list,
    bundle: dict,
    label_type: str = "benign",
    gt_map: dict | None = None,
    threshold: float | None = None,
):
    if not records:
        print(f"  {Color.RED}Không tìm thấy flow nào trong {dataset_name}!{Color.RESET}")
        return None

    total_flows = len(records)
    print(f"  → Chấm điểm mô hình trên {total_flows:,} luồng mạng...")

    df_feat = pd.DataFrame(feature_rows)
    thr = threshold if threshold is not None else bundle.get("threshold", 0.0733)

    t_eval = time.time()
    scores = score_records(bundle, df_feat, threshold=thr)
    eval_time = time.time() - t_eval
    speed = total_flows / max(eval_time, 0.001)

    y_pred_5class = scores["category"].to_numpy()
    y_pred_binary = np.where(scores["alert"], "Attack", "Normal")

    # Xây dựng Ground Truth thực tế
    y_true_5class = []
    matched_by_5tuple = 0

    if gt_map:
        for rec in records:
            key = make_5tuple_key(rec.src_ip, rec.dest_ip, rec.src_port, rec.dest_port, rec.proto)
            if key in gt_map:
                matched_by_5tuple += 1
                raw_lbl = gt_map[key]
                y_true_5class.append(map_raw_label_to_5class(raw_lbl))
            else:
                y_true_5class.append("UNKNOWN")
        gt_source_desc = f"Khớp 5-Tuple chính thức ({matched_by_5tuple:,}/{total_flows:,} luồng khớp)"
    else:
        # Nhãn xác thực cấp độ capture (Pure Benchmark Capture)
        default_class = map_raw_label_to_5class(label_type)
        y_true_5class = [default_class] * total_flows
        gt_source_desc = f"Nhãn xác thực toàn bộ file: {default_class.upper()} (100% mẫu cùng loại)"

    y_true_5class = np.array(y_true_5class)
    valid_mask = y_true_5class != "UNKNOWN"
    eval_count = int(valid_mask.sum())

    if eval_count == 0:
        print(f"{Color.RED}Lỗi: Không có luồng nào khớp với Ground Truth!{Color.RESET}")
        return None

    yt_5 = y_true_5class[valid_mask]
    yp_5 = y_pred_5class[valid_mask]

    yt_bin = np.where(yt_5 == "normal", "Normal", "Attack")
    yp_bin = y_pred_binary[valid_mask]

    # Metrics 5-Class
    present_classes = sorted(list(set(yt_5) | set(yp_5)))
    acc_5 = accuracy_score(yt_5, yp_5) * 100.0
    macro_f1 = f1_score(yt_5, yp_5, labels=CLASSES_5, average="macro", zero_division=0) * 100.0
    weighted_f1 = f1_score(yt_5, yp_5, labels=CLASSES_5, average="weighted", zero_division=0) * 100.0

    # Binary Metrics
    acc_bin = accuracy_score(yt_bin, yp_bin) * 100.0
    rec_bin = recall_score(yt_bin, yp_bin, pos_label="Attack", zero_division=0) * 100.0
    prec_bin = precision_score(yt_bin, yp_bin, pos_label="Attack", zero_division=0) * 100.0
    f1_bin = f1_score(yt_bin, yp_bin, pos_label="Attack", zero_division=0) * 100.0

    cm_bin = confusion_matrix(yt_bin, yp_bin, labels=["Normal", "Attack"])
    tn, fp, fn, tp = cm_bin.ravel() if cm_bin.size == 4 else (0, 0, 0, 0)
    fpr = (fp / max(tn + fp, 1)) * 100.0

    print(f"\n{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"{Color.BOLD}{Color.WHITE}  BÁO CÁO ĐÁNH GIÁ CHÉO DATASET: {dataset_name.upper()}{Color.RESET}")
    print(f"{Color.DIM}  Ground Truth: {gt_source_desc} | Luồng đánh giá: {eval_count:,} | Tốc độ: {speed:,.0f} luồng/s{Color.RESET}")
    print(f"{Color.CYAN}{'=' * 85}{Color.RESET}")

    print(f"\n{Color.BOLD}1. HIỆU NĂNG PHÂN LOẠI ĐA LỚP 5-CLASS:{Color.RESET}")
    print(f"  🏆 Độ chính xác đa lớp (Accuracy) : {Color.GREEN if acc_5 >= 70 else Color.YELLOW}{acc_5:.2f}%{Color.RESET}")
    print(f"  🎯 Weighted F1-Score              : {weighted_f1:.2f}% (Macro F1: {macro_f1:.2f}%)")
    print(f"  Các lớp xuất hiện trong đề thi    : {', '.join(present_classes)}")

    print(f"\n  Chi tiết từng họ tấn công trong đề thi:")
    print(f"  {'Lớp':<10} {'Số lượng':<12} {'Precision':<15} {'Recall (Bắt trúng)':<22} {'F1-Score'}")
    print("  " + "-" * 70)
    report_dict = classification_report(yt_5, yp_5, labels=CLASSES_5, output_dict=True, zero_division=0)
    for c in CLASSES_5:
        if c in set(yt_5):
            m = report_dict.get(c, {})
            sup = int(m.get("support", 0))
            rc = m.get("recall", 0) * 100.0
            pr = m.get("precision", 0) * 100.0
            f = m.get("f1-score", 0) * 100.0
            color_c = Color.GREEN if rc >= 70 else (Color.YELLOW if rc >= 40 else Color.RED)
            print(f"  {c:<10} {sup:<12,} {pr:6.2f}%{'':<8} {color_c}{rc:6.2f}%{Color.RESET}{'':<14} {f:6.2f}%")

    print(f"\n  Ma trận nhầm lẫn 5x5:")
    cm_5 = confusion_matrix(yt_5, yp_5, labels=CLASSES_5)
    cm_df = pd.DataFrame(cm_5, index=[f"Thực_{c}" for c in CLASSES_5], columns=[f"Đoán_{c}" for c in CLASSES_5])
    print("  " + cm_df.to_string().replace("\n", "\n  "))

    print(f"\n{Color.BOLD}2. HIỆU NĂNG PHÁT HIỆN BẤT THƯỜNG (ANOMALY DETECTION):{Color.RESET}")
    print(f"  * Độ chính xác phát hiện bất thường : {acc_bin:.2f}%")
    print(f"  * Tỷ lệ tóm bắt tấn công (Recall)   : {rec_bin:.2f}% ({tp:,}/{tp+fn:,} luồng)")
    print(f"  * Tỷ lệ báo động oan (FPR)          : {fpr:.2f}% (Báo nhầm {fp:,}/{tn+fp:,} luồng sạch)")

    # Drift check
    print(f"\n{Color.BOLD}3. KIỂM SOÁT ĐỘ LỆCH DỮ LIỆU (CONCEPT DRIFT / PSI):{Color.RESET}")
    try:
        sc_arr = scores["score"].to_numpy()
        drift = batch_drift(bundle, df_feat, sc_arr)
        sp = drift["score_psi"]
        wf = drift["worst_feature"]
        wp = drift["worst_feature_psi"]
        psi_status = "ỔN ĐỊNH ✅" if sp < 0.10 else ("LỆCH VỪA PHẢI ⚠️" if sp < 0.25 else "LỆCH MẠNH 🚨")
        print(f"  * Score PSI      : {sp:.4f} — {psi_status}")
        print(f"  * Đặc trưng lệch : {wf} (PSI={wp:.4f})")
    except Exception as e:
        print(f"  (Chưa kích hoạt tính PSI: {e})")

    print(f"{Color.CYAN}{'=' * 85}{Color.RESET}\n")
    return {
        "dataset": dataset_name,
        "flows": eval_count,
        "acc_5class": round(acc_5, 2),
        "recall_attack": round(rec_bin, 2),
        "fpr": round(fpr, 2),
        "speed": round(speed),
    }


def main():
    parser = argparse.ArgumentParser(description="External Cross-Dataset Validator chuẩn cho Hybrid IDS")
    parser.add_argument("input", help="Đường dẫn file .pcap, thư mục PCAP, hoặc eve.json")
    parser.add_argument("--ground-truth", default=None, help="Đường dẫn file Ground Truth chính thức (.binetflow hoặc .csv)")
    parser.add_argument("--label", default="normal",
                        choices=["normal", "benign", "dos", "probe", "r2l", "u2r", "botnet", "attack"],
                        help="Nhãn xác thực của capture đơn mục tiêu (mặc định: normal)")
    parser.add_argument("--model", default=None, help="Đường dẫn file mô hình .joblib")
    parser.add_argument("--threshold", type=float, default=None,
                        help="Ngưỡng quyết định (mặc định lấy theo bundle)")
    args = parser.parse_args()

    # 1. Load model bundle
    bundle_path = Path(args.model) if args.model else ROOT / "outputs" / "models" / "system_traffic_ids.joblib"
    print(f"\n{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"{Color.BOLD}{Color.WHITE}  HỆ THỐNG KIỂM THỬ CHÉO NGOẠI MẠNG (CROSS-DATASET EVALUATION){Color.RESET}")
    print(f"{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"[*] Nạp mô hình AI: {bundle_path.name}")
    bundle = load_bundle(bundle_path)
    print(f"    - Nguồn huấn luyện: {bundle.get('source', 'PCAP')}")
    print(f"    - Các lớp hỗ trợ  : {bundle.get('classes', [])}")
    print(f"    - Ngưỡng hiệu chuẩn: {bundle.get('threshold', 0.0733):.4f}")

    # 2. Parse Ground Truth file nếu có
    gt_map = None
    if args.ground_truth:
        gt_file = Path(args.ground_truth)
        if not gt_file.exists():
            print(f"{Color.RED}Lỗi: Không tìm thấy file Ground Truth tại {gt_file}!{Color.RESET}")
            sys.exit(1)
        gt_map = parse_ground_truth_file(gt_file)

    # 3. Xử lý Input
    inp_path = Path(args.input)
    if not inp_path.exists():
        print(f"{Color.RED}Lỗi: Không tìm thấy đường dẫn {inp_path}!{Color.RESET}")
        sys.exit(1)

    if inp_path.is_file() and inp_path.suffix.lower() == ".json":
        records, feat_rows = ingest_eve(inp_path)
        evaluate_dataset(inp_path.stem, records, feat_rows, bundle, args.label, gt_map, threshold=args.threshold)

    elif inp_path.is_file() and inp_path.suffix.lower() == ".pcap":
        print(f"\n[*] Giải mã gói tin qua Suricata (WSL): {inp_path.name}...")
        engine = SuricataEngine()
        eve_path = engine.analyze_pcap(inp_path)
        records, feat_rows = ingest_eve(eve_path)
        evaluate_dataset(inp_path.stem, records, feat_rows, bundle, args.label, gt_map, threshold=args.threshold)

    elif inp_path.is_dir():
        pcaps = sorted(inp_path.glob("*.pcap"))
        if not pcaps:
            print(f"{Color.RED}Không tìm thấy file .pcap nào trong {inp_path}!{Color.RESET}")
            sys.exit(1)
        print(f"\n[*] Xử lý hàng loạt {len(pcaps)} file PCAP trong thư mục...")
        engine = SuricataEngine()
        summaries = []
        for p in pcaps:
            print(f"\n[*] Giải mã: {p.name}...")
            eve_path = engine.analyze_pcap(p)
            records, feat_rows = ingest_eve(eve_path)
            res = evaluate_dataset(p.stem, records, feat_rows, bundle, args.label, gt_map, threshold=args.threshold)
            if res:
                summaries.append(res)
        if summaries:
            print(f"\n{Color.BOLD}BẢNG TỔNG KẾT TẤT CẢ FILE PCAP ĐÃ ĐÁNH GIÁ:{Color.RESET}")
            print(pd.DataFrame(summaries).to_string(index=False))


if __name__ == "__main__":
    main()

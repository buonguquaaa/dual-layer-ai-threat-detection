"""Đánh giá mô hình Hybrid IDS trên tập dữ liệu ngoại mạng CTU-13 theo tiêu chuẩn khoa học nghiêm ngặt.

Bảo đảm 5 tiêu chí thẩm định:
  1. Khắc phục hoàn toàn lỗi lệch độ dài mảng khi ghi CSV (bản ghi không khớp gán nhãn UNMATCHED).
  2. Xác minh độc lập bằng mã băm mã hóa SHA256 khi dùng --certified-capture (từ chối tự khai báo cảm tính).
  3. Khắc phục ghép nhầm: Ghép luồng 1-kèm-1 duy nhất (1-to-1 matching, đánh dấu bản ghi đã dùng),
     tính đúng chiều luồng (Directionality), phát hiện và báo riêng các luồng mơ hồ (Ambiguous collision).
  4. Ánh xạ nhãn chuẩn hóa theo đặc tả chính thức CTU-13 (From-Botnet, From-Normal, loại bỏ Background chưa kiểm định).
  5. Xuất đầy đủ Ma trận nhầm lẫn 5 lớp (5-Class: normal, DoS, Probe, R2L, U2R), Macro/Weighted F1,
     báo cáo lớp thiếu, kết hợp song song với đánh giá nhị phân.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import warnings
from collections import defaultdict
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from ids_core import config as C
from ids_core.bundle import load_bundle, score_records
from ids_core.suricata_engine import SuricataEngine
from ids_core.suricata_parser import SuricataFlowAggregator

CLASSES_5 = ["normal", "DoS", "Probe", "R2L", "U2R"]

# Danh mục các Capture đơn lớp chuẩn quốc tế đã được thẩm định độc lập kèm mã băm SHA256
CERTIFIED_BENCHMARK_REGISTRY = {
    # CTU-13 Scenario 50 (Benign traffic, CTU Prague)
    "476c2d768494b7cf73cd795a4e5fa99755fae61d38ea7ad2a7e884893167ee35": {
        "dataset_name": "CTU-13 Scenario 50 (Benign/Normal)",
        "source": "Czech Technical University in Prague (Garcia et al., 2014)",
        "verified_class_5": "normal",
        "verified_class_bin": "Normal",
        "description": "Capture độc lập 100% lưu lượng mạng sạch của người dùng trường đại học châu Âu.",
    },
    # CTU-13 Scenario 47 (Donbot Botnet, CTU Prague)
    "28b49ca3e483a37c445474451b0cbe71cfa5a366cab67371031782b7a628d580": {
        "dataset_name": "CTU-13 Scenario 47 (Donbot Botnet)",
        "source": "Czech Technical University in Prague",
        "verified_class_5": "R2L",
        "verified_class_bin": "Attack",
        "description": "Capture 100% lưu lượng botnet Donbot thực hiện spam HTTP/P2P.",
    },
    # CTU-13 Scenario 1 (Neris Botnet, CTU Prague)
    "189b38247b614ae51feee0e75b360552eecdee0b68843b88c7d9ed88d7be7631": {
        "dataset_name": "CTU-13 Scenario 1 (Neris Botnet)",
        "source": "Czech Technical University in Prague",
        "verified_class_5": "R2L",
        "verified_class_bin": "Attack",
        "description": "Capture lưu lượng botnet Neris.",
    },
}


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    DIM = "\033[2m"


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _clean_ip(value: Any) -> str:
    return str(value).strip().strip('"').strip("[]")


def _clean_port(value: Any) -> int | None:
    try:
        return int(float(str(value).strip().strip('"')))
    except (TypeError, ValueError):
        return None


def _make_directed_key(proto: Any, src_ip: Any, src_port: Any, dst_ip: Any, dst_port: Any):
    sp, dp = _clean_port(src_port), _clean_port(dst_port)
    if sp is None or dp is None:
        return None
    return (str(proto).strip().lower(), _clean_ip(src_ip), sp, _clean_ip(dst_ip), dp)


def _make_bidirectional_key(proto: Any, src_ip: Any, src_port: Any, dst_ip: Any, dst_port: Any):
    sp, dp = _clean_port(src_port), _clean_port(dst_port)
    if sp is None or dp is None:
        return None
    left = (_clean_ip(src_ip), sp)
    right = (_clean_ip(dst_ip), dp)
    endpoints = tuple(sorted((left, right)))
    return (str(proto).strip().lower(), endpoints[0][0], endpoints[0][1], endpoints[1][0], endpoints[1][1])


def parse_ctu13_official_label(raw_label: str) -> tuple[str | None, str | None, str]:
    """Phân loại nhãn theo đặc tả chính thức của CTU-13 Stratosphere Project (Garcia et al.).

    Returns:
        (class_5, class_bin, status_note)
        class_5: "normal", "DoS", "Probe", "R2L", "U2R", hoặc None
        class_bin: "Normal", "Attack", hoặc None
        status_note: Ghi chú phân loại
    """
    clean_lbl = str(raw_label).strip().strip('"')
    lbl_lower = clean_lbl.lower()

    if not clean_lbl or lbl_lower in ("nan", "none", "-", "unknown", "unlabeled"):
        return None, None, "UNLABELED"

    # 1. CTU-13 Normal flows (From-Normal, To-Normal)
    if "from-normal" in lbl_lower or "to-normal" in lbl_lower:
        return "normal", "Normal", "OFFICIAL_NORMAL"

    # 2. CTU-13 Botnet flows (From-Botnet, To-Botnet)
    if "from-botnet" in lbl_lower or "to-botnet" in lbl_lower:
        # Ánh xạ chi tiết hành vi botnet sang 5 lớp theo CISDA taxonomy
        if any(tok in lbl_lower for tok in ("portscan", "scanning", "sweep")):
            return "Probe", "Attack", "BOTNET_PROBE"
        elif any(tok in lbl_lower for tok in ("syn-flood", "udp-flood", "dos", "flood")):
            return "DoS", "Attack", "BOTNET_DOS"
        elif any(tok in lbl_lower for tok in ("spam", "c&c", "irc", "c2", "attempt", "custom-encryption")):
            return "R2L", "Attack", "BOTNET_R2L"
        else:
            return "R2L", "Attack", "BOTNET_GENERIC_R2L"

    # 3. CTU-13 Background traffic:
    # Theo các bài báo khoa học của tác giả CTU-13 (Garcia et al., 2014),
    # Background là lưu lượng mạng chưa gán nhãn của trường đại học, KHÔNG PHẢI lưu lượng sạch được kiểm định.
    if "background" in lbl_lower:
        return None, None, "BACKGROUND_EXCLUDED"

    return None, None, f"UNMAPPED_{clean_lbl}"


def load_ctu_ground_truth(path: Path) -> tuple[dict, int, dict, int]:
    """Nạp file CTU .binetflow hoặc CSV và lập chỉ mục luồng kèm ID bản ghi để ghép 1-kèm-1."""
    if not path.exists():
        raise FileNotFoundError(f"Không tìm thấy file Ground Truth: {path}")

    try:
        df = pd.read_csv(path, sep=None, engine="python", encoding="utf-8-sig")
    except Exception as exc:
        raise ValueError(f"Không đọc được file Ground Truth {path}: {exc}") from exc

    df.columns = [str(c).strip().strip('"') for c in df.columns]
    lower_map = {c.lower(): c for c in df.columns}

    def col(*names: str) -> str:
        for name in names:
            if name.lower() in lower_map:
                return lower_map[name.lower()]
        raise ValueError(
            f"Thiếu cột bắt buộc trong Ground Truth. Cần một trong {names}; "
            f"các cột hiện có: {list(df.columns)}"
        )

    time_col = col("StartTime", "timestamp", "start_time", "stime")
    src_ip_col = col("SrcAddr", "src_ip", "src")
    src_port_col = col("Sport", "src_port", "sport")
    dst_ip_col = col("DstAddr", "dest_ip", "dst_ip", "dst")
    dst_port_col = col("Dport", "dest_port", "dst_port", "dport")
    proto_col = col("Proto", "proto", "protocol")
    label_col = col("Label", "label", "class", "ground_truth")

    df["_ts"] = pd.to_datetime(df[time_col], errors="coerce", utc=True)

    index: dict[tuple, list[dict]] = defaultdict(list)
    usable_rows = 0
    excluded_bg_rows = 0
    unmapped_raw_labels = defaultdict(int)

    for gt_id, row in enumerate(df.itertuples(index=False, name=None)):
        values = dict(zip(df.columns, row))
        raw_lbl = values.get(label_col)
        ts = values.get("_ts")

        if pd.isna(ts):
            continue

        c5, c_bin, note = parse_ctu13_official_label(raw_lbl)

        if note == "BACKGROUND_EXCLUDED":
            excluded_bg_rows += 1
            continue
        if c5 is None or c_bin is None:
            if raw_lbl:
                unmapped_raw_labels[str(raw_lbl).strip()] += 1
            continue

        proto = values.get(proto_col)
        s_ip = values.get(src_ip_col)
        s_port = values.get(src_port_col)
        d_ip = values.get(dst_ip_col)
        d_port = values.get(dst_port_col)

        # Tạo khóa có hướng và khóa hai chiều
        fwd_key = _make_directed_key(proto, s_ip, s_port, d_ip, d_port)
        bidi_key = _make_bidirectional_key(proto, s_ip, s_port, d_ip, d_port)

        if fwd_key is None or bidi_key is None:
            continue

        item = {
            "gt_id": gt_id,
            "timestamp": float(ts.timestamp()),
            "class_5": c5,
            "class_bin": c_bin,
            "fwd_key": fwd_key,
            "bidi_key": bidi_key,
            "raw_label": str(raw_lbl),
        }

        # Lưu theo khóa hai chiều để tra cứu nhanh
        index[bidi_key].append(item)
        usable_rows += 1

    for items in index.values():
        items.sort(key=lambda x: x["timestamp"])

    if not index:
        raise ValueError(
            "Không tìm được dòng Ground Truth có nhãn hợp lệ theo đặc tả CTU-13. "
            "Hãy kiểm tra lại cột Label trong tệp binetflow."
        )

    return index, usable_rows, dict(unmapped_raw_labels), excluded_bg_rows


def match_ground_truth_flow(
    record,
    gt_index: dict,
    tolerance_sec: float,
    used_gt_ids: set[int],
    tz_offset: float = 0.0,
) -> tuple[dict | None, float | None, str]:
    """So khớp luồng Suricata với Ground Truth theo chuẩn 1-kèm-1, có kiểm tra chiều và tính mơ hồ.

    Returns:
        (matched_item, best_delta, match_status)
    """
    proto = record.proto
    s_ip = record.src_ip
    s_port = record.src_port
    d_ip = record.dest_ip
    d_port = record.dest_port

    fwd_key = _make_directed_key(proto, s_ip, s_port, d_ip, d_port)
    bidi_key = _make_bidirectional_key(proto, s_ip, s_port, d_ip, d_port)

    if bidi_key is None or bidi_key not in gt_index:
        return None, None, "NO_KEY_MATCH"

    candidates = gt_index[bidi_key]

    # Mốc bắt đầu luồng do Suricata ghi trong flow.start (chính xác kể cả khi
    # timestamp cấp ngoài của sự kiện bị 0). Chỉ suy ra từ timestamp khi thiếu.
    suricata_start = float(getattr(record, "start_time", 0.0) or 0.0)
    if suricata_start < 100.0:
        dur = max(float(record.duration or 0.0), 0.0)
        suricata_start = float(record.timestamp) - dur

    # CTU-13 .binetflow ghi giờ địa phương Praha, Suricata ghi epoch thật. Lệch đo được
    # trên capture Neris 10/08/2011 là đúng 7200 giây (UTC+2), nên hiệu chỉnh trước khi
    # so sánh thay vì nới dung sai (nới dung sai sẽ gán nhầm luồng cùng khóa khác giờ).
    suricata_start += tz_offset

    # Lọc các ứng viên chưa bị sử dụng và nằm trong cửa sổ thời gian
    in_window = []
    n_unused = 0
    for item in candidates:
        if item["gt_id"] in used_gt_ids:
            continue
        n_unused += 1
        delta = abs(item["timestamp"] - suricata_start)
        if delta <= tolerance_sec:
            # Ưu tiên ứng viên trùng đúng chiều luồng
            is_same_direction = (item["fwd_key"] == fwd_key)
            in_window.append((delta, not is_same_direction, item))

    if not in_window:
        # Phân biệt "đã dùng hết dòng GT cho khóa này" với "có dòng nhưng lệch giờ".
        # Trước đây cả hai đều bị báo OUTSIDE_TIME_WINDOW, khiến báo cáo quy sai
        # nguyên nhân cho 40% luồng không ghép được.
        if n_unused == 0:
            return None, None, "ALL_CANDIDATES_USED"
        return None, None, "OUTSIDE_TIME_WINDOW"

    # Sắp xếp theo: 1. Đúng chiều luồng, 2. Độ lệch delta nhỏ nhất
    in_window.sort(key=lambda x: (x[1], x[0]))

    # Kiểm tra tính mơ hồ (Ambiguity Check):
    # Nếu có 2 ứng viên có cùng độ ưu tiên nhưng nhãn Ground Truth xung đột
    best_delta, not_dir, best_item = in_window[0]
    conflicts = [
        it for d, nd, it in in_window[1:]
        if abs(d - best_delta) < 0.1 and it["class_5"] != best_item["class_5"]
    ]
    if conflicts:
        return None, best_delta, "AMBIGUOUS_LABEL_COLLISION"

    # Đánh dấu bản ghi đã được sử dụng (Ghép 1-to-1)
    used_gt_ids.add(best_item["gt_id"])
    return best_item, best_delta, "MATCHED_1TO1"


def _load_flows(eve_path: Path):
    aggregator = SuricataFlowAggregator()
    records, features = [], []
    malformed = 0
    with eve_path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if event.get("event_type") not in ("flow", "netflow"):
                continue
            result = aggregator.ingest_line(line)
            if result is not None:
                rec, feat = result
                records.append(rec)
                features.append(feat)
    return records, pd.DataFrame(features), malformed


def estimate_tz_offset(records, gt_index: dict, sample: int = 4000) -> float:
    """Đo lệch đồng hồ giữa luồng Suricata và Ground Truth, làm tròn 15 phút.

    Lấy mẫu luồng có khóa 5-tuple tồn tại trong GT, tính trung vị (GT - flow_start),
    rồi làm tròn về bội số 900 giây. Trả 0.0 nếu không đủ mẫu để kết luận.
    """
    offsets = []
    step = max(1, len(records) // sample)
    for rec in records[::step]:
        key = _make_bidirectional_key(rec.proto, rec.src_ip, rec.src_port,
                                      rec.dest_ip, rec.dest_port)
        if key is None or key not in gt_index:
            continue
        start = float(getattr(rec, "start_time", 0.0) or 0.0)
        if start < 100.0:
            start = float(rec.timestamp) - max(float(rec.duration or 0.0), 0.0)
        candidates = gt_index[key]
        offsets.append(min(candidates, key=lambda item: abs(item["timestamp"] - start))["timestamp"] - start)

    if len(offsets) < 50:
        return 0.0
    median = float(pd.Series(offsets).median())
    rounded = round(median / 900.0) * 900.0
    return rounded if abs(rounded) >= 900.0 else 0.0


def run_evaluation(args: argparse.Namespace) -> int:
    # 0. Xác định nguồn log Suricata: Nếu chỉ định PCAP, giải mã trực tiếp để đảm bảo đồng bộ
    if args.pcap is not None:
        pcap_path = args.pcap.resolve()
        if not pcap_path.is_file():
            print(f"{Color.RED}Lỗi: Không tìm thấy file PCAP tại {pcap_path}!{Color.RESET}")
            return 2
        print(f"\n[*] Giải mã gói tin qua Suricata (WSL) từ PCAP: {pcap_path.name}...")
        engine = SuricataEngine()
        eve_path = engine.analyze_pcap(pcap_path)
    else:
        eve_path = args.eve
        if eve_path is None:
            # Không chỉ định --eve: dùng log PCAP mới nhất, vì mỗi lần quét PCAP
            # Suricata ghi vào outputs/suricata_logs/pcap_<tên>/eve.json.
            candidates = sorted((ROOT / "outputs" / "suricata_logs").glob("pcap_*/eve.json"),
                                key=lambda p: p.stat().st_mtime, reverse=True)
            eve_path = candidates[0] if candidates else ROOT / "outputs" / "suricata_logs" / "eve.json"
            print(f"[*] Không có --eve, dùng log PCAP mới nhất: {eve_path.name}")
        eve_path = eve_path.resolve()
        if not eve_path.is_file():
            print(f"{Color.RED}Lỗi: Không tìm thấy file eve.json tại {eve_path}!{Color.RESET}")
            return 2

    # 1. Xác minh độc lập phương thức Ground Truth
    certified_meta = None
    if args.certified_capture:
        # Bắt buộc kiểm tra mã băm SHA256 của PCAP gốc để xác thực capture
        if args.pcap is None or not args.pcap.exists():
            print(f"\n{Color.RED}{'=' * 85}{Color.RESET}")
            print(f"{Color.RED}[LỖI XÁC MINH ĐỘC LẬP - YÊU CẦU BẰNG CHỨNG MÃ HÓA]{Color.RESET}")
            print(f"Chế độ --certified-capture không cho phép khai báo cảm tính.")
            print(f"Bắt buộc phải chỉ định --pcap <file.pcap> để hệ thống kiểm tra mã băm SHA256 với cơ sở dữ liệu benchmark.")
            print(f"{Color.RED}{'=' * 85}{Color.RESET}\n")
            return 2

        pcap_hash = compute_sha256(args.pcap.resolve())
        if pcap_hash not in CERTIFIED_BENCHMARK_REGISTRY:
            print(f"\n{Color.RED}{'=' * 85}{Color.RESET}")
            print(f"{Color.RED}[TỪ CHỐI XÁC THỰC CAPTURE - HASH KHÔNG KHỚP]{Color.RESET}")
            print(f"Mã băm SHA256 của tệp PCAP:")
            print(f"  -> {pcap_hash}")
            print(f"Tệp PCAP này KHÔNG nằm trong danh mục capture đơn lớp đã được kiểm định chính thức.")
            print(f"Bạn bắt buộc phải cung cấp tệp Ground Truth theo từng luồng: --ground-truth <file.binetflow / .csv>.")
            print(f"{Color.RED}{'=' * 85}{Color.RESET}\n")
            return 2

        certified_meta = CERTIFIED_BENCHMARK_REGISTRY[pcap_hash]

    elif args.ground_truth is None:
        print(f"\n{Color.RED}{'=' * 85}{Color.RESET}")
        print(f"{Color.RED}[LỖI BẢO MẬT DỮ LIỆU & TÍNH KHÁCH QUAN KHOA HỌC]{Color.RESET}")
        print(f"{Color.YELLOW}Chưa cung cấp Ground Truth chính thức (--ground-truth) hoặc cờ xác nhận capture có mã băm (--certified-capture + --pcap).{Color.RESET}")
        print(f"Hệ thống TUYỆT ĐỐI TỪ CHỐI tính metrics bằng các nhãn suy diễn thủ công từ IP/Port/Flag.")
        print(f"{Color.RED}{'=' * 85}{Color.RESET}\n")
        return 2

    # 2. Nạp mô hình đã duyệt
    model_path = args.model.resolve()
    if not model_path.is_file():
        print(f"{Color.RED}Lỗi: Không tìm thấy file mô hình tại {model_path}!{Color.RESET}")
        return 2

    model_hash = compute_sha256(model_path)
    bundle = load_bundle(model_path)
    threshold = args.threshold if args.threshold is not None else float(bundle.get("threshold", 0.4000))

    print(f"\n{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"{Color.BOLD}{Color.WHITE}   HỆ THỐNG ĐÁNH GIÁ TỔNG QUÁT HÓA NGOẠI MẠNG ĐỘC LẬP (CROSS-DATASET BENCHMARK){Color.RESET}")
    print(f"{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"[*] Cấu hình kiểm thử chuẩn mực:")
    print(f"    - File log Suricata    : {eve_path}")
    print(f"    - Model Bundle         : {model_path.name}")
    print(f"    - Model SHA256         : {Color.YELLOW}{model_hash}{Color.RESET}")
    print(f"    - Ngưỡng quyết định    : {Color.BOLD}{threshold:.4f}{Color.RESET} (Cố định, không chỉnh sửa khi test)")
    print(f"    - Nguồn huấn luyện gốc : {bundle.get('source', 'N/A')}")
    print(f"    - Không gian 5 lớp     : {CLASSES_5}")

    # 3. Nạp Ground Truth nếu có
    gt_index = None
    gt_usable = 0
    excluded_bg_count = 0
    unmapped_labels = {}
    if args.ground_truth:
        gt_file = args.ground_truth.resolve()
        print(f"    - Ground Truth         : {gt_file.name} (So khớp 1-kèm-1 theo 5-Tuple & Timestamp)")
        try:
            gt_index, gt_usable, unmapped_labels, excluded_bg_count = load_ctu_ground_truth(gt_file)
            print(f"    - Bản ghi GT khả dụng  : {gt_usable:,} dòng")
            if excluded_bg_count > 0:
                print(f"    - {Color.DIM}Loại trừ lưu lượng Background chưa thẩm định: {excluded_bg_count:,} dòng{Color.RESET}")
            if unmapped_labels:
                print(f"    - {Color.YELLOW}Nhãn chưa ánh xạ trong GT: {dict(unmapped_labels)}{Color.RESET}")
        except Exception as exc:
            print(f"{Color.RED}Lỗi nạp Ground Truth: {exc}{Color.RESET}")
            return 2
    else:
        print(f"    - Chế độ xác thực      : {Color.GREEN}Chứng nhận mã băm SHA256 thành công{Color.RESET}")
        print(f"    - Bộ dữ liệu chuẩn     : {certified_meta['dataset_name']}")
        print(f"    - Nguồn công bố        : {certified_meta['source']}")
        print(f"    - Nhãn kiểm định       : 5-Class='{certified_meta['verified_class_5']}' | Binary='{certified_meta['verified_class_bin']}'")

    # 4. Ingest flows qua SuricataFlowAggregator
    print(f"\n[*] Đang bóc tách 41 đặc trưng qua SuricataFlowAggregator...")
    t0 = time.perf_counter()
    records, features_df, malformed = _load_flows(eve_path)
    ingest_time = time.perf_counter() - t0
    total_flows = len(records)

    if total_flows == 0:
        print(f"{Color.RED}Không tìm thấy flow hợp lệ nào trong file {eve_path}!{Color.RESET}")
        return 2

    print(f"    => Trích xuất thành công: {Color.BOLD}{total_flows:,} luồng mạng{Color.RESET} ({ingest_time:.2f}s | JSON lỗi: {malformed:,})")

    # Kiểm tra schema đặc trưng
    model_features = list(bundle.get("features", []))
    if model_features:
        missing_feats = [f for f in model_features if f not in features_df.columns]
        if missing_feats:
            print(f"{Color.RED}Lỗi schema: Thiếu đặc trưng so với pipeline huấn luyện: {missing_feats}{Color.RESET}")
            return 2
        features_df = features_df[model_features]

    # 5. Suy luận mô hình
    print(f"\n[*] Tiến hành suy luận mô hình trên {total_flows:,} luồng...")
    t1 = time.perf_counter()
    predictions = score_records(bundle, features_df, threshold=threshold)
    inference_time = time.perf_counter() - t1
    speed = total_flows / max(inference_time, 0.001)
    print(f"    => Tốc độ phân tích: {Color.CYAN}{speed:,.0f} luồng/giây{Color.RESET} ({inference_time:.2f}s)")

    # 6. Ghép nhãn Ground Truth (Giải quyết triệt để lỗi độ dài mảng và tính mơ hồ)
    aligned_gt_5 = []
    aligned_gt_bin = []
    matched_flags = []
    deltas = []
    match_notes = []
    used_gt_ids: set[int] = set()

    ambiguous_count = 0
    matched_count = 0

    tz_offset = 0.0
    if gt_index is not None:
        tz_offset = estimate_tz_offset(records, gt_index)
        if abs(tz_offset) >= 900.0:
            print(f"    - Hiệu chỉnh lệch đồng hồ Ground Truth: {tz_offset:+.0f}s "
                  f"({tz_offset / 3600:+.1f}h)")

    if gt_index is not None:
        for rec in records:
            matched_item, delta, status = match_ground_truth_flow(
                rec, gt_index, args.time_tolerance, used_gt_ids, tz_offset
            )
            deltas.append(delta)

            if status == "MATCHED_1TO1" and matched_item is not None:
                matched_count += 1
                aligned_gt_5.append(matched_item["class_5"])
                aligned_gt_bin.append(matched_item["class_bin"])
                matched_flags.append(True)
                match_notes.append("MATCHED_1TO1")
            elif status == "AMBIGUOUS_LABEL_COLLISION":
                ambiguous_count += 1
                aligned_gt_5.append("AMBIGUOUS_MATCH")
                aligned_gt_bin.append("AMBIGUOUS_MATCH")
                matched_flags.append(False)
                match_notes.append("AMBIGUOUS_LABEL_COLLISION")
            else:
                aligned_gt_5.append("UNMATCHED")
                aligned_gt_bin.append("UNMATCHED")
                matched_flags.append(False)
                match_notes.append(status)

        match_rate = matched_count / total_flows
        unmatched_count = total_flows - matched_count
        print(f"\n[*] Kết quả đối chiếu Ground Truth:")
        print(f"    - Luồng khớp duy nhất 1-1      : {Color.GREEN}{matched_count:,} / {total_flows:,} ({match_rate * 100:.2f}%){Color.RESET}")
        print(f"    - Luồng trùng lặp mơ hồ        : {Color.YELLOW}{ambiguous_count:,} luồng{Color.RESET}")
        print(f"    - Luồng không ghép được GT     : {Color.YELLOW}{unmatched_count:,} ({unmatched_count / total_flows * 100:.2f}%){Color.RESET}")

        if matched_count == 0:
            print(f"{Color.RED}Lỗi: Không có luồng nào khớp với Ground Truth! Dừng tính toán.{Color.RESET}")
            return 3
        if match_rate < args.min_match_rate:
            print(f"{Color.YELLOW}Cảnh báo: Tỷ lệ khớp ({match_rate*100:.2f}%) thấp hơn ngưỡng yêu cầu ({args.min_match_rate*100:.0f}%).{Color.RESET}")

    else:
        # Capture đơn lớp đã được chứng thực bằng SHA256
        c5 = certified_meta["verified_class_5"]
        c_bin = certified_meta["verified_class_bin"]
        aligned_gt_5 = [c5] * total_flows
        aligned_gt_bin = [c_bin] * total_flows
        matched_flags = [True] * total_flows
        deltas = [0.0] * total_flows
        match_notes = [f"CERTIFIED_HASH_{certified_meta['dataset_name']}"] * total_flows
        matched_count = total_flows
        match_rate = 1.0
        unmatched_count = 0

    # 7. Lưu file kết quả CSV (Đảm bảo tất cả cột đều có độ dài chuẩn xác bằng total_flows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    df_out = pd.DataFrame({
        "timestamp": [r.timestamp for r in records],
        "src_ip": [r.src_ip for r in records],
        "src_port": [r.src_port for r in records],
        "dest_ip": [r.dest_ip for r in records],
        "dest_port": [r.dest_port for r in records],
        "proto": [r.proto for r in records],
        "pred_binary": ["Attack" if a else "Normal" for a in predictions["alert"]],
        "pred_category_5class": predictions["category"].to_numpy(),
        "attack_score": predictions["score"].to_numpy(),
        "ground_truth_5class": aligned_gt_5,
        "ground_truth_binary": aligned_gt_bin,
        "matched": matched_flags,
        "match_delta_seconds": deltas,
        "match_note": match_notes,
    })
    df_out.to_csv(args.output, index=False, encoding="utf-8-sig")

    # 8. Tính toán Metrics trên các luồng đã khớp hợp lệ
    valid_mask = np.array(matched_flags) & np.isin(aligned_gt_5, CLASSES_5)
    valid_count = int(valid_mask.sum())

    if valid_count == 0:
        print(f"{Color.RED}Lỗi: Không có luồng nào có nhãn hợp lệ trong 5 lớp để tính metrics.{Color.RESET}")
        return 3

    yt_5 = np.array(aligned_gt_5)[valid_mask]
    yp_5 = predictions["category"].to_numpy()[valid_mask]

    yt_bin = np.array(aligned_gt_bin)[valid_mask]
    yp_bin = np.where(predictions["alert"].to_numpy()[valid_mask], "Attack", "Normal")

    # --- Báo cáo đa lớp 5-Class ---
    present_classes_gt = sorted(list(set(str(c) for c in yt_5)))
    missing_classes_gt = [c for c in CLASSES_5 if c not in present_classes_gt]

    acc_5 = accuracy_score(yt_5, yp_5) * 100.0
    macro_f1 = f1_score(yt_5, yp_5, labels=CLASSES_5, average="macro", zero_division=0) * 100.0
    weighted_f1 = f1_score(yt_5, yp_5, labels=CLASSES_5, average="weighted", zero_division=0) * 100.0

    print(f"\n{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"{Color.BOLD}1. ĐÁNH GIÁ ĐA LỚP 5-CLASS (MULTI-CLASS CLASSIFICATION):{Color.RESET}")
    print(f"{Color.CYAN}{'-' * 85}{Color.RESET}")
    print(f"  🏆 Độ chính xác đa lớp (Accuracy) : {Color.GREEN if acc_5 >= 70 else Color.YELLOW}{acc_5:.2f}%{Color.RESET}")
    print(f"  🎯 Weighted F1-Score              : {weighted_f1:.2f}% | Macro F1-Score: {macro_f1:.2f}%")
    print(f"  📌 Các lớp xuất hiện trong bài thi: {Color.BOLD}{present_classes_gt}{Color.RESET}")
    if missing_classes_gt:
        print(f"  ⚠️  {Color.YELLOW}Các lớp KHÔNG xuất hiện trong tập kiểm thử: {missing_classes_gt}{Color.RESET}")

    print(f"\n  Chi tiết nhận diện từng họ tấn công:")
    rep_5 = classification_report(yt_5, yp_5, labels=CLASSES_5, output_dict=True, zero_division=0)
    print(f"  {'Lớp':<10} {'Số mẫu thực tế':<18} {'Precision':<15} {'Recall (Bắt trúng)':<22} {'F1-Score'}")
    print("  " + "-" * 75)
    per_class_summary = {}
    for c in CLASSES_5:
        m = rep_5.get(c, {})
        sup = int(m.get("support", 0))
        pr = m.get("precision", 0) * 100.0
        rc = m.get("recall", 0) * 100.0
        f = m.get("f1-score", 0) * 100.0
        per_class_summary[c] = {"support": sup, "precision": round(pr, 2), "recall": round(rc, 2), "f1": round(f, 2)}
        if sup > 0:
            print(f"  {c:<10} {sup:<18,} {pr:6.2f}%{'':<8} {rc:6.2f}%{'':<14} {f:6.2f}%")
        else:
            print(f"  {c:<10} {'0 (Không có trong đề)':<18} {'N/A':<15} {'N/A':<22} {'N/A'}")

    print(f"\n  Ma trận nhầm lẫn 5x5:")
    cm_5 = confusion_matrix(yt_5, yp_5, labels=CLASSES_5)
    cm_df_5 = pd.DataFrame(cm_5, index=[f"Thực_{c}" for c in CLASSES_5], columns=[f"Đoán_{c}" for c in CLASSES_5])
    print("  " + cm_df_5.to_string().replace("\n", "\n  "))

    # --- Báo cáo phát hiện bất thường nhị phân ---
    acc_bin = accuracy_score(yt_bin, yp_bin) * 100.0
    rec_bin = recall_score(yt_bin, yp_bin, pos_label="Attack", zero_division=0) * 100.0
    prec_bin = precision_score(yt_bin, yp_bin, pos_label="Attack", zero_division=0) * 100.0
    f1_bin = f1_score(yt_bin, yp_bin, pos_label="Attack", zero_division=0) * 100.0

    cm_bin = confusion_matrix(yt_bin, yp_bin, labels=["Normal", "Attack"])
    tn, fp, fn, tp = cm_bin.ravel() if cm_bin.size == 4 else (0, 0, 0, 0)
    fpr = (fp / max(tn + fp, 1)) * 100.0

    print(f"\n{Color.CYAN}{'=' * 85}{Color.RESET}")
    print(f"{Color.BOLD}2. ĐÁNH GIÁ PHÁT HIỆN BẤT THƯỜNG (BINARY ANOMALY DETECTION):{Color.RESET}")
    print(f"{Color.CYAN}{'-' * 85}{Color.RESET}")
    print(f"  * Độ chính xác phát hiện bất thường : {acc_bin:.2f}%")
    if "Attack" in set(yt_bin):
        print(f"  * Tỷ lệ tóm bắt tấn công (Recall)   : {rec_bin:.2f}% ({tp:,}/{tp+fn:,} luồng)")
        print(f"  * Độ tin cậy cảnh báo (Precision)   : {prec_bin:.2f}%")
        print(f"  * F1-Score nhị phân                 : {f1_bin:.2f}%")
    if "Normal" in set(yt_bin):
        normal_rec = (tn / max(tn + fp, 1)) * 100.0
        print(f"  * Độ chính xác máy sạch (TN Rate)   : {normal_rec:.2f}% ({tn:,}/{tn+fp:,} luồng)")
        print(f"  * Tỷ lệ báo động oan (FPR)          : {fpr:.2f}% ({fp:,}/{tn+fp:,} luồng sạch bị nhầm)")

    print(f"\n  Ma trận nhầm lẫn nhị phân:")
    cm_df_bin = pd.DataFrame(
        [
            [f"{tn:,} (Benign đúng)", f"{fp:,} (Báo động oan)"],
            [f"{fn:,} (Bỏ lọt tấn công)", f"{tp:,} (Bắt trúng tấn công)"],
        ],
        index=["Thực tế: NORMAL", "Thực tế: ATTACK"],
        columns=["AI đoán: NORMAL", "AI đoán: ATTACK"],
    )
    print("  " + cm_df_bin.to_string().replace("\n", "\n  "))
    print(f"{Color.CYAN}{'=' * 85}{Color.RESET}\n")

    # 9. Lưu báo cáo JSON
    metrics_path = args.output.with_suffix(".metrics.json")
    metrics_data = {
        "dataset_name": eve_path.stem,
        "eve_file": str(eve_path),
        "ground_truth_file": str(args.ground_truth.resolve()) if args.ground_truth else None,
        "certified_capture_verification": certified_meta,
        "model_file": str(model_path),
        "model_sha256": model_hash,
        "threshold": float(threshold),
        "sample_counts": {
            "total_suricata_flows": total_flows,
            "matched_flows_clean": valid_count,
            "ambiguous_flows": ambiguous_count,
            "unmatched_flows": total_flows - valid_count,
            "match_rate": float(valid_count / total_flows),
            "excluded_background_flows": excluded_bg_count,
        },
        "taxonomy_classes": {
            "all_supported_classes": CLASSES_5,
            "present_in_evaluation": present_classes_gt,
            "missing_in_evaluation": missing_classes_gt,
        },
        "multiclass_5class_metrics": {
            "accuracy_percent": float(acc_5),
            "macro_f1_percent": float(macro_f1),
            "weighted_f1_percent": float(weighted_f1),
            "per_class": per_class_summary,
            "confusion_matrix_5x5": {
                "classes": CLASSES_5,
                "matrix": cm_5.tolist(),
            },
        },
        "binary_metrics": {
            "accuracy_percent": float(acc_bin),
            "precision_percent": float(prec_bin),
            "recall_percent": float(rec_bin),
            "f1_percent": float(f1_bin),
            "fpr_percent": float(fpr),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        },
        "performance": {
            "ingest_seconds": float(ingest_time),
            "inference_seconds": float(inference_time),
            "flows_per_second": float(speed),
        },
    }
    metrics_path.write_text(json.dumps(metrics_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[*] Đã lưu kết quả chi tiết từng luồng: {args.output.resolve()}")
    print(f"[*] Đã lưu báo cáo kiểm thử JSON      : {metrics_path.resolve()}\n")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--eve", type=Path, default=None,
                        help="File Suricata eve.json trích xuất từ PCAP (mặc định: log PCAP mới nhất)")
    parser.add_argument("--ground-truth", type=Path, default=None,
                        help="File Ground Truth chính thức (.binetflow hoặc CSV) so khớp 5-Tuple 1-to-1")
    parser.add_argument("--certified-capture", action="store_true", default=False,
                        help="Kích hoạt chế độ kiểm định capture đơn lớp (Yêu cầu chỉ định kèm --pcap để xác thực SHA256)")
    parser.add_argument("--pcap", type=Path, default=None,
                        help="File PCAP gốc tương ứng để kiểm tra mã băm SHA256")
    parser.add_argument("--model", type=Path, default=ROOT / "outputs" / "models" / "system_traffic_ids.joblib",
                        help="Đường dẫn file mô hình bundle .joblib")
    parser.add_argument("--threshold", type=float, default=None,
                        help="Ngưỡng phát hiện bất thường (mặc định lấy theo bundle)")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs" / "metrics" / "ctu13_evaluation_flow_results.csv",
                        help="File CSV lưu kết quả từng luồng")
    parser.add_argument("--time-tolerance", type=float, default=5.0,
                        help="Độ lệch thời gian tối đa khi ghép 5-Tuple (giây)")
    parser.add_argument("--min-match-rate", type=float, default=0.50,
                        help="Tỷ lệ ghép tối thiểu yêu cầu (0..1)")
    return parser.parse_args()


if __name__ == "__main__":
    raise SystemExit(run_evaluation(parse_args()))

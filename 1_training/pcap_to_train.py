"""Bước 1 của pipeline: PCAP thô -> flow 41 đặc trưng (cache .joblib).

Script này CHỈ trích xuất đặc trưng. Nó không huấn luyện mô hình nữa: việc
huấn luyện nằm duy nhất ở ``1_training/train_hybrid_ids.py`` để mọi lần train đều
đi qua cùng một quy trình khử trùng lặp / chia tập không rò rỉ.

Quy trình:
  1. Chạy Suricata 8.0 trong WSL Kali trên từng file PCAP -> eve.json
  2. Đọc từng sự kiện flow bằng SuricataFlowAggregator -> 41 đặc trưng NSL-KDD
  3. Gán nhãn 5 lớp (normal / DoS / Probe / R2L / U2R)
  4. Lưu cache vào outputs/extracted_flows/<tên_file>_flows.joblib

Chạy:
    python 1_training/pcap_to_train.py dataset/Friday-WorkingHours.pcap
    python 1_training/pcap_to_train.py dataset/          # cả thư mục PCAP
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import pandas as pd

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent
if ROOT.name in ("1_training", "2_detection", "3_monitoring", "tools"):
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.suricata_engine import SuricataEngine
from ids_core.suricata_parser import SuricataFlowAggregator

# Ground-truth signatures for the CIC-IDS2017 captures.
CIC_ATTACK_IPS = {
    "172.16.0.1": "Attacker_External",
    "205.174.165.73": "Botnet_C2",
}
VICTIM_SERVERS = {
    "192.168.10.50": "Web_Server",
    "192.168.10.51": "Ubuntu_Server",
}


def label_cic_flow(rec, alerts_for_flow: list[str], filename: str = "") -> str:
    """Assign one of the five categories to a flow.

    Suricata rule alerts win; otherwise the CIC-IDS2017 day/IP timeline decides.
    """
    if alerts_for_flow:
        combined = " ".join(alerts_for_flow).lower()
        if any(k in combined for k in ["dos", "ddos", "flood", "slowloris", "hulk", "goldeneye"]):
            return "DoS"
        if any(k in combined for k in ["scan", "nmap", "portscan", "sweep", "recon"]):
            return "Probe"
        if any(k in combined for k in ["brute", "login", "ftp", "ssh", "hydra", "patator"]):
            return "R2L"
        if any(k in combined for k in ["exploit", "overflow", "rootkit", "cve", "heartbleed", "shell", "inject"]):
            return "U2R"

    fname = filename.lower()
    is_from_attacker = rec.src_ip in CIC_ATTACK_IPS or rec.dest_ip in CIC_ATTACK_IPS
    is_to_victim = rec.src_ip in VICTIM_SERVERS or rec.dest_ip in VICTIM_SERVERS

    if is_from_attacker or (is_to_victim and rec.flag in ("S0", "REJ", "RSTO")):
        if "friday" in fname:
            if "205.174.165.73" in (rec.src_ip, rec.dest_ip):
                return "R2L"
            if rec.src_bytes < 500 and rec.dst_bytes < 500 and rec.duration < 1.0:
                return "Probe"
            return "DoS"
        if "wednesday" in fname:
            return "DoS"
        if "tuesday" in fname:
            return "R2L"
        if "thursday" in fname:
            if rec.service == "http" or rec.dest_port in (80, 8080):
                return "R2L"
            return "U2R"
        return "DoS"

    return "normal"


def process_single_eve(eve_path: Path, filename: str = "eve.json",
                       force_label: str | None = None) -> pd.DataFrame:
    """Parse one eve.json into a feature DataFrame with a `category` column.

    ``force_label`` overrides the heuristic labeller. Needed for captures whose
    traffic is known to be an attack but whose IPs are not in the CIC-IDS2017
    timeline (for example the Exploit Kit captures), where the heuristic would
    otherwise mark every flow as normal.
    """
    print(f"\n   -> Bóc tách đặc trưng từ: {eve_path.name} "
          f"({SuricataEngine.format_size(eve_path.stat().st_size)})...")

    flow_alerts: dict = {}
    with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"event_type":"alert"' in line:
                try:
                    ev = json.loads(line)
                    flow_id = ev.get("flow_id")
                    sig = ev.get("alert", {}).get("signature", "")
                    if flow_id and sig:
                        flow_alerts.setdefault(flow_id, []).append(sig)
                except Exception:
                    pass
    print(f"      Ghi nhận {len(flow_alerts):,} luồng có cảnh báo luật.")

    aggregator = SuricataFlowAggregator()
    rows = []
    with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"event_type":"flow"' not in line and '"event_type":"netflow"' not in line:
                continue
            res = aggregator.ingest_line(line)
            if res is None:
                continue
            rec, features = res
            if force_label is not None:
                features["category"] = force_label
            else:
                features["category"] = label_cic_flow(rec, flow_alerts.get(rec.flow_id, []), filename)
            rows.append(features)

    df = pd.DataFrame(rows)
    print(f"      Trích xuất được {len(df):,} luồng.")
    return df


def extract(pcap_input: str, sample_size: int = 200000,
            force_label: str | None = None) -> None:
    cache_dir = C.OUT_DIR / "extracted_flows"
    cache_dir.mkdir(parents=True, exist_ok=True)
    p = Path(pcap_input)

    if not p.exists():
        print(f"Lỗi: không tìm thấy đường dẫn {pcap_input}")
        return

    if p.is_file() and p.suffix.lower() == ".json":
        # Đầu vào là eve.json có sẵn: xử lý trực tiếp, không qua Suricata.
        pcaps, eve_override = [], p
        print(f"Đầu vào là log eve.json có sẵn: {p.name}")
    elif p.is_dir():
        pcaps = sorted(p.glob("*.pcap"))
        eve_override = None
        if not pcaps:
            print(f"Lỗi: thư mục {p} không có file .pcap nào")
            return
        print(f"Phát hiện {len(pcaps)} file PCAP trong thư mục.")
    else:
        pcaps, eve_override = [p], None

    engine = SuricataEngine()
    print(f"Suricata: {engine.get_version()}")
    print(f"Luật đang bật: {engine.get_rules_count():,}")

    per_file_sample = max(10000, sample_size // max(len(pcaps), 1))
    t0 = time.time()
    saved = 0

    if eve_override is not None:
        # Một file eve.json duy nhất: không có PCAP nào để lặp.
        cache_file = cache_dir / f"{eve_override.stem}_flows.joblib"
        if cache_file.exists():
            print(f"\n   -> [CACHE HIT] {cache_file.name} đã có, bỏ qua.")
            print("     Xóa file cache này nếu muốn trích xuất lại.")
            return
        df = process_single_eve(eve_override, filename=eve_override.stem,
                                force_label=force_label)
        if df.empty:
            print(f"   [!] Không có luồng nào từ {eve_override.name}")
            return
        if len(df) > per_file_sample:
            df = df.sample(n=per_file_sample, random_state=C.SEED)
            print(f"      Lấy mẫu còn {len(df):,} luồng.")
        joblib.dump(df, cache_file)
        saved = 1
        print(f"      [CACHE SAVED] {cache_file.name} ({len(df):,} luồng)")

    for f in pcaps:
        cache_file = cache_dir / f"{f.stem}_flows.joblib"
        if cache_file.exists():
            print(f"\n   -> [CACHE HIT] {cache_file.name} đã có, bỏ qua.")
            continue

        eve_path = engine.analyze_pcap(f)

        df = process_single_eve(eve_path, filename=f.name, force_label=force_label)
        if df.empty:
            print(f"   [!] Không có luồng nào từ {f.name}")
            continue
        if len(df) > per_file_sample:
            df = df.sample(n=per_file_sample, random_state=C.SEED)
            print(f"      Lấy mẫu còn {len(df):,} luồng.")

        joblib.dump(df, cache_file)
        saved += 1
        print(f"      [CACHE SAVED] {cache_file.name} ({len(df):,} luồng)")

    print("\n" + "=" * 75)
    print(f"[OK] Đã lưu {saved} file cache vào {cache_dir}")
    print(f"     Thời gian: {time.time() - t0:.1f}s")
    print("     Bước tiếp theo: python 1_training/train_hybrid_ids.py")
    print("=" * 75)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PCAP -> flow features (extraction only)")
    parser.add_argument("pcap_path", help="File .pcap/.pcapng, thư mục chứa PCAP, hoặc eve.json")
    parser.add_argument("--sample", type=int, default=200000,
                        help="Số luồng tối đa mỗi file (mặc định 200000)")
    parser.add_argument("--extract-only", action="store_true",
                        help="Giữ để tương thích; script này luôn chỉ trích xuất")
    parser.add_argument("--label", default=None,
                        choices=["normal", "DoS", "Probe", "R2L", "U2R"],
                        help="Ép nhãn cho toàn bộ luồng, dùng cho capture không thuộc "
                             "dòng thời gian CIC-IDS2017 (ví dụ Exploit Kit)")
    args = parser.parse_args()
    extract(args.pcap_path, sample_size=args.sample, force_label=args.label)

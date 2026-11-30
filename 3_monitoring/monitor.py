"""CLI giám sát và phát hiện xâm nhập mạng thời gian thực (Hybrid NIDS).

Đọc luồng Suricata eve.json theo thời gian thực, chuyển thành đặc trưng kết nối,
chạy suy luận học máy, rồi tương quan với cảnh báo luật Suricata.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import warnings
from datetime import datetime
from pathlib import Path

warnings.filterwarnings("ignore")

# Add project root to sys.path
ROOT = Path(__file__).resolve().parent
if ROOT.name in ("1_training", "2_detection", "3_monitoring", "tools"):
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.hybrid_detector import HybridDetector
from ids_core.suricata_engine import SuricataEngine
from ids_core.suricata_parser import SuricataFlowAggregator


# ANSI Color formatting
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


def print_banner(engine_info: str, rules_count: int, threshold: float):
    print(f"{Color.CYAN}{'=' * 95}{Color.RESET}")
    print(f"{Color.BOLD}{Color.WHITE}   HỆ THỐNG PHÁT HIỆN XÂM NHẬP MẠNG (HYBRID NIDS): SURICATA + MACHINE LEARNING{Color.RESET}")
    print(f"{Color.DIM}   Engine: OISF Suricata 8.0 + Random Forest trên 41 đặc trưng NSL-KDD{Color.RESET}")
    print(f"{Color.CYAN}{'-' * 95}{Color.RESET}")
    print(f"   * Suricata Engine : {Color.GREEN}{engine_info}{Color.RESET}")
    print(f"   * Active Rules    : {Color.GREEN}{rules_count:,} Emerging Threats & distribution rules{Color.RESET}")
    print(f"   * ML Classifier   : {Color.GREEN}RandomForest Pipeline (41 Flow Features + Normal Baseline){Color.RESET}")
    print(f"   * Alert Threshold : {Color.YELLOW}{threshold:.4f}{Color.RESET}")
    print(f"{Color.CYAN}{'=' * 95}{Color.RESET}\n")

    header = (
        f"{Color.BOLD}{'TIME':<10} {'SRC -> DEST':<32} {'PROTO/SRV':<12} "
        f"{'CORRELATION / FUSION':<24} {'CATEGORY':<9} {'SCORE':<7} {'EXPLANATION / REASON'}{Color.RESET}"
    )
    print(header)
    print(f"{Color.DIM}{'-' * 95}{Color.RESET}")


def format_alert_row(alert_dict: dict) -> str:
    ts = datetime.fromtimestamp(alert_dict["timestamp"]).strftime("%H:%M:%S")
    src = f"{alert_dict['src_ip']}:{alert_dict['src_port']}"
    dst = f"{alert_dict['dest_ip']}:{alert_dict['dest_port']}"
    endpoints = f"{src} -> {dst}"
    if len(endpoints) > 31:
        endpoints = endpoints[:28] + "..."

    proto_srv = f"{alert_dict['proto'].upper()}/{alert_dict['service']}"
    fusion = alert_dict["fusion_type"]
    category = alert_dict["ml_category"]
    score = alert_dict["ml_score"]

    reasons = alert_dict.get("ml_reasons", [])
    reason_str = reasons[0] if reasons else (alert_dict.get("signature") or "Normal Baseline")

    # Format based on fusion type
    if fusion == "CORROBORATED_ATTACK":
        fusion_tag = f"{Color.BOLD}{Color.RED}[!] CORROBORATED{Color.RESET}"
        cat_tag = f"{Color.RED}{category}{Color.RESET}"
        score_tag = f"{Color.RED}{score:.2f}{Color.RESET}"
    elif fusion == "ZERO_DAY_ANOMALY":
        fusion_tag = f"{Color.BOLD}{Color.YELLOW}[*] ML ANOMALY{Color.RESET}"
        cat_tag = f"{Color.YELLOW}{category}{Color.RESET}"
        score_tag = f"{Color.YELLOW}{score:.2f}{Color.RESET}"
    elif fusion == "SIGNATURE_MATCH":
        fusion_tag = f"{Color.MAGENTA}[#] RULE MATCH{Color.RESET}"
        cat_tag = f"{Color.MAGENTA}{category}{Color.RESET}"
        score_tag = f"{Color.MAGENTA}{score:.2f}{Color.RESET}"
    else:
        fusion_tag = f"{Color.DIM}[v] CLEAN FLOW{Color.RESET}"
        cat_tag = f"{Color.DIM}{category}{Color.RESET}"
        score_tag = f"{Color.DIM}{score:.2f}{Color.RESET}"
        reason_str = f"{Color.DIM}{reason_str}{Color.RESET}"

    return (
        f"{ts:<10} {endpoints:<32} {proto_srv:<12} "
        f"{fusion_tag:<33} {cat_tag:<18} {score_tag:<16} {reason_str}"
    )


def run_monitor(
    mode: str = "demo",
    interface: str = "eth0",
    pcap_path: str = None,
    threshold: float = 0.5,
    bundle_path: str = None,
):
    # Setup Engine and Detector
    engine = SuricataEngine()
    ver = engine.get_version()
    rules = engine.get_rules_count()

    bundle_file = Path(bundle_path) if bundle_path else C.MODEL_DIR / "system_traffic_ids.joblib"
    if not bundle_file.exists():
        bundle_file = C.BUNDLE_PATH

    detector = HybridDetector(bundle_path=bundle_file, threshold=threshold)
    aggregator = SuricataFlowAggregator()

    print_banner(ver, rules, detector.threshold)

    out_file = C.OUT_DIR / "hybrid_alerts.jsonl"
    out_file.parent.mkdir(parents=True, exist_ok=True)

    # Mode logic
    if mode == "pcap":
        if not pcap_path or not Path(pcap_path).exists():
            print(f"{Color.RED}Error: PCAP file '{pcap_path}' not found.{Color.RESET}")
            return
        print(f"[*] Analyzing PCAP with Suricata in WSL: {pcap_path} ...")
        eve_path = engine.analyze_pcap(pcap_path)
    elif mode == "live":
        print(f"[*] Starting live packet capture on interface '{interface}' via WSL Suricata ...")
        eve_path = engine.start_live_capture(interface)
    else:  # Demo mode
        print(f"[*] Running live DEMO: Starting Suricata capture + simulated traffic generator ...")
        eve_path = engine.start_live_capture("eth0")

        # Launch background traffic generator in 2 seconds
        from traffic_generator import run_scenario
        def delayed_traffic():
            time.sleep(3)
            run_scenario("all", target="127.0.0.1")

        t = threading.Thread(target=delayed_traffic, daemon=True)
        t.start()

    print(f"[*] Streaming flows from: {eve_path}")
    print(f"[*] Writing hybrid alerts to: {out_file}\n")

    stats = {"total_flows": 0, "alerts": 0, "corroborated": 0, "zero_day": 0, "signature": 0}

    try:
        with open(out_file, "a", encoding="utf-8") as out_fp:
            for line in engine.tail_eve(eve_path):
                parsed = aggregator.ingest_line(line)
                if parsed is not None:
                    rec, features = parsed
                    alert = detector.evaluate_flow(rec, features)
                    alert_dict = alert.to_dict()
                    stats["total_flows"] += 1

                    if alert.final_severity != "NORMAL":
                        stats["alerts"] += 1
                        if alert.fusion_type == "CORROBORATED_ATTACK":
                            stats["corroborated"] += 1
                        elif alert.fusion_type == "ZERO_DAY_ANOMALY":
                            stats["zero_day"] += 1
                        elif alert.fusion_type == "SIGNATURE_MATCH":
                            stats["signature"] += 1

                        out_fp.write(json.dumps(alert_dict) + "\n")
                        out_fp.flush()

                    # Print formatted console row
                    print(format_alert_row(alert_dict))

    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}[*] Stopping monitor (Ctrl+C pressed)...{Color.RESET}")
    finally:
        engine.stop()

    print(f"\n{Color.CYAN}{'=' * 95}{Color.RESET}")
    print(f"{Color.BOLD}MONITORING SESSION SUMMARY:{Color.RESET}")
    print(f"  * Total Network Flows Processed : {stats['total_flows']:,}")
    print(f"  * Total Security Alerts Raised  : {Color.RED if stats['alerts'] else Color.GREEN}{stats['alerts']:,}{Color.RESET}")
    print(f"    - Corroborated (Sig + ML)     : {stats['corroborated']:,}")
    print(f"    - Zero-Day / ML Anomaly       : {stats['zero_day']:,}")
    print(f"    - Signature Match Only        : {stats['signature']:,}")
    print(f"  * Alerts Log File               : {out_file}")
    print(f"{Color.CYAN}{'=' * 95}{Color.RESET}\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Hybrid Suricata + ML Network Traffic Monitor")
    parser.add_argument("--mode", choices=["live", "demo", "pcap"], default="demo",
                        help="Operation mode (default: %(default)s)")
    parser.add_argument("--interface", default="eth0", help="Network interface for live capture")
    parser.add_argument("--pcap", default=None, help="Path to PCAP file for offline analysis")
    parser.add_argument("pcap_pos", nargs="?", default=None, help="Optional positional path to PCAP file")
    parser.add_argument("--threshold", type=float, default=None, help="ML anomaly alert threshold (default: model's calibrated threshold)")
    parser.add_argument("--bundle", default=None, help="Path to custom model bundle")
    args = parser.parse_args()

    target_pcap = args.pcap or args.pcap_pos

    run_monitor(
        mode=args.mode,
        interface=args.interface,
        pcap_path=target_pcap,
        threshold=args.threshold,
        bundle_path=args.bundle,
    )

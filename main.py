"""Trung tâm điều khiển hệ thống Phát hiện Xâm nhập Mạng (Hybrid NIDS: Suricata + ML).

Chạy lệnh đơn giản:
    python main.py

Cung cấp menu tương tác trực quan 1-Click:
  [1] Giám sát mạng thời gian thực (Live Monitor trên Card mạng thật)
  [2] Chẩn đoán & Quét phân loại file gói tin (.pcap)
  [3] Phân loại trực tiếp từ file nhật ký thô (eve.json)
  [4] Mở web SOC: upload file .pcap để phân tích (Cổng 8088)
  [5] Huấn luyện mô hình AI mới từ file / thư mục PCAP thô
  [6] Bắn lưu lượng tấn công giả lập để demo (Traffic Generator)
  [0] Thoát chương trình
"""
from __future__ import annotations

import os
import subprocess
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent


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


def ask(prompt: str) -> str:
    """Read one line from stdin, stripped of whitespace and any stray UTF-8 BOM.

    PowerShell pipes prepend a BOM (\\ufeff) when the stream is written as UTF-8, which
    turned "7" into "\\ufeff7" and made the menu reject a valid choice. Stripping it here
    keeps every prompt in the menu robust to that, not just the first one.
    """
    return input(prompt).replace("\ufeff", "").strip()


def print_menu():
    print(f"\n{Color.CYAN}{'=' * 80}{Color.RESET}")
    print(f"{Color.BOLD}{Color.WHITE}     HỆ THỐNG PHÁT HIỆN XÂM NHẬP MẠNG BẰNG MACHINE LEARNING{Color.RESET}")
    print(f"{Color.DIM}     Network Intrusion Detection System (NIDS): Suricata 8.0 + Random Forest{Color.RESET}")
    print(f"{Color.DIM}     Chuyên biệt xử lý Gói tin mạng thô (.pcap) & Lưu lượng thời gian thực{Color.RESET}")
    print(f"{Color.CYAN}{'=' * 80}{Color.RESET}")
    print(f"{Color.BOLD} [1]  Giám sát mạng thời gian thực{Color.RESET} (Live Monitor trên Card mạng thật)")
    print(f"{Color.BOLD} [2]  Chẩn đoán & Quét phân loại file gói tin{Color.RESET} (.pcap)")
    print(f"{Color.BOLD} [3]  Phân loại trực tiếp từ file nhật ký thô{Color.RESET} (eve.json)")
    print(f"{Color.BOLD} [4]  Mở web SOC: upload file .pcap để phân tích{Color.RESET} (Cổng 8088)")
    print(f"{Color.BOLD} [5]  Huấn luyện mô hình AI mới từ file PCAP thô{Color.RESET} (Hoặc cả thư mục PCAP)")
    print(f"{Color.BOLD} [6]  Bắn lưu lượng tấn công giả lập để demo{Color.RESET} (Traffic Generator)")
    print(f"{Color.BOLD} [7]  Kiểm định chất lượng ML{Color.RESET} (Benchmark + Test case recall >= 70% trên Neris)")
    print(f"{Color.BOLD} [8] ️ Chấm điểm ML: Ngoại mạng thực chiến{Color.RESET} (CTU-13 Neris Botnet, xác thực SHA256)")
    print(f"{Color.BOLD} [9]  Validate ngoại mạng tổng quát{Color.RESET} (Bất kỳ PCAP/eve.json nào)")
    print(f"{Color.DIM} [0]  Thoát chương trình{Color.RESET}")
    print(f"{Color.CYAN}{'=' * 80}{Color.RESET}")


def run_cmd(cmd_list: list[str]):
    try:
        subprocess.run(cmd_list, check=False)
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}[!] Đã dừng tiến trình theo yêu cầu của người dùng.{Color.RESET}")
    except Exception as e:
        print(f"\n{Color.RED}Lỗi khi thực thi: {e}{Color.RESET}")


def latest_eve_log() -> Path | None:
    """Log eve.json mới nhất, ưu tiên thư mục riêng của từng PCAP.

    Mỗi lần quét PCAP, Suricata ghi vào outputs/suricata_logs/pcap_<tên>/eve.json.
    File outputs/suricata_logs/eve.json chỉ do chế độ giám sát live sinh ra.
    """
    base = ROOT / "outputs" / "suricata_logs"
    candidates = list(base.glob("pcap_*/eve.json")) + [base / "eve.json"]
    existing = [p for p in candidates if p.exists() and p.stat().st_size > 0]
    if not existing:
        return None
    return max(existing, key=lambda p: p.stat().st_mtime)


def get_dataset_pcaps() -> list[Path]:
    """Find available PCAPs in standard dataset directory or samples directory."""
    candidates = [
        ROOT / "dataset",
        ROOT / "samples_pcap",
    ]
    found = []
    for d in candidates:
        if d.exists() and d.is_dir():
            for f in sorted(list(d.glob("*.pcap"))):
                if f not in found:
                    found.append(f)
    return found


def select_pcap_source(for_training: bool = True) -> str | None:
    pcaps = get_dataset_pcaps()
    dataset_dir = ROOT / "dataset"
    default_log = latest_eve_log()
    cache_dir = ROOT / "outputs" / "extracted_flows"

    action_label = "HUẤN LUYỆN AI" if for_training else "CHẨN ĐOÁN & QUÉT"
    print(f"\n{Color.CYAN}[?] CHỌN NGUỒN DỮ LIỆU {action_label}:{Color.RESET}")
    options = []
    idx = 1

    if for_training and dataset_dir.exists() and list(dataset_dir.glob("*.pcap")):
        all_ds_pcaps = list(dataset_dir.glob("*.pcap"))
        total_size = sum(f.stat().st_size for f in all_ds_pcaps) / (1024**3)
        cached_count = sum(1 for f in all_ds_pcaps if (cache_dir / f"{f.stem}_flows.joblib").exists())

        if cached_count == len(all_ds_pcaps):
            prog_status = f"{Color.GREEN}[ ĐÃ XỬ LÝ ĐỦ {cached_count}/{len(all_ds_pcaps)} FILE - SẴN SÀNG TRAIN]{Color.RESET}"
        elif cached_count > 0:
            prog_status = f"{Color.CYAN}[ ĐÃ CÓ CACHE {cached_count}/{len(all_ds_pcaps)} FILE]{Color.RESET}"
        else:
            prog_status = f"{Color.YELLOW}[ CHƯA XỬ LÝ]{Color.RESET}"

        print(f"    [{idx}]  Toàn bộ 5 ngày trong tuần ({len(all_ds_pcaps)} files, {total_size:.2f} GB) {prog_status}")
        options.append(str(dataset_dir))
        idx += 1

    for pcap in pcaps:
        size_gb = pcap.stat().st_size / (1024**3)
        size_str = f"{size_gb:.2f} GB" if size_gb >= 1.0 else f"{pcap.stat().st_size / (1024**2):.1f} MB"
        name_lower = pcap.name.lower()

        # Check cache status
        cache_file = cache_dir / f"{pcap.stem}_flows.joblib"
        if cache_file.exists():
            c_mb = cache_file.stat().st_size / (1024**2)
            status_tag = f"{Color.GREEN}[ ĐÃ XỬ LÝ (Cache {c_mb:.1f} MB)]{Color.RESET}"
        elif ("thursday" in name_lower or "friday" in name_lower) and default_log.exists() and default_log.stat().st_size > 500 * 1024 * 1024:
            e_gb = default_log.stat().st_size / (1024**3)
            status_tag = f"{Color.CYAN}[ ĐÃ CÓ EVE.JSON ({e_gb:.2f} GB) - SẴN SÀNG BÓC TÁCH]{Color.RESET}"
        else:
            status_tag = f"{Color.YELLOW}[ CHƯA XỬ LÝ]{Color.RESET}"

        note = ""
        if "monday" in name_lower:
            note = "(Lưu lượng sạch - Benign 100%)"
        elif "tuesday" in name_lower:
            note = "(Tấn công Brute-force FTP/SSH)"
        elif "wednesday" in name_lower:
            note = "(Tấn công DoS Slowloris, Hulk & Heartbleed)"
        elif "thursday" in name_lower:
            note = "(Tấn công Web SQLi/XSS & Leo thang quyền)"
        elif "friday" in name_lower:
            note = "(Quét cổng PortScan, Botnet & DDoS)"
        elif "nmap" in name_lower:
            note = "(File mẫu quét cổng Nmap nhanh)"
        elif "benign" in name_lower:
            note = "(File mẫu sạch nhanh)"

        print(f"    [{idx}] 📁 {pcap.name} ({size_str}) {status_tag} {Color.DIM}{note}{Color.RESET}")
        options.append(str(pcap))
        idx += 1

    if for_training and default_log is not None and default_log.exists():
        size_gb = default_log.stat().st_size / (1024**3)
        print(f"    [{idx}] ⚡ Bóc tách / Huấn luyện nhanh từ log: "
              f"{default_log.relative_to(ROOT)} ({size_gb:.2f} GB) {Color.CYAN}[SẴN SÀNG]{Color.RESET}")
        options.append(str(default_log))
        idx += 1

    cached_flows = list(cache_dir.glob("*_flows.joblib")) if cache_dir.exists() else []
    if for_training and cached_flows:
        print(f"    [{idx}]  Huấn luyện ngay từ tất cả {len(cached_flows)} file đã có Cache {Color.GREEN}[CỰC NHANH ~20s]{Color.RESET}")
        options.append("cache")
        idx += 1

    print(f"    [0]  Tự nhập đường dẫn file .pcap hoặc thư mục khác...")

    prompt_text = "Nhập số thứ tự hoặc tên (ví dụ: 'monday' hoặc '1'): "
    raw_choice = ask(f"\n{Color.BOLD}{prompt_text}{Color.RESET}")
    if not raw_choice:
        return options[0] if options else None

    # Number choice
    if raw_choice.isdigit():
        c_num = int(raw_choice)
        if 1 <= c_num <= len(options):
            return options[c_num - 1]
        elif c_num == 0:
            custom_path = ask("    Nhập đường dẫn: ").strip('"')
            return custom_path if custom_path else None

    # Name matching (e.g. typing "monday", "tue", "fri", "eve", "cache")
    c_lower = raw_choice.lower()
    if c_lower in ("cache", "cached", "bo nho dem"):
        return "cache"

    for opt in options:
        if c_lower in Path(opt).name.lower():
            return opt

    # Direct path
    p = Path(raw_choice.strip('"'))
    if p.exists():
        return str(p)

    print(f"{Color.RED}Không tìm thấy lựa chọn tương ứng!{Color.RESET}")
    return None


def main():
    while True:
        print_menu()
        choice = ask(f"{Color.BOLD}Nhập lựa chọn của bạn (0-9): {Color.RESET}")

        if choice == "0":
            print(f"\n{Color.GREEN}Tạm biệt! Cảm ơn bạn đã sử dụng hệ thống.{Color.RESET}\n")
            break

        elif choice == "1":
            print(f"\n{Color.GREEN}[*] Khởi động chế độ Giám sát thời gian thực trên card mạng...{Color.RESET}")
            script = ROOT / "3_monitoring" / "monitor.py"
            run_cmd([sys.executable, str(script), "--mode", "live"])

        elif choice == "2":
            target_pcap = select_pcap_source(for_training=False)
            if not target_pcap:
                continue
            script = ROOT / "3_monitoring" / "monitor.py"
            run_cmd([sys.executable, str(script), "--mode", "pcap", "--pcap", target_pcap])

        elif choice == "3":
            default_log = latest_eve_log()
            print(f"\n{Color.CYAN}[?] Nhập đường dẫn file log eve.json cần phân loại:{Color.RESET}")
            if default_log:
                print(f"    (Nhấn Enter để dùng log mới nhất: {default_log.relative_to(ROOT)})")
            else:
                print(f"    (Chưa có log nào trong outputs/suricata_logs — hãy quét một PCAP trước)")
            user_path = ask("    Đường dẫn: ").strip('"')
            target_log = user_path if user_path else (str(default_log) if default_log else "")
            if not target_log:
                print(f"{Color.RED}Không có file log để phân loại.{Color.RESET}")
                continue
            script = ROOT / "2_detection" / "classify_raw_log.py"
            run_cmd([sys.executable, str(script), target_log])

        elif choice == "4":
            print(f"\n{Color.GREEN}[*] Đang khởi động web SOC tại: http://localhost:8088 ...{Color.RESET}")
            script = ROOT / "dashboard" / "server.py"
            run_cmd([sys.executable, str(script)])

        elif choice == "5":
            target_source = select_pcap_source(for_training=True)
            if not target_source:
                continue

            extract_script = ROOT / "1_training" / "pcap_to_train.py"
            train_script = ROOT / "1_training" / "train_hybrid_ids.py"

            if target_source == "cache":
                print(f"\n{Color.GREEN}[*] Huấn luyện mô hình từ toàn bộ cache flow hiện có...{Color.RESET}")
                run_cmd([sys.executable, str(train_script)])
                continue

            print(f"\n{Color.CYAN}[?] BẠN MUỐN THỰC HIỆN BƯỚC NÀO?{Color.RESET}")
            print(f"    [1]  Toàn diện: Quét -> Bóc tách Flow -> Huấn luyện mô hình ngay {Color.DIM}(Mặc định){Color.RESET}")
            print(f"    [2]  Chỉ trích xuất đặc trưng {Color.DIM}(Lưu cache .joblib để train sau){Color.RESET}")
            step_choice = ask(f"{Color.BOLD}Nhập lựa chọn (1/2, nhấn Enter để chọn 1): {Color.RESET}")

            run_cmd([sys.executable, str(extract_script), target_source])
            if step_choice != "2":
                print(f"\n{Color.GREEN}[*] Huấn luyện mô hình trên cache vừa tạo...{Color.RESET}")
                run_cmd([sys.executable, str(train_script)])

        elif choice == "6":
            print(f"\n{Color.GREEN}[*] Đang khởi động bộ sinh lưu lượng tấn công giả lập demo...{Color.RESET}")
            script = ROOT / "3_monitoring" / "traffic_generator.py"
            run_cmd([sys.executable, str(script), "all"])

        elif choice == "7":
            print(f"\n{Color.GREEN}[*] Đang chạy benchmark và test case recall >= 70% trên botnet Neris...{Color.RESET}")
            run_cmd([sys.executable, str(ROOT / "2_detection" / "eval_benchmark.py")])
            gate = ROOT / "2_detection" / "test_accuracy_gate.py"
            print(f"\n{Color.CYAN}[*] Kiểm tra cổng chất lượng: recall >= 0.70 trên Neris (botnet khác năm khác) ...{Color.RESET}")
            try:
                result = subprocess.run([sys.executable, str(gate)], check=False)
                if result.returncode == 0:
                    print(f"\n{Color.GREEN}[ĐẠT] Mô hình bắt được >= 70% botnet Neris.{Color.RESET}")
                else:
                    print(f"\n{Color.RED}[KHÔNG ĐẠT] Mô hình chưa bắt được 70% botnet Neris.{Color.RESET}")
                    print(f"{Color.DIM}    Xem điểm vận hành đo được: tools/multiseed_operating_point.py{Color.RESET}")
            except Exception as exc:
                print(f"{Color.RED}Lỗi khi chạy test case: {exc}{Color.RESET}")

        elif choice == "8":
            print(f"\n{Color.GREEN}[*] Đang khởi động bài thi chấm điểm ngoại mạng thực chiến (CTU-13 Neris Botnet)...{Color.RESET}")
            script = ROOT / "2_detection" / "eval_ctu13_botnet.py"
            neris_pcap = ROOT / "dataset" / "test" / "ctu13_neris_botnet.pcap"
            if not neris_pcap.exists():
                print(f"{Color.RED}Không tìm thấy capture Neris tại {neris_pcap}{Color.RESET}")
                continue
            print(f"{Color.DIM}    Capture: {neris_pcap.name} (xác thực SHA256 với danh mục benchmark){Color.RESET}")
            run_cmd([sys.executable, str(script), "--pcap", str(neris_pcap), "--certified-capture"])

        elif choice == "9":
            print(f"\n{Color.CYAN}[?] VALIDATE NGOẠI MẠNG — Nhập đường dẫn PCAP / thư mục PCAP / eve.json:{Color.RESET}")
            print(f"    Ví dụ CTU-13 : dataset/test/")
            print(f"    Ví dụ 1 PCAP : dataset/test/ctu13_neris_botnet.pcap")
            user_path = ask("    Đường dẫn: ").strip('"')
            if not user_path:
                print(f"{Color.RED}Không nhập đường dẫn!{Color.RESET}")
                continue

            print(f"\n{Color.CYAN}[?] Loại tấn công trong dataset này?{Color.RESET}")
            print(f"    botnet / dos / probe / r2l / u2r / attack / benign")
            label = ask("    Label (mặc định: botnet): ").lower() or "botnet"

            script = ROOT / "2_detection" / "eval_external.py"
            run_cmd([sys.executable, str(script), user_path, "--label", label])

        else:
            print(f"\n{Color.RED}Lựa chọn không hợp lệ, vui lòng chọn từ 0 đến 9.{Color.RESET}")


if __name__ == "__main__":
    # Khi stdin kết thúc (chạy không bàn phím, pipe rỗng, hoặc Ctrl+Z) hoặc người dùng
    # nhấn Ctrl+C, thoát êm thay vì in traceback. Lỗi này xảy ra ở mọi prompt trong menu.
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print(f"\n{Color.GREEN}Tạm biệt! Cảm ơn bạn đã sử dụng hệ thống.{Color.RESET}\n")

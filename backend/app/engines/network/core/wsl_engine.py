"""Suricata Engine Manager for WSL Kali Linux.

Controls Suricata process lifecycle, rule management, and log file streaming
directly from Windows Python to WSL Kali Linux.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Generator, Optional
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


class SuricataEngine:
    """Manages Suricata execution inside WSL."""

    @staticmethod
    def safe_write(text: str):
        """Safely write to stdout without crashing on Windows code page encoding limits."""
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except UnicodeEncodeError:
            ascii_text = text.replace("█", "#").replace("░", "-").encode("ascii", "replace").decode("ascii")
            sys.stdout.write(ascii_text)
            sys.stdout.flush()


    @staticmethod
    def _detect_wsl_distro() -> str:
        """Tự động nhận diện distro WSL có Suricata: ưu tiên WSL_DISTRO, kali-linux, hoặc Ubuntu."""
        env_distro = os.environ.get("WSL_DISTRO")
        if env_distro:
            return env_distro
        try:
            res = subprocess.run(["wsl", "-l", "-q"], capture_output=True, timeout=5)
            text = res.stdout.decode("utf-16-le", errors="ignore")
            lines = [l.strip() for l in text.splitlines() if l.strip()]
            if "kali-linux" in lines:
                return "kali-linux"
            if "Ubuntu" in lines:
                return "Ubuntu"
            for n in lines:
                if "docker" not in n.lower():
                    return n
        except Exception:
            pass
        return "Ubuntu"

    def __init__(self, wsl_distro: Optional[str] = None, log_dir: Optional[Path] = None):
        self.wsl_distro = wsl_distro or self._detect_wsl_distro()
        self.process: Optional[subprocess.Popen] = None
        base_out = Path(__file__).resolve().parent.parent / "outputs" / "suricata_logs"
        self.log_dir = log_dir or base_out
        self.log_dir.mkdir(parents=True, exist_ok=True)
        # Convert Windows path to WSL path: C:\... -> /mnt/c/...
        self.wsl_log_dir = self._win_to_wsl_path(str(self.log_dir))

    @staticmethod
    def _win_to_wsl_path(win_path: str) -> str:
        """Convert a Windows file path to a WSL path."""
        p = Path(win_path).resolve()
        drive = p.drive[0].lower()
        parts = [p.drive[0].lower()] + list(p.parts[1:])
        return f"/mnt/{drive}/" + "/".join(p.parts[1:]).replace("\\", "/")

    def get_version(self) -> str:
        """Return Suricata version from WSL."""
        cmd = ["wsl", "-d", self.wsl_distro, "--", "suricata", "--build-info"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            for line in res.stdout.splitlines():
                if "Suricata version" in line:
                    return line.strip()
            return "Suricata (version unknown)"
        except Exception as e:
            return f"Error detecting Suricata: {e}"

    def get_rules_count(self) -> int:
        """Return number of enabled rules in /var/lib/suricata/rules/suricata.rules."""
        cmd = ["wsl", "-d", self.wsl_distro, "--", "wc", "-l", "/var/lib/suricata/rules/suricata.rules"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return int(res.stdout.split()[0])
        except Exception:
            return 0

    def wait_until_ready(self, timeout: float = 60.0, poll: float = 0.5) -> bool:
        """Cho toi khi Suricata nap xong luat va bao 'Engine started'.

        Suricata 8 mat khoang 15 giay de nap 53.230 luat. Trong khoang do no KHONG
        bat goi nao. Truoc day ham start_live_capture chi sleep(2) roi tra ve, nen moi
        traffic sinh trong 13 giay dau bi bo lo hoan toan: do duoc packets=0, flows=0.
        Doi dung moc nay thi packets=123, flows=22.
        """
        log_path = self.log_dir / "suricata.log"
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.process is not None and self.process.poll() is not None:
                return False  # tien trinh chet -> khong bao gio san sang
            try:
                if log_path.exists():
                    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                        if "Engine started" in f.read():
                            return True
            except Exception:
                pass
            time.sleep(poll)
        return False

    def start_live_capture(self, interface: str = "eth0") -> Path:
        """Start Suricata live network inspection on the specified interface."""
        eve_path = self.log_dir / "eve.json"
        if eve_path.exists():
            try:
                eve_path.unlink()
            except Exception:
                pass
        # Xoa suricata.log cu, neu khong wait_until_ready se thay moc "Engine started"
        # cua lan chay truoc va tuong engine da san sang.
        old_log = self.log_dir / "suricata.log"
        if old_log.exists():
            try:
                old_log.unlink()
            except Exception:
                pass

        # Prepare directory in WSL
        subprocess.run(["wsl", "-u", "root", "-d", self.wsl_distro, "--", "bash", "-c", f'mkdir -p "{self.wsl_log_dir}"'], check=True)

        # Suricata command.
        # flow-timeouts: mac dinh TCP established la 600 giay, nen tren giao dien realtime
        # luong chi hien ra sau khi ket noi dong hoac het 10 phut.
        # RANG BUOC: emergency-* phai NHO HON gia tri thuong cung loai. Neu khong,
        # Suricata tu choi va giu mac dinh (da tung bi loi nay: established=10 nhung
        # emergency-established=100 -> bi tu choi, timeout van 600 giay).
        cmd = [
            "wsl", "-u", "root", "-d", self.wsl_distro, "--", "bash", "-c",
            (f'suricata -i {interface} -l "{self.wsl_log_dir}" --runmode workers '
             f'--set flow-timeouts.tcp.established=10 '
             f'--set flow-timeouts.tcp.closed=10 '
             f'--set flow-timeouts.tcp.emergency-established=5 '
             f'--set flow-timeouts.tcp.emergency-closed=2 '
             f'--set flow-timeouts.udp.established=10 '
             f'--set flow-timeouts.udp.emergency-established=5 '
             f'--set flow-timeouts.icmp.established=10 '
             f'--set flow-timeouts.icmp.emergency-established=5')
        ]
        self.process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        )
        # Doi engine nap xong luat thay vi sleep co dinh. Khong cho duoc thi van tra ve
        # (monitor se khong thay gi), nhung ghi ro de nguoi dung biet.
        if not self.wait_until_ready():
            print("[!] Suricata chua bao 'Engine started' sau 60 giay. "
                  "Kiem tra: wsl -d kali-linux -- tail outputs/suricata_logs/suricata.log")
        return eve_path

    @staticmethod
    def format_time(seconds: float) -> str:
        """Format seconds into HH:MM:SS or MM:SS."""
        s = int(max(0, seconds))
        m, s = divmod(s, 60)
        h, m = divmod(m, 60)
        if h > 0:
            return f"{h:02d}:{m:02d}:{s:02d}"
        return f"{m:02d}:{s:02d}"

    @staticmethod
    def format_size(num_bytes: float) -> str:
        """Format bytes into readable B, KB, MB, or GB."""
        b = float(max(0, num_bytes))
        if b < 1024:
            return f"{b:.0f} B"
        elif b < 1024 * 1024:
            return f"{b / 1024:.1f} KB"
        elif b < 1024 * 1024 * 1024:
            return f"{b / (1024 * 1024):.1f} MB"
        else:
            return f"{b / (1024 * 1024 * 1024):.2f} GB"

    def analyze_pcap(self, pcap_path: str | Path, show_progress: bool = True,
                     isolate: bool = True) -> Path:
        """Run Suricata against an offline PCAP file and produce eve.json with live % and ETA.

        With ``isolate=True`` (the default) each PCAP writes to its own sub-directory
        ``<log_dir>/pcap_<stem>/``. Two evaluations running back to back therefore never
        overwrite each other's eve.json, which previously made a ground-truth join read a
        log produced from a different capture.
        """
        pcap_file = Path(pcap_path).resolve()
        if not pcap_file.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")

        total_bytes = pcap_file.stat().st_size
        total_mb = total_bytes / (1024 * 1024)

        run_dir = self.log_dir / f"pcap_{pcap_file.stem}" if isolate else self.log_dir
        run_dir.mkdir(parents=True, exist_ok=True)
        wsl_run_dir = self._win_to_wsl_path(str(run_dir))

        wsl_pcap = self._win_to_wsl_path(str(pcap_file))
        subprocess.run(["wsl", "-u", "root", "-d", self.wsl_distro, "--", "bash", "-c", f'mkdir -p "{wsl_run_dir}"'], check=True)

        eve_path = run_dir / "eve.json"
        stats_path = run_dir / "stats.log"
        for f in (eve_path, stats_path):
            if f.exists():
                try:
                    f.unlink()
                except Exception:
                    pass

        # Using -k none for fast capture replay and --set stats.interval=1 for real-time progress
        cmd = [
            "wsl", "-u", "root", "-d", self.wsl_distro, "--", "bash", "-c",
            f'suricata -k none --set stats.interval=1 -r "{wsl_pcap}" -l "{wsl_run_dir}"'
        ]

        t0 = time.time()
        self.process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        )

        t_first_packet = None
        last_bytes = 0
        last_pkts = 0
        last_alerts = 0
        bar_len = 24

        try:
            while self.process.poll() is None:
                time.sleep(0.5)
                if stats_path.exists():
                    try:
                        content = stats_path.read_text(encoding="utf-8", errors="ignore")
                        m_bytes = re.findall(r"decoder\.bytes\s*\|\s*Total\s*\|\s*(\d+)", content)
                        m_pkts = re.findall(r"decoder\.pkts\s*\|\s*Total\s*\|\s*(\d+)", content)
                        m_alerts = re.findall(r"detect\.alert\s*\|\s*Total\s*\|\s*(\d+)", content)
                        if m_bytes:
                            last_bytes = int(m_bytes[-1])
                        if m_pkts:
                            last_pkts = int(m_pkts[-1])
                        if m_alerts:
                            last_alerts = int(m_alerts[-1])
                    except Exception:
                        pass

                if show_progress:
                    elapsed = time.time() - t0
                    if last_bytes > 0:
                        if t_first_packet is None:
                            t_first_packet = time.time()
                        active_time = max(0.5, time.time() - t_first_packet)
                        pct = min(99.9, (last_bytes / max(total_bytes, 1)) * 100.0)
                        speed_bps = last_bytes / active_time
                        speed_mb = speed_bps / (1024 * 1024)
                        rem_bytes = max(0, total_bytes - last_bytes)
                        eta_sec = rem_bytes / max(speed_bps, 1.0)

                        filled = int(pct / 100.0 * bar_len)
                        bar = "█" * filled + "░" * (bar_len - filled)
                        curr_str = self.format_size(last_bytes)
                        total_str = self.format_size(total_bytes)
                        speed_str = f"{self.format_size(speed_bps)}/s"

                        prog_line = (
                            f"\r      [Quét PCAP] [{bar}] {pct:5.1f}% | "
                            f"{curr_str}/{total_str} ({speed_str}) | "
                            f"Đã chạy: {self.format_time(elapsed)} | "
                            f"Ước tính còn lại: {self.format_time(eta_sec)} | "
                            f"Pkts: {last_pkts:,} | Alerts: {last_alerts:,}"
                        )
                    else:
                        bar = "░" * bar_len
                        prog_line = (
                            f"\r      [Quét PCAP] [{bar}]   0.0% | "
                            f"Đang nạp luật Suricata & khởi động engine... | "
                            f"Đã chạy: {self.format_time(elapsed)}"
                        )

                    self.safe_write(prog_line)

            self.process.wait()
            # Read final stats once more
            if stats_path.exists():
                try:
                    content = stats_path.read_text(encoding="utf-8", errors="ignore")
                    m_bytes = re.findall(r"decoder\.bytes\s*\|\s*Total\s*\|\s*(\d+)", content)
                    m_pkts = re.findall(r"decoder\.pkts\s*\|\s*Total\s*\|\s*(\d+)", content)
                    m_alerts = re.findall(r"detect\.alert\s*\|\s*Total\s*\|\s*(\d+)", content)
                    if m_bytes:
                        last_bytes = int(m_bytes[-1])
                    if m_pkts:
                        last_pkts = int(m_pkts[-1])
                    if m_alerts:
                        last_alerts = int(m_alerts[-1])
                except Exception:
                    pass

            if self.process.returncode != 0 and last_bytes < total_bytes * 0.50:
                raise RuntimeError(
                    f"Quá trình quét PCAP chưa hoàn tất (mới đọc được {self.format_size(last_bytes)} / {self.format_size(total_bytes)}). Bỏ qua bóc tách dữ liệu không hoàn chỉnh!"
                )

            if show_progress:
                total_elapsed = time.time() - t0
                bar = "█" * bar_len
                total_str = self.format_size(total_bytes)
                final_line = (
                    f"\r      [Quét PCAP] [{bar}] 100.0% | "
                    f"{total_str} | "
                    f"Hoàn tất trong {self.format_time(total_elapsed)} | "
                    f"Pkts: {last_pkts:,} | Alerts: {last_alerts:,}\n"
                )
                self.safe_write(final_line)

        except KeyboardInterrupt:
            self.stop()
            print("\n      [!] Đã dừng tiến trình Suricata theo yêu cầu.")
            raise
        finally:
            self.process = None

        return eve_path

    def stop(self):
        """Stop the running Suricata process."""
        if self.process:
            try:
                # Terminate suricata in WSL
                subprocess.run(["wsl", "-u", "root", "-d", self.wsl_distro, "--", "pkill", "-f", "suricata"],
                               capture_output=True)
                self.process.terminate()
                self.process.wait(timeout=3)
            except Exception:
                pass
            self.process = None

    def tail_eve(self, eve_path: Path, poll_interval: float = 0.2,
                 from_end: bool = False) -> Generator[str, None, None]:
        """Generator that continuously yields new lines from eve.json as they are written.

        ``from_end=True`` chi dung cho che do LIVE: nhay toi cuoi file de khong phat lai
        su kien cu. Che do PCAP phai doc TU DAU, vi Suricata da ghi xong toan bo file
        truoc khi ham nay duoc goi.
        """
        # Wait until file is created
        while not eve_path.exists():
            time.sleep(poll_interval)

        with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
            if from_end:
                f.seek(0, 2)  # live: bo qua phan da co, chi doc su kien moi
            while True:
                line = f.readline()
                if line:
                    yield line
                else:
                    # No new line yet, check if process is still alive (or if batch PCAP finished)
                    if self.process is None or self.process.poll() is not None:
                        # Flush any remaining lines
                        for remaining in f:
                            yield remaining
                        break
                    time.sleep(poll_interval)

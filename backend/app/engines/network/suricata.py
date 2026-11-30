"""Cross-platform Suricata runner for offline PCAP analysis.

Modes
-----
native : ``suricata`` binary on PATH (the backend Docker image installs it).
wsl    : Windows host with Suricata inside WSL (original ``ids_core.suricata_engine`` flow).
off    : no Suricata — only ``eve.json`` analysis is available.
auto   : native if found, else WSL if ``wsl.exe`` exists, else off.
"""
from __future__ import annotations

import logging
import platform
import shutil
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)


class SuricataUnavailable(RuntimeError):
    pass


class SuricataRunner:
    def __init__(self, mode: str = "auto", rules_file: str | None = None, timeout: int = 900):
        self.rules_file = rules_file
        self.timeout = timeout
        self.mode = self._resolve(mode)

    @staticmethod
    def _resolve(mode: str) -> str:
        if mode != "auto":
            return mode
        if shutil.which("suricata"):
            return "native"
        if platform.system() == "Windows" and shutil.which("wsl"):
            return "wsl"
        return "off"

    @property
    def available(self) -> bool:
        return self.mode in ("native", "wsl")

    def version(self) -> str:
        try:
            if self.mode == "native":
                out = subprocess.run(["suricata", "-V"], capture_output=True, text=True, timeout=15)
                return (out.stdout or out.stderr).strip().splitlines()[0]
            if self.mode == "wsl":
                from .core.wsl_engine import SuricataEngine
                return SuricataEngine().get_version()
        except Exception as e:  # pragma: no cover - environment dependent
            return f"unavailable ({e})"
        return "disabled"

    def analyze_pcap(self, pcap: Path, out_dir: Path) -> Path:
        pcap, out_dir = Path(pcap), Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        if self.mode == "native":
            cmd = ["suricata", "-r", str(pcap), "-l", str(out_dir), "-k", "none",
                   "--set", "outputs.1.eve-log.enabled=yes"]
            if self.rules_file:
                cmd += ["-S", self.rules_file]
            log.info("suricata: %s", " ".join(cmd))
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
            eve = out_dir / "eve.json"
            if not eve.exists():
                raise RuntimeError(f"Suricata produced no eve.json (rc={proc.returncode}): {proc.stderr[-800:]}")
            return eve
        if self.mode == "wsl":
            from .core.wsl_engine import SuricataEngine
            engine = SuricataEngine(log_dir=out_dir)
            return Path(engine.analyze_pcap(pcap, show_progress=False, isolate=False))
        raise SuricataUnavailable(
            "Suricata is not available in this environment. Upload an eve.json instead, "
            "or run the backend image (it ships Suricata) / a host with Suricata in WSL.")

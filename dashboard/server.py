"""SOC Dashboard cho he thong Phat hien Xam nhap Mang (Hybrid NIDS).

Chi dung thu vien chuan cua Python.

API:
  GET  /                    giao dien SOC
  GET  /api/status          trang thai Suricata va model dang dung
  GET  /api/models          danh sach bundle co san
  GET  /api/samples         cac PCAP mau trong du an
  POST /api/upload_pcap     upload .pcap/.pcapng -> tra job_id
  POST /api/analyze_sample  phan tich mot PCAP mau trong du an
  GET  /api/job/<id>        trang thai va ket qua cua job
  GET  /api/alerts          canh bao live do monitor.py ghi
  GET  /api/stats           thong ke canh bao live
  POST /api/trigger_traffic sinh luu luong demo

Luong phan tich mot PCAP:
  file -> Suricata 8.0 (WSL) -> eve.json -> SuricataFlowAggregator (41 dac trung)
       -> Random Forest -> tuong quan voi canh bao luat -> ket qua tung luong
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import uuid
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ids_core import config as C
from ids_core.bundle import load_bundle, score_records
from ids_core.hybrid_detector import HybridDetector
from ids_core.suricata_engine import SuricataEngine
from ids_core.suricata_parser import SuricataFlowAggregator

PORT = 8088
DASHBOARD_DIR = Path(__file__).resolve().parent
ALERTS_FILE = C.OUT_DIR / "hybrid_alerts.jsonl"
UPLOAD_DIR = C.OUT_DIR / "uploads"
EXPORT_DIR = C.OUT_DIR / "exports"
MAX_UPLOAD_BYTES = 200 * 1024 * 1024
DEFAULT_MODEL = C.MODEL_DIR / "system_traffic_ids.joblib"
SAMPLE_DIRS = [ROOT / "data for ML", ROOT / "samples_pcap"]

JOBS = {}
JOBS_LOCK = threading.Lock()
ANALYSIS_LOCK = threading.Lock()


def job_set(job_id, **fields):
    with JOBS_LOCK:
        if job_id in JOBS:
            JOBS[job_id].update(fields)
        else:
            JOBS[job_id] = dict(fields)


def job_get(job_id):
    with JOBS_LOCK:
        row = JOBS.get(job_id)
        return dict(row) if row else None


def list_models():
    out = []
    for p in sorted(C.MODEL_DIR.glob("*.joblib")):
        try:
            b = load_bundle(p)
            out.append({
                "name": p.name,
                "threshold": round(float(b["threshold"]), 4),
                "policy": b.get("policy", ""),
                "source": b.get("source", ""),
                "classes": list(b.get("classes", [])),
            })
        except Exception:
            continue
    return out


def list_samples():
    out = []
    for base in SAMPLE_DIRS:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.pcap")):
            out.append({
                "name": p.name,
                "rel": str(p.relative_to(ROOT)).replace("\\", "/"),
                "mb": round(p.stat().st_size / 1024 / 1024, 2),
            })
    return out


def read_alerts(limit=200):
    if not ALERTS_FILE.exists():
        return []
    rows = []
    with open(ALERTS_FILE, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows[-limit:][::-1]


def compute_stats():
    alerts = read_alerts(limit=5000)
    stats = {"total_alerts": len(alerts), "by_fusion": {},
             "by_category": {}, "by_severity": {}}
    for a in alerts:
        for key, field, default in (
            ("by_fusion", "fusion_type", "UNKNOWN"),
            ("by_category", "ml_category", "normal"),
            ("by_severity", "final_severity", "MEDIUM"),
        ):
            k = a.get(field, default)
            stats[key][k] = stats[key].get(k, 0) + 1
    return stats


def parse_eve(eve_path):
    """Doc eve.json -> (records, DataFrame 41 dac trung)."""
    agg = SuricataFlowAggregator()
    records, rows = [], []
    with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            res = agg.ingest_line(line)
            if res is not None:
                rec, feat = res
                records.append(rec)
                rows.append(feat)
    return records, pd.DataFrame(rows)


def analyze_pcap(pcap_path, model_path, job_id):
    """Chay Suricata -> dac trung -> mo hinh -> ket qua tung luong.

    Tra ve dict tom tat. Ghi tien trinh vao JOBS de giao dien poll.
    """
    t0 = time.time()
    job_set(job_id, status="running", step="Suricata dang quet goi tin...", progress=10)

    engine = SuricataEngine()
    eve_path = engine.analyze_pcap(pcap_path, show_progress=False)

    job_set(job_id, step="Boc tach 41 dac trung tu eve.json...", progress=55)
    records, df = parse_eve(eve_path)

    if df.empty:
        job_set(job_id, status="done", progress=100,
                result={"error": "Khong co luong nao trong PCAP nay.",
                        "flows": 0, "elapsed": round(time.time() - t0, 1)})
        return

    job_set(job_id, step="Cham diem bang mo hinh...", progress=80)
    bundle = load_bundle(Path(model_path))
    scored = score_records(bundle, df)

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NORMAL": 4}
    flows = []
    for rec, (_, row) in zip(records, scored.iterrows()):
        has_sig = bool(rec.alert_signature)
        ml_alert = bool(row["alert"])
        if has_sig and ml_alert:
            fusion = "CORROBORATED"
        elif ml_alert:
            fusion = "ZERO_DAY"
        elif has_sig:
            fusion = "SIGNATURE"
        else:
            fusion = "BENIGN"

        flows.append({
            "time": time.strftime("%H:%M:%S", time.localtime(rec.timestamp)),
            "src": f"{rec.src_ip}:{rec.src_port}",
            "dst": f"{rec.dest_ip}:{rec.dest_port}",
            "proto": rec.proto.upper(),
            "service": rec.service,
            "flag": rec.flag,
            "bytes": int(rec.src_bytes) + int(rec.dst_bytes),
            "score": round(float(row["score"]), 4),
            "category": str(row["category"]),
            "severity": str(row["severity"]).upper(),
            "fusion": fusion,
            "signature": rec.alert_signature or "",
        })

    flows.sort(key=lambda f: (sev_rank.get(f["severity"], 4), -f["score"]))

    by_cat, by_fusion, by_sev = {}, {}, {}
    for f in flows:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
        by_fusion[f["fusion"]] = by_fusion.get(f["fusion"], 0) + 1
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    alerts = sum(1 for f in flows if f["fusion"] in ("CORROBORATED", "ZERO_DAY", "SIGNATURE"))

    # Xuat CSV day du (khong cat 300 dong) de mo bang Excel de quan sat.
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    csv_name = f"{job_id}_{Path(pcap_path).stem}.csv"
    csv_path = EXPORT_DIR / csv_name
    pd.DataFrame(flows).to_csv(csv_path, index=False, encoding="utf-8-sig")

    result = {
        "error": None,
        "flows": len(flows),
        "alerts": alerts,
        "benign": len(flows) - alerts,
        "alert_rate": round(alerts / max(len(flows), 1), 4),
        "by_category": by_cat,
        "by_fusion": by_fusion,
        "by_severity": by_sev,
        "threshold": round(float(bundle["threshold"]), 4),
        "model": Path(model_path).name,
        "pcap": Path(pcap_path).name,
        "elapsed": round(time.time() - t0, 1),
        "rows": flows[:300],
        "truncated": len(flows) > 300,
        "csv": csv_name,
    }
    job_set(job_id, status="done", step="Hoan tat", progress=100, result=result)


def start_job(pcap_path, model_path):
    job_id = uuid.uuid4().hex[:12]
    job_set(job_id, status="queued", step="Dang xep hang...", progress=0, result=None)

    def runner():
        try:
            with ANALYSIS_LOCK:
                analyze_pcap(pcap_path, model_path, job_id)
        except Exception as exc:
            job_set(job_id, status="error", progress=100,
                    step="Loi", result={"error": str(exc)})

    threading.Thread(target=runner, daemon=True).start()
    return job_id


# ------------------------------------------------------------------ live mode
LIVE = {
    "running": False,
    "interface": None,
    "started": None,
    "model": None,
    "events": [],
    "stats": {"flows": 0, "alerts": 0, "corroborated": 0, "zero_day": 0, "signature": 0, "by_category": {}},
    "error": None,
}
LIVE_LOCK = threading.Lock()
LIVE_STOP = threading.Event()
LIVE_THREAD = None
LIVE_MAX_EVENTS = 300

FUSION_MAP = {
    "CORROBORATED_ATTACK": "CORROBORATED",
    "ZERO_DAY_ANOMALY": "ZERO_DAY",
    "SIGNATURE_MATCH": "SIGNATURE",
    "BENIGN": "BENIGN",
}


def live_snapshot():
    with LIVE_LOCK:
        return {
            "running": LIVE["running"],
            "interface": LIVE["interface"],
            "started": LIVE["started"],
            "model": LIVE["model"],
            "error": LIVE["error"],
            "stats": dict(LIVE["stats"]),
            "events": list(LIVE["events"]),
        }


def _live_loop(interface, model_path):
    """Doc eve.json theo thoi gian thuc, cham diem tung luong, day vao LIVE."""
    try:
        detector = HybridDetector(bundle_path=Path(model_path))
        with LIVE_LOCK:
            LIVE["model"] = Path(model_path).name

        engine = SuricataEngine()
        eve_path = engine.start_live_capture(interface)
        agg = SuricataFlowAggregator()

        with LIVE_LOCK:
            LIVE["running"] = True
            LIVE["started"] = time.strftime("%H:%M:%S")

        # from_end=False: start_live_capture da xoa eve.json truoc khi chay Suricata,
        # nen moi dong trong file deu la su kien moi. Doc tu dau de khong bo mat cac
        # su kien Suricata ghi trong ~15 giay nap luat (do la khoang traffic dau tien).
        for line in engine.tail_eve(eve_path, from_end=False):
            if LIVE_STOP.is_set():
                break
            res = agg.ingest_line(line)
            if res is None:
                continue
            rec, feat = res
            alert = detector.evaluate_flow(rec, feat)
            d = alert.to_dict()
            fusion = FUSION_MAP.get(d["fusion_type"], "BENIGN")
            cat = str(d.get("ml_category", "normal"))

            with LIVE_LOCK:
                LIVE["stats"]["flows"] += 1
                LIVE["stats"]["by_category"][cat] = LIVE["stats"]["by_category"].get(cat, 0) + 1
                if fusion != "BENIGN":
                    LIVE["stats"]["alerts"] += 1
                    key = {"CORROBORATED": "corroborated", "ZERO_DAY": "zero_day",
                           "SIGNATURE": "signature"}.get(fusion)
                    if key:
                        LIVE["stats"][key] += 1
                    LIVE["events"].append({
                        "time": time.strftime("%H:%M:%S", time.localtime(d["timestamp"])),
                        "src": f'{d["src_ip"]}:{d["src_port"]}',
                        "dst": f'{d["dest_ip"]}:{d["dest_port"]}',
                        "proto": str(d["proto"]).upper(),
                        "service": d["service"],
                        "flag": d["flag"],
                        "bytes": int(d["src_bytes"]) + int(d["dst_bytes"]),
                        "score": round(float(d["ml_score"]), 4),
                        "category": d["ml_category"],
                        "severity": str(d["final_severity"]).upper(),
                        "fusion": fusion,
                        "signature": d.get("signature") or "",
                    })
                    if len(LIVE["events"]) > LIVE_MAX_EVENTS:
                        LIVE["events"] = LIVE["events"][-LIVE_MAX_EVENTS:]
    except Exception as exc:
        with LIVE_LOCK:
            LIVE["error"] = str(exc)
    finally:
        try:
            SuricataEngine().stop()
        except Exception:
            pass
        with LIVE_LOCK:
            LIVE["running"] = False
            LIVE["interface"] = None


def live_start(interface, model_path):
    global LIVE_THREAD
    if LIVE_THREAD is not None and LIVE_THREAD.is_alive():
        return {"error": "Dang giam sat roi. Bam Dung truoc."}
    LIVE_STOP.clear()
    with LIVE_LOCK:
        LIVE.update({"running": False, "interface": interface, "started": None,
                     "model": None, "events": [], "error": None,
                     "stats": {"flows": 0, "alerts": 0, "corroborated": 0,
                               "zero_day": 0, "signature": 0, "by_category": {}}})
    LIVE_THREAD = threading.Thread(target=_live_loop, args=(interface, model_path), daemon=True)
    LIVE_THREAD.start()
    return {"status": "starting", "interface": interface}


def live_stop():
    LIVE_STOP.set()
    try:
        SuricataEngine().stop()
    except Exception:
        pass
    with LIVE_LOCK:
        LIVE["running"] = False
    return {"status": "stopping"}


def list_interfaces():
    """Danh sach interface trong WSL, de chon khi bat dau giam sat."""
    import subprocess
    names = []
    distro = SuricataEngine().wsl_distro
    try:
        out = subprocess.run(["wsl", "-d", distro, "--", "ip", "-br", "link"],
                             capture_output=True, text=True, timeout=15)
        for line in (out.stdout or "").splitlines():
            parts = line.split()
            if parts:
                names.append(parts[0].rstrip(":"))
    except Exception:
        pass
    if not names:
        names = ["eth0", "lo"]
    return {"interfaces": names, "default": "eth0" if "eth0" in names else names[0]}


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASHBOARD_DIR), **kwargs)

    def log_message(self, fmt, *args):
        return

    def send_json(self, data, code=200):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/status":
            self.send_json({
                "suricata": SuricataEngine().get_version(),
                "rules": SuricataEngine().get_rules_count(),
                "model_default": DEFAULT_MODEL.name,
                "alerts_file": str(ALERTS_FILE),
            })
        elif path == "/api/models":
            self.send_json(list_models())
        elif path == "/api/samples":
            self.send_json(list_samples())
        elif path.startswith("/api/job/"):
            job_id = path.rsplit("/", 1)[-1]
            job = job_get(job_id)
            self.send_json(job or {"error": "job khong ton tai"}, 200 if job else 404)
        elif path == "/api/alerts":
            self.send_json(read_alerts())
        elif path == "/api/stats":
            self.send_json(compute_stats())
        elif path == "/api/live/events":
            self.send_json(live_snapshot())
        elif path == "/api/interfaces":
            self.send_json(list_interfaces())
        elif path.startswith("/download/"):
            name = path.rsplit("/", 1)[-1]
            if not name or "/" in name or "\\" in name or ".." in name:
                self.send_error(400, "Ten file khong hop le")
                return
            target = EXPORT_DIR / name
            if not target.is_file():
                self.send_error(404, "Khong tim thay file CSV")
                return
            payload = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)

        if path == "/api/upload_pcap":
            if length > MAX_UPLOAD_BYTES:
                self.send_json({"error": "File qua lon (gioi han 200 MB)."}, 413)
                return
            raw = self.rfile.read(length)
            ctype = self.headers.get("Content-Type", "")
            name = "upload.pcap"
            if "boundary=" in ctype:
                boundary = ctype.split("boundary=", 1)[1].strip().strip('"').encode()
                body = raw
                parts = body.split(b"--" + boundary)
                payload = None
                for part in parts:
                    if b"filename=" not in part:
                        continue
                    head, _, data = part.partition(b"\r\n\r\n")
                    fn = head.split(b"filename=", 1)[1].split(b"\r\n", 1)[0].strip(b'"').decode(
                        "utf-8", "replace")
                    name = Path(fn).name or name
                    payload = data.rstrip(b"\r\n")
                    break
                raw = payload
            if not raw:
                self.send_json({"error": "Khong nhan duoc du lieu file."}, 400)
                return

            UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            safe = "".join(c for c in name if c.isalnum() or c in "._-") or "upload.pcap"
            if not safe.lower().endswith((".pcap", ".pcapng", ".cap")):
                safe += ".pcap"
            target = UPLOAD_DIR / f"{uuid.uuid4().hex[:8]}_{safe}"
            target.write_bytes(raw)

            model = DEFAULT_MODEL
            if length and self.headers.get("X-Model"):
                cand = C.MODEL_DIR / self.headers["X-Model"]
                if cand.exists():
                    model = cand
            self.send_json({"job_id": start_job(target, model), "file": safe})

        elif path == "/api/analyze_sample":
            body = json.loads(self.rfile.read(length) or b"{}")
            rel = body.get("path", "")
            cand = (ROOT / rel).resolve()
            if not str(cand).startswith(str(ROOT)) or not cand.is_file():
                self.send_json({"error": "Duong dan PCAP khong hop le."}, 400)
                return
            model = C.MODEL_DIR / body.get("model", DEFAULT_MODEL.name)
            if not model.exists():
                model = DEFAULT_MODEL
            self.send_json({"job_id": start_job(cand, model), "file": cand.name})

        elif path == "/api/trigger_traffic":
            body = json.loads(self.rfile.read(length) or b"{}")
            scenario = body.get("scenario", "all")

            # Suricata can ~15 giay nap luat truoc khi bat goi. Neu sinh traffic ngay,
            # toan bo traffic roi vao khoang trong va bang realtime se trong tron.
            # Doi engine san sang roi moi ban, va chi bao "started" sau khi da ban.
            def fire():
                for _ in range(40):
                    snap = live_snapshot()
                    if snap.get("running"):
                        break
                    time.sleep(0.5)
                time.sleep(1)
                subprocess.Popen([sys.executable,
                                  str(ROOT / "3_monitoring" / "traffic_generator.py"), scenario])

            threading.Thread(target=fire, daemon=True).start()
            self.send_json({"status": "scheduled", "scenario": scenario,
                            "note": "se ban sau khi Suricata san sang (~15s)"})

        elif path == "/api/live/start":
            body = json.loads(self.rfile.read(length) or b"{}")
            iface = body.get("interface", "eth0")
            model = C.MODEL_DIR / body.get("model", DEFAULT_MODEL.name)
            if not model.exists():
                model = DEFAULT_MODEL
            self.send_json(live_start(iface, model))

        elif path == "/api/live/stop":
            self.send_json(live_stop())
        else:
            self.send_error(404, "Endpoint not found")


def run_server(port=PORT):
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    print(f"\n[+] SOC Dashboard dang chay tai: http://localhost:{port}")
    print(f"[+] Upload .pcap de phan tich, hoac chon PCAP mau trong danh sach.")
    print("[+] Ctrl+C de dung.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Da dung dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server(int(sys.argv[1]) if len(sys.argv) > 1 else PORT)

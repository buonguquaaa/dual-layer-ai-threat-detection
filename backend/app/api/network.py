"""Engine A endpoints: PCAP / EVE analysis jobs, samples and bundles."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import select

from app.api.deps import AsyncSession, SessionDep, StateDep, WriteAuth
from app.db.models import AnalysisJob, new_id
from app.schemas.api import AnalysisJobOut
from app.services.pipelines import run_network_job
from app.state import AppState

router = APIRouter(prefix="/api/v1/network", tags=["network"])
SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_name(name: str) -> str:
    return SAFE.sub("_", Path(name or "upload").name)[:120] or "upload"


async def _save_upload(st: AppState, up: UploadFile, job_id: str, allowed: tuple[str, ...]) -> Path:
    name = _safe_name(up.filename or "upload")
    if not name.lower().endswith(allowed):
        raise HTTPException(400, f"File must end with one of {allowed}")
    dest = st.settings.data_dir / "uploads" / f"{job_id}_{name}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    limit = st.settings.max_upload_mb * 1024 * 1024
    size = 0
    with open(dest, "wb") as fh:
        while chunk := await up.read(1 << 20):
            size += len(chunk)
            if size > limit:
                fh.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(413, f"Upload exceeds {st.settings.max_upload_mb} MB")
            fh.write(chunk)
    return dest


def _check_bundle(st: AppState, bundle: str) -> None:
    try:
        st.bundles.resolve(bundle)
    except (KeyError, FileNotFoundError) as e:
        raise HTTPException(400, str(e))


async def _create_job(session: AsyncSession, st: AppState, job_id: str, kind: str, path: Path, name: str, bundle: str):
    job = AnalysisJob(id=job_id, kind=kind, source_name=name, bundle=bundle, status="queued")
    session.add(job)
    await session.commit()
    st.spawn(run_network_job(st, job_id, path, kind, bundle), f"network-job-{job_id}")
    return AnalysisJobOut.model_validate(job)


@router.post("/analyze-pcap", response_model=AnalysisJobOut, status_code=202, dependencies=[WriteAuth])
async def analyze_pcap(file: UploadFile | None = File(default=None), sample: str | None = Form(default=None),
                       bundle: str = Form(default="fpr02"), session: AsyncSession = SessionDep, st: AppState = StateDep):
    if not st.suricata.available:
        raise HTTPException(503, f"Suricata not available (mode={st.suricata.mode}). Use /analyze-eve instead.")
    _check_bundle(st, bundle)
    job_id = new_id()
    if file is not None:
        path, name = await _save_upload(st, file, job_id, (".pcap", ".pcapng", ".cap")), file.filename or "upload.pcap"
    elif sample:
        path, name = _sample_path(st, sample, (".pcap", ".pcapng")), sample
    else:
        raise HTTPException(400, "Provide a file or a sample name")
    return await _create_job(session, st, job_id, "pcap", path, name, bundle)


@router.post("/analyze-eve", response_model=AnalysisJobOut, status_code=202, dependencies=[WriteAuth])
async def analyze_eve(file: UploadFile | None = File(default=None), sample: str | None = Form(default=None),
                      bundle: str = Form(default="fpr02"), session: AsyncSession = SessionDep, st: AppState = StateDep):
    _check_bundle(st, bundle)
    job_id = new_id()
    if file is not None:
        path, name = await _save_upload(st, file, job_id, (".json", ".jsonl", ".eve")), file.filename or "eve.json"
    elif sample:
        path, name = _sample_path(st, sample, (".json",)), sample
    else:
        raise HTTPException(400, "Provide a file or a sample name")
    return await _create_job(session, st, job_id, "eve", path, name, bundle)


def _sample_path(st: AppState, sample: str, exts: tuple[str, ...]) -> Path:
    root = st.settings.network_samples_dir.resolve()
    p = (root / _safe_name(sample)).resolve()
    if p.parent != root or not p.exists() or not p.name.lower().endswith(exts):
        raise HTTPException(404, f"Sample '{sample}' not found")
    return p


SAMPLE_INFO = {
    "cve_2021_44228_log4shell": "CVE-2021-44228 (Log4Shell) THẬT — khai thác trong lab riêng (xem github.com/buonguquaaa/soc-home-lab/lab-04), rule tự viết đã kiểm chứng trên PCAP thật",
    "cve_2021_41773_apache_rce": "CVE-2021-41773 + CVE-2021-42013 (Apache path traversal/RCE + bypass vá) THẬT — RCE thật (id, uname, /etc/passwd), xem github.com/buonguquaaa/soc-home-lab/lab-04",
    "ssh_bruteforce": "Dò mật khẩu SSH (chữ ký ET SCAN Potential SSH Scan) — được RF xác nhận (R2L)",
    "neutrino_exploit_kit": "Exploit kit Neutrino tải mã độc qua trình duyệt (malware-traffic-analysis)",
    "blackhole_exploit_kit": "Exploit kit Blackhole + chứng chỉ SSL nằm trong blacklist C2",
    "ctu13_donbot_botnet": "CTU-13: botnet spam Donbot (kiểu zero-day: ít chữ ký, RF vẫn bắt được)",
    "ctu13_neris_botnet": "CTU-13 kịch bản 1: botnet IRC/spam Neris",
    "ctu13_benign": "CTU-13 traffic nền bình thường (kiểm tra báo nhầm)",
    "cic2017_monday_benign": "CIC-IDS2017 thứ Hai — traffic bình thường",
    "cic2017_friday_ddos_portscan": "CIC-IDS2017 thứ Sáu — DDoS / quét cổng",
    "03_port_scan": "PCAP quét cổng nhỏ (cần Suricata)",
    "04_syn_flood": "PCAP SYN flood nhỏ (cần Suricata)",
    "05_ssh_bruteforce": "PCAP dò mật khẩu SSH (cần Suricata)",
    "08_mixed": "PCAP hỗn hợp nhiều kiểu tấn công (cần Suricata)",
}


@router.get("/samples")
async def samples(st: AppState = StateDep):
    root = st.settings.network_samples_dir
    out = []
    if root.exists():
        for p in sorted(root.iterdir()):
            if p.suffix.lower() in (".json", ".pcap", ".pcapng"):
                key = p.name.replace("_eve.json", "").replace(".pcap", "")
                out.append({"name": p.name, "kind": "pcap" if p.suffix.lower() != ".json" else "eve",
                            "size_bytes": p.stat().st_size, "description": SAMPLE_INFO.get(key, ""),
                            "runnable": p.suffix.lower() == ".json" or st.suricata.available})
    return {"samples": out, "suricata_mode": st.suricata.mode}


@router.get("/bundles")
async def bundles(st: AppState = StateDep):
    return {"default": st.settings.network_default_bundle,
            "bundles": [{"name": b.name, "file": b.path.name, "available": b.available} for b in st.bundles.list()]}


@router.get("/jobs", response_model=list[AnalysisJobOut])
async def jobs(session: AsyncSession = SessionDep, limit: int = Query(default=30, le=200)):
    rows = (await session.execute(select(AnalysisJob).order_by(AnalysisJob.created_at.desc()).limit(limit))).scalars().all()
    return [AnalysisJobOut.model_validate(r) for r in rows]


@router.get("/jobs/{job_id}", response_model=AnalysisJobOut)
async def job(job_id: str, session: AsyncSession = SessionDep):
    j = await session.get(AnalysisJob, job_id)
    if not j:
        raise HTTPException(404, "job not found")
    return AnalysisJobOut.model_validate(j)


@router.get("/jobs/{job_id}/flows")
async def job_flows(job_id: str, session: AsyncSession = SessionDep, limit: int = Query(default=500, le=5000),
                    only_flagged: bool = False):
    import pandas as pd
    j = await session.get(AnalysisJob, job_id)
    if not j or not j.flows_csv or not Path(j.flows_csv).exists():
        raise HTTPException(404, "no flow table for this job")
    df = pd.read_csv(j.flows_csv, keep_default_na=False)
    if only_flagged:
        df = df[df["fusion_type"] != "BENIGN"]
    df = df.sort_values("threat_score", ascending=False)
    return {"total": int(len(df)), "rows": df.head(limit).to_dict(orient="records")}


@router.get("/jobs/{job_id}/flows.csv")
async def job_flows_csv(job_id: str, session: AsyncSession = SessionDep):
    j = await session.get(AnalysisJob, job_id)
    if not j or not j.flows_csv or not Path(j.flows_csv).exists():
        raise HTTPException(404, "no flow table for this job")
    return FileResponse(j.flows_csv, media_type="text/csv", filename=f"flows_{_safe_name(j.source_name)}_{job_id[:8]}.csv")

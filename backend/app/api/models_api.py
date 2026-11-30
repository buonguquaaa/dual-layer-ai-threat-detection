"""Model health: Web ONNX ensemble + Network Hybrid NIDS bundles, retraining."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from sqlalchemy import func, select

from app.api.deps import AsyncSession, SessionDep, StateDep, WriteAuth
from app.db.models import AnalysisJob, ModelRun, ThreatEvent
from app.ml.train import GATE, load_metadata
from app.schemas.api import RetrainIn, RetrainOut
from app.services.pipelines import LABEL_MAP, run_retrain
from app.state import AppState

router = APIRouter(prefix="/api/v1/models", tags=["models"])


@router.get("/status")
async def status(session: AsyncSession = SessionDep, st: AppState = StateDep):
    meta = load_metadata(st.settings.web_model_dir) or {}
    labels = dict((await session.execute(
        select(ThreatEvent.triage_status, func.count()).where(ThreatEvent.layer == "web_http",
                                                               ThreatEvent.triage_status.in_(list(LABEL_MAP)))
        .group_by(ThreatEvent.triage_status))).all())
    runs = (await session.execute(select(ModelRun).order_by(ModelRun.created_at.desc()).limit(10))).scalars().all()

    network = []
    for b in st.bundles.list():
        if not b.available:
            network.append({"name": b.name, "available": False})
            continue
        try:
            info = st.bundles.describe(b.name)
        except Exception as e:
            info = {"name": b.name, "error": str(e)}
        info["available"] = True
        network.append(info)
    jobs = (await session.execute(select(AnalysisJob).where(AnalysisJob.status == "done")
                                  .order_by(AnalysisJob.created_at.desc()).limit(15))).scalars().all()
    drift = [{"job_id": j.id, "source": j.source_name, "bundle": j.bundle, "created_at": j.created_at.isoformat(),
              "flows": (j.summary or {}).get("flows"), **((j.summary or {}).get("drift") or {})}
             for j in jobs if (j.summary or {}).get("drift")]

    return {
        "web": {
            "loaded": st.web.ensemble is not None,
            "version": meta.get("version"), "created": meta.get("created"), "trigger": meta.get("trigger"),
            "weights": meta.get("weights"), "weights_mode": meta.get("weights_mode", "fixed"),
            "blend_threshold": meta.get("blend_threshold"), "fpr_budget": meta.get("fpr_budget"), "metrics": meta.get("metrics"), "gate": meta.get("gate") or GATE,
            "dataset": meta.get("dataset"), "splits": meta.get("splits"), "n_features": len(meta.get("feature_names", [])),
            "feature_names": meta.get("feature_names", []),
            "feedback_labels": {"true_positive": labels.get("TRUE_POSITIVE", 0), "false_positive": labels.get("FALSE_POSITIVE", 0)},
            "rules": st.web.rules.catalogue(), "geoip_mode": st.web.geo.mode,
            "window_backend": type(st.web.window).__name__,
            "runs": [{"id": r.id, "created_at": r.created_at.isoformat(), "status": r.status, "version": r.version,
                      "trigger": r.trigger, "n_feedback_labels": r.n_feedback_labels, "message": r.message,
                      "f1": (r.metrics or {}).get("ensemble", {}).get("f1"),
                      "pr_auc": (r.metrics or {}).get("ensemble", {}).get("pr_auc")} for r in runs],
            "retrain_running": st.retrain_lock.locked(),
        },
        "network": {"bundles": network, "default_bundle": st.settings.network_default_bundle,
                    "suricata": {"mode": st.suricata.mode, "available": st.suricata.available},
                    "drift_history": drift,
                    "psi_levels": {"stable": "< 0.10", "moderate": "0.10 – 0.25", "major": "> 0.25"}},
    }


@router.post("/retrain", response_model=RetrainOut, status_code=202, dependencies=[WriteAuth])
async def retrain(body: RetrainIn | None = None, session: AsyncSession = SessionDep, st: AppState = StateDep):
    body = body or RetrainIn()
    if st.retrain_lock.locked():
        raise HTTPException(409, "A retraining run is already in progress")
    n = (await session.execute(select(func.count()).select_from(ThreatEvent).where(
        ThreatEvent.layer == "web_http", ThreatEvent.triage_status.in_(list(LABEL_MAP))))).scalar_one()
    if body.include_feedback and n < body.min_feedback:
        raise HTTPException(400, f"Only {n} analyst labels available (min_feedback={body.min_feedback})")
    run = ModelRun(trigger="analyst_feedback", status="running", n_feedback_labels=int(n) if body.include_feedback else 0)
    session.add(run)
    await session.commit()
    st.spawn(run_retrain(st, run.id, body.include_feedback, body.seed), f"retrain-{run.id}")
    return RetrainOut(run_id=run.id, status="running", feedback_labels=run.n_feedback_labels,
                      message="Retraining started (synthetic/CSIC base + analyst labels, IP-grouped split, validation gate).")


@router.get("/runs/{run_id}")
async def run_status(run_id: str, session: AsyncSession = SessionDep):
    r = await session.get(ModelRun, run_id)
    if not r:
        raise HTTPException(404, "run not found")
    return {"id": r.id, "status": r.status, "version": r.version, "metrics": r.metrics, "message": r.message,
            "n_feedback_labels": r.n_feedback_labels, "created_at": r.created_at, "finished_at": r.finished_at}

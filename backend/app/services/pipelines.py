"""Glue between engines and storage: web batches, network analysis jobs, retraining."""
from __future__ import annotations

import asyncio
import logging
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select, update

from app.db.models import AnalysisJob, ModelRun, ThreatEvent  # noqa: F401
from app.db.session import sessionmaker
from app.engines.network.analyzer import analyze_eve, incident_to_event
from app.engines.web.log_parser import HttpRequest
from app.services.events import bump_counter, store_events
from app.state import AppState

log = logging.getLogger(__name__)


# ------------------------------------------------------------------------------- web
def _group_key(d) -> tuple:
    return (d.req.source_ip, d.category, d.detection_type)


async def process_http_batch(st: AppState, reqs: list[HttpRequest], return_detections: bool = False) -> dict:
    """Score a batch, then *group* alerts: repeated hits with the same (source IP, category, detection type)
    within ``alert_group_seconds`` update one incident (occurrences, max score, sample URIs) instead of
    creating hundreds of near-identical events — e.g. a 150-request flood becomes one RATE_ANOMALY incident."""
    dets = await st.web.analyze_batch(reqs)
    keep = [d for d in dets if d.threat_score >= st.settings.web_store_threshold or d.rules]
    sev = Counter(d.severity for d in keep)
    groups: dict[tuple, list] = {}
    for d in keep:
        groups.setdefault(_group_key(d), []).append(d)

    now = datetime.now(timezone.utc).timestamp()
    window = st.settings.alert_group_seconds
    new_events, new_keys, merged, event_of = [], [], 0, {}
    async with sessionmaker()() as s:
        for key, ds in groups.items():
            best = max(ds, key=lambda x: x.threat_score)
            cached = st.web_groups.get(key)
            ev = None
            if cached and now - cached[1] <= window:
                ev = await s.get(ThreatEvent, cached[0])
            if ev is not None:
                raw = dict(ev.raw_details or {})
                raw["occurrences"] = int(raw.get("occurrences", 1)) + len(ds)
                raw["sample_uris"] = (raw.get("sample_uris", []) + [x.req.uri[:200] for x in ds])[-10:]
                raw["last_seen"] = best.req.timestamp.isoformat()
                if best.threat_score > ev.threat_score:
                    fresh = best.to_event()
                    raw.update({k: v for k, v in fresh["raw_details"].items()})
                    ev.threat_score, ev.severity = fresh["threat_score"], fresh["severity"]
                    ev.http_uri, ev.http_status, ev.mitre = fresh["http_uri"], fresh["http_status"], fresh["mitre"]
                ev.raw_details = raw
                ev.summary = best.to_event()["summary"] + f" (×{raw['occurrences']})"
                st.web_groups[key] = (ev.id, now)
                merged += len(ds)
                for x in ds:
                    event_of[id(x)] = ev.id
            else:
                e = best.to_event()
                e["raw_details"].update(occurrences=len(ds), sample_uris=[x.req.uri[:200] for x in ds][-10:],
                                        first_seen=min(x.req.timestamp for x in ds).isoformat(),
                                        last_seen=best.req.timestamp.isoformat())
                if len(ds) > 1:
                    e["summary"] += f" (×{len(ds)})"
                new_events.append(e)
                new_keys.append((key, ds))
        await s.commit()
        rows, published = await store_events(s, new_events, st.bus, st.settings.alert_min_severity)
        for row, (key, ds) in zip(rows, new_keys):
            st.web_groups[key] = (row.id, now)
            for x in ds:
                event_of[id(x)] = row.id
        await bump_counter(s, "web_http", len(dets), len(keep))
    if len(st.web_groups) > 20000:   # bound memory
        cutoff = now - window
        for k in [k for k, (_, t) in st.web_groups.items() if t < cutoff]:
            del st.web_groups[k]
    st.web_counters["requests"] += len(dets)
    st.web_counters["stored"] += len(rows)
    out = {"scored": len(dets), "stored": len(rows), "grouped": merged, "alerts_published": published,
           "by_severity": dict(sev)}
    if return_detections:
        ids = event_of
        out["detections"] = [{
            "event_id": ids.get(id(d)), "source_ip": d.req.source_ip, "method": d.req.method, "uri": d.req.uri[:200],
            "status": d.req.status, "threat_score": round(d.threat_score, 4), "severity": d.severity,
            "detection_type": d.detection_type, "category": d.category,
            "ml_score": None if d.ml_score is None else round(d.ml_score, 4),
            "components": {k: round(v, 4) for k, v in d.components.items() if k in ("ae", "rf", "if")},
            "rules": [r["name"] for r in d.rules], "mitre": [m["id"] for m in d.mitre],
        } for d in dets]
    return out


# ------------------------------------------------------------------------------- network
async def run_network_job(st: AppState, job_id: str, path: Path, kind: str, bundle: str) -> None:
    loop = asyncio.get_running_loop()
    async with sessionmaker()() as s:
        await s.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(status="running"))
        await s.commit()
    try:
        eve = path
        if kind == "pcap":
            out_dir = st.settings.data_dir / "suricata" / job_id
            eve = await loop.run_in_executor(st.executor, st.suricata.analyze_pcap, path, out_dir)
        res = await loop.run_in_executor(st.executor, analyze_eve, st.bundles, bundle, Path(eve))
        csv_path = st.settings.data_dir / "jobs" / f"{job_id}_flows.csv"
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        if len(res.flows):
            await loop.run_in_executor(st.executor, lambda: res.flows.to_csv(csv_path, index=False))
        events = [incident_to_event(i) for i in res.incidents]
        async with sessionmaker()() as s:
            rows, published = await store_events(s, events, st.bus, st.settings.alert_min_severity, job_id=job_id)
            await bump_counter(s, "network", res.summary.get("flows", 0), res.summary.get("incidents", 0))
            summary = {**res.summary, "events_stored": len(rows), "alerts_published": published}
            await s.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(
                status="done", finished_at=datetime.now(timezone.utc), summary=summary,
                flows_csv=str(csv_path) if len(res.flows) else None))
            await s.commit()
        await st.bus.publish({"type": "job", "id": job_id, "status": "done", "summary": {
            k: summary.get(k) for k in ("flows", "incidents", "fusion_counts", "severity_counts")}})
    except Exception as e:
        log.exception("network job %s failed", job_id)
        async with sessionmaker()() as s:
            await s.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(
                status="failed", error=str(e)[:2000], finished_at=datetime.now(timezone.utc)))
            await s.commit()
        await st.bus.publish({"type": "job", "id": job_id, "status": "failed", "error": str(e)[:300]})


# ------------------------------------------------------------------------------- retrain
def _csic(st: AppState):
    p = st.settings.csic_path
    return p if p and p.exists() and any(p.glob("*.txt")) or (p and p.is_file()) else None


LABEL_MAP = {"TRUE_POSITIVE": 1, "FALSE_POSITIVE": 0}


async def collect_feedback() -> list[tuple[dict, int, str]]:
    async with sessionmaker()() as s:
        rows = (await s.execute(select(ThreatEvent.id, ThreatEvent.triage_status, ThreatEvent.raw_details).where(
            ThreatEvent.layer == "web_http", ThreatEvent.triage_status.in_(list(LABEL_MAP))))).all()
    out = []
    for eid, status, raw in rows:
        feats = (raw or {}).get("features")
        if feats:
            out.append((feats, LABEL_MAP[status], eid))
    return out


async def run_retrain(st: AppState, run_id: str, include_feedback: bool, seed: int) -> None:
    from app.ml.train import train
    loop = asyncio.get_running_loop()
    async with st.retrain_lock:
        fb = await collect_feedback() if include_feedback else []
        try:
            res = await loop.run_in_executor(
                st.executor, lambda: train(st.settings.web_model_dir, seed=seed, trigger="analyst_feedback", csic_path=_csic(st),
                                           weights=st.settings.ensemble_weights,
                                           feedback=[(f, y) for f, y, _ in fb]))
            if res["promoted"]:
                st.web.reload()
            status = "promoted" if res["promoted"] else "rejected"
            msg = ("Validation gate passed — new model is live." if res["promoted"]
                   else f"Validation gate failed — previous model kept. Gate: {res['gate']}")
            async with sessionmaker()() as s:
                await s.execute(update(ModelRun).where(ModelRun.id == run_id).values(
                    status=status, version=res["version"], metrics=res["metrics"] | {"gate": res["gate"]},
                    n_feedback_labels=len(fb), message=msg, finished_at=datetime.now(timezone.utc)))
                if res["promoted"] and fb:
                    await s.execute(update(ThreatEvent).where(ThreatEvent.id.in_([e for *_, e in fb]))
                                    .values(label_used_for_training=True))
                await s.commit()
            await st.bus.publish({"type": "model", "run_id": run_id, "status": status, "version": res["version"],
                                  "f1": res["metrics"]["ensemble"]["f1"], "pr_auc": res["metrics"]["ensemble"]["pr_auc"]})
        except Exception as e:
            log.exception("retrain failed")
            async with sessionmaker()() as s:
                await s.execute(update(ModelRun).where(ModelRun.id == run_id).values(
                    status="failed", message=str(e)[:2000], finished_at=datetime.now(timezone.utc)))
                await s.commit()

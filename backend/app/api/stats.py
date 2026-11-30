"""Aggregates for the overview dashboard, split by layer and combined."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query
from sqlalchemy import case, func, select

from app.api.deps import AsyncSession, SessionDep
from app.db.models import ThreatEvent, TrafficCounter

router = APIRouter(prefix="/api/v1", tags=["stats"])
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@router.get("/stats")
async def stats(session: AsyncSession = SessionDep, hours: int = Query(default=24 * 30, ge=1, le=24 * 365)):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    base = ThreatEvent.created_at >= since

    rows = (await session.execute(select(ThreatEvent.layer, ThreatEvent.severity, func.count())
                                  .where(base).group_by(ThreatEvent.layer, ThreatEvent.severity))).all()
    by_layer: dict = {l: {"total": 0, "by_severity": {s: 0 for s in SEVS}} for l in ("network", "web_http")}
    for layer, sev, n in rows:
        by_layer.setdefault(layer, {"total": 0, "by_severity": {s: 0 for s in SEVS}})
        by_layer[layer]["total"] += n
        by_layer[layer]["by_severity"][sev] = by_layer[layer]["by_severity"].get(sev, 0) + n
    combined = {s: sum(v["by_severity"].get(s, 0) for v in by_layer.values()) for s in SEVS}

    triage = dict((await session.execute(select(ThreatEvent.triage_status, func.count()).where(base)
                                         .group_by(ThreatEvent.triage_status))).all())

    ip_rows = (await session.execute(
        select(ThreatEvent.source_ip, func.count(), func.max(ThreatEvent.threat_score),
               func.sum(case((ThreatEvent.layer == "network", 1), else_=0)),
               func.sum(case((ThreatEvent.layer == "web_http", 1), else_=0)), func.max(ThreatEvent.country))
        .where(base, ThreatEvent.source_ip.is_not(None)).group_by(ThreatEvent.source_ip)
        .order_by(func.count().desc()).limit(10))).all()
    top_ips = [{"source_ip": ip, "events": n, "max_score": round(float(mx or 0), 3), "network": int(nw or 0),
                "web_http": int(wb or 0), "country": c, "both_layers": bool(nw) and bool(wb)}
               for ip, n, mx, nw, wb, c in ip_rows]

    mitre_rows = (await session.execute(
        select(ThreatEvent.mitre_tactic, ThreatEvent.mitre_technique, ThreatEvent.layer, func.count())
        .where(base, ThreatEvent.mitre_technique.is_not(None))
        .group_by(ThreatEvent.mitre_tactic, ThreatEvent.mitre_technique, ThreatEvent.layer))).all()
    tactics: dict = {}
    techniques: dict = {}
    for tac, tech, layer, n in mitre_rows:
        t = tactics.setdefault(tac, {"tactic": tac, "network": 0, "web_http": 0, "total": 0})
        t[layer] += n
        t["total"] += n
        techniques[tech] = techniques.get(tech, 0) + n
    cats = (await session.execute(select(ThreatEvent.layer, ThreatEvent.category, func.count()).where(base)
                                  .group_by(ThreatEvent.layer, ThreatEvent.category).order_by(func.count().desc()).limit(20))).all()

    # hourly timeline (last 48 h) per layer — computed in Python for DB portability
    since_tl = datetime.now(timezone.utc) - timedelta(hours=48)
    tl_rows = (await session.execute(select(ThreatEvent.created_at, ThreatEvent.layer)
                                     .where(ThreatEvent.created_at >= since_tl))).all()
    buckets: dict = {}
    for ts, layer in tl_rows:
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        k = ts.replace(minute=0, second=0, microsecond=0).isoformat()
        b = buckets.setdefault(k, {"bucket": k, "network": 0, "web_http": 0})
        b[layer] += 1
    traffic = (await session.execute(select(TrafficCounter.layer, func.sum(TrafficCounter.total), func.sum(TrafficCounter.flagged))
                                     .where(TrafficCounter.bucket >= since).group_by(TrafficCounter.layer))).all()

    return {
        "window_hours": hours,
        "total_events": sum(v["total"] for v in by_layer.values()),
        "by_layer": by_layer,
        "combined_by_severity": combined,
        "triage": {k: triage.get(k, 0) for k in ("NEW", "INVESTIGATING", "TRUE_POSITIVE", "FALSE_POSITIVE")},
        "top_attackers": top_ips,
        "mitre_tactics": sorted(tactics.values(), key=lambda x: -x["total"]),
        "mitre_techniques": [{"technique": k, "count": v} for k, v in sorted(techniques.items(), key=lambda x: -x[1])],
        "top_categories": [{"layer": l, "category": c, "count": n} for l, c, n in cats],
        "timeline": sorted(buckets.values(), key=lambda x: x["bucket"]),
        "traffic": {l: {"scored": int(t or 0), "flagged": int(f or 0)} for l, t, f in traffic},
    }

"""Threat listing, detail, triage and incident report export."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy import func, select

from app.api.deps import AsyncSession, SessionDep, StateDep, WriteAuth
from app.db.models import ThreatEvent
from app.schemas.api import LayerT, SeverityT, ThreatEventDetail, ThreatEventOut, ThreatPage, TriageT, TriageUpdate
from app.services.events import get_event
from app.services.reports import build_report, to_markdown
from app.state import AppState

router = APIRouter(prefix="/api/v1/threats", tags=["threats"])


@router.get("", response_model=ThreatPage)
async def list_threats(
    session: AsyncSession = SessionDep,
    layer: LayerT | None = None,
    severity: list[SeverityT] | None = Query(default=None),
    triage_status: list[TriageT] | None = Query(default=None),
    source_ip: str | None = None,
    category: str | None = None,
    mitre_technique: str | None = None,
    job_id: str | None = None,
    q: str | None = Query(default=None, max_length=200, description="substring of summary / URI"),
    since: datetime | None = None,
    min_score: float | None = Query(default=None, ge=0, le=1),
    sort: str = Query(default="-event_time", pattern="^-?(event_time|threat_score|created_at)$"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    stmt = select(ThreatEvent)
    if layer:
        stmt = stmt.where(ThreatEvent.layer == layer)
    if severity:
        stmt = stmt.where(ThreatEvent.severity.in_(severity))
    if triage_status:
        stmt = stmt.where(ThreatEvent.triage_status.in_(triage_status))
    if source_ip:
        stmt = stmt.where(ThreatEvent.source_ip == source_ip)
    if category:
        stmt = stmt.where(ThreatEvent.category == category)
    if mitre_technique:
        stmt = stmt.where(ThreatEvent.mitre_technique == mitre_technique)
    if job_id:
        stmt = stmt.where(ThreatEvent.job_id == job_id)
    if since:
        stmt = stmt.where(ThreatEvent.event_time >= since)
    if min_score is not None:
        stmt = stmt.where(ThreatEvent.threat_score >= min_score)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(ThreatEvent.summary.ilike(like) | ThreatEvent.http_uri.ilike(like))
    total = (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    col = getattr(ThreatEvent, sort.lstrip("-"))
    stmt = stmt.order_by(col.desc() if sort.startswith("-") else col.asc(), ThreatEvent.id).limit(limit).offset(offset)
    items = (await session.execute(stmt)).scalars().all()
    return ThreatPage(items=[ThreatEventOut.model_validate(i) for i in items], total=total, limit=limit, offset=offset)


@router.get("/{event_id}", response_model=ThreatEventDetail)
async def get_threat(event_id: str, session: AsyncSession = SessionDep):
    ev = await get_event(session, event_id)
    if not ev:
        raise HTTPException(404, "event not found")
    return ThreatEventDetail.model_validate(ev)


@router.patch("/{event_id}/triage", response_model=ThreatEventOut, dependencies=[WriteAuth])
async def triage(event_id: str, body: TriageUpdate, session: AsyncSession = SessionDep, st: AppState = StateDep):
    ev = await get_event(session, event_id)
    if not ev:
        raise HTTPException(404, "event not found")
    ev.triage_status = body.status
    if body.analyst_notes is not None:
        ev.analyst_notes = body.analyst_notes
    ev.triaged_by = body.analyst or ev.triaged_by or "analyst"
    ev.triaged_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(ev)
    await st.bus.publish({"type": "triage", "id": ev.id, "triage_status": ev.triage_status})
    return ThreatEventOut.model_validate(ev)


@router.get("/{event_id}/report")
async def report(event_id: str, format: str = Query(default="markdown", pattern="^(markdown|json)$"),
                 session: AsyncSession = SessionDep):
    ev = await get_event(session, event_id)
    if not ev:
        raise HTTPException(404, "event not found")
    rep = await build_report(session, ev)
    fname = f"incident_{ev.id[:8]}_{ev.layer}"
    if format == "json":
        return Response(json.dumps(rep, indent=2, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.json"'})
    return PlainTextResponse(to_markdown(rep), media_type="text/markdown",
                             headers={"Content-Disposition": f'attachment; filename="{fname}.md"'})

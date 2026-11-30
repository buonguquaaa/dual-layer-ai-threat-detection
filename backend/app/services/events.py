"""Persist detections from either engine, keep traffic counters and push live alerts."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SEVERITY_RANK, ThreatEvent, TrafficCounter
from app.services.alert_bus import AlertBus

log = logging.getLogger(__name__)


def _bucket(ts: datetime | None = None) -> datetime:
    ts = ts or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


def alert_payload(ev: ThreatEvent) -> dict:
    return {
        "type": "threat", "id": ev.id, "layer": ev.layer, "severity": ev.severity, "threat_score": ev.threat_score,
        "detection_type": ev.detection_type, "category": ev.category, "source_ip": ev.source_ip,
        "dest_ip": ev.dest_ip, "dest_port": ev.dest_port, "http_method": ev.http_method,
        "http_uri": (ev.http_uri or "")[:300] or None, "mitre_technique": ev.mitre_technique,
        "mitre_tactic": ev.mitre_tactic, "summary": ev.summary,
        "event_time": ev.event_time.isoformat() if ev.event_time else None,
        "created_at": ev.created_at.isoformat() if ev.created_at else None, "triage_status": ev.triage_status,
    }


async def store_events(session: AsyncSession, events: list[dict], bus: AlertBus | None, min_severity: str = "MEDIUM",
                       job_id: str | None = None) -> tuple[list[ThreatEvent], int]:
    rows = []
    now = datetime.now(timezone.utc)
    for e in events:
        et = e.get("event_time") or now
        if isinstance(et, datetime) and et.tzinfo is None:
            et = et.replace(tzinfo=timezone.utc)
        rows.append(ThreatEvent(**{**e, "event_time": et}, created_at=now, job_id=job_id))
    session.add_all(rows)
    await session.commit()
    published = 0
    if bus is not None:
        floor = SEVERITY_RANK.get(min_severity, 2)
        for ev in rows:
            if SEVERITY_RANK.get(ev.severity, 0) >= floor:
                await bus.publish(alert_payload(ev))
                published += 1
    return rows, published


async def bump_counter(session: AsyncSession, layer: str, total: int, flagged: int, ts: datetime | None = None) -> None:
    if total <= 0:
        return
    b = _bucket(ts)
    res = await session.execute(
        update(TrafficCounter).where(TrafficCounter.bucket == b, TrafficCounter.layer == layer)
        .values(total=TrafficCounter.total + total, flagged=TrafficCounter.flagged + flagged))
    if res.rowcount == 0:
        session.add(TrafficCounter(bucket=b, layer=layer, total=total, flagged=flagged))
    try:
        await session.commit()
    except Exception:            # concurrent insert of the same bucket -> retry as update
        await session.rollback()
        await session.execute(
            update(TrafficCounter).where(TrafficCounter.bucket == b, TrafficCounter.layer == layer)
            .values(total=TrafficCounter.total + total, flagged=TrafficCounter.flagged + flagged))
        await session.commit()


async def get_event(session: AsyncSession, event_id: str) -> ThreatEvent | None:
    return (await session.execute(select(ThreatEvent).where(ThreatEvent.id == event_id))).scalar_one_or_none()

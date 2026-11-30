"""PostgreSQL schema (SQLAlchemy 2.0 typed ORM). JSON columns become JSONB on PostgreSQL."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

JSONType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    pass


class Layer(str, enum.Enum):
    NETWORK = "network"
    WEB_HTTP = "web_http"


class Severity(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class TriageStatus(str, enum.Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class ThreatEvent(Base):
    """One detection from either sensor. Engine-specific evidence lives in ``raw_details``."""

    __tablename__ = "threat_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    layer: Mapped[str] = mapped_column(String(16), index=True)            # network | web_http
    sensor: Mapped[str] = mapped_column(String(64))                       # e.g. suricata+rf:fpr02
    detection_type: Mapped[str] = mapped_column(String(48), index=True)   # fusion_type / top rule
    category: Mapped[str] = mapped_column(String(64))                     # DoS / SQL_INJECTION ...
    threat_score: Mapped[float] = mapped_column(Float, index=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)

    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    source_port: Mapped[int | None] = mapped_column(Integer)
    dest_ip: Mapped[str | None] = mapped_column(String(45))
    dest_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))

    # web-only convenience columns (also mirrored in raw_details)
    http_method: Mapped[str | None] = mapped_column(String(10))
    http_uri: Mapped[str | None] = mapped_column(Text)
    http_status: Mapped[int | None] = mapped_column(Integer)
    user_agent: Mapped[str | None] = mapped_column(Text)
    country: Mapped[str | None] = mapped_column(String(64))

    mitre_technique: Mapped[str | None] = mapped_column(String(16), index=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(48), index=True)
    mitre: Mapped[list] = mapped_column(JSONType, default=list)           # all mapped techniques
    summary: Mapped[str] = mapped_column(Text, default="")
    raw_details: Mapped[dict] = mapped_column(JSONType, default=dict)

    job_id: Mapped[str | None] = mapped_column(String(32), index=True)    # network analysis job
    triage_status: Mapped[str] = mapped_column(String(16), default=TriageStatus.NEW.value, index=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text)
    triaged_by: Mapped[str | None] = mapped_column(String(64))
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    label_used_for_training: Mapped[bool] = mapped_column(default=False)

    __table_args__ = (
        Index("ix_threat_layer_time", "layer", "event_time"),
        Index("ix_threat_ip_time", "source_ip", "event_time"),
    )


class AnalysisJob(Base):
    """A network PCAP / EVE analysis run (flow table is written to a CSV artefact)."""

    __tablename__ = "analysis_jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(8))           # pcap | eve
    source_name: Mapped[str] = mapped_column(String(255))
    bundle: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|done|failed
    error: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[dict] = mapped_column(JSONType, default=dict)       # counts, drift, timing
    flows_csv: Mapped[str | None] = mapped_column(String(512))


class TrafficCounter(Base):
    """Hourly volume per layer, so stats include traffic that was scored but not stored."""

    __tablename__ = "traffic_counters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    layer: Mapped[str] = mapped_column(String(16), index=True)
    total: Mapped[int] = mapped_column(Integer, default=0)
    flagged: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (Index("ux_counter_bucket_layer", "bucket", "layer", unique=True),)


class ModelRun(Base):
    """Training / retraining history of the Web ONNX ensemble."""

    __tablename__ = "model_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    trigger: Mapped[str] = mapped_column(String(32))          # bootstrap | analyst_feedback
    status: Mapped[str] = mapped_column(String(16), default="running")  # running|promoted|rejected|failed
    version: Mapped[str | None] = mapped_column(String(32))
    metrics: Mapped[dict] = mapped_column(JSONType, default=dict)
    n_feedback_labels: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str | None] = mapped_column(Text)


__all__ = [
    "Base", "ThreatEvent", "AnalysisJob", "TrafficCounter", "ModelRun",
    "Layer", "Severity", "TriageStatus", "SEVERITY_RANK", "utcnow", "func",
]

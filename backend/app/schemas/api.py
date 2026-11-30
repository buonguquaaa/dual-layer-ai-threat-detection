"""Pydantic v2 API contract."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.engines.web.log_parser import HttpLogIn

LayerT = Literal["network", "web_http"]
SeverityT = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
TriageT = Literal["NEW", "INVESTIGATING", "TRUE_POSITIVE", "FALSE_POSITIVE"]


class ThreatEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    created_at: datetime
    event_time: datetime
    layer: LayerT
    sensor: str
    detection_type: str
    category: str
    threat_score: float
    severity: SeverityT
    source_ip: str | None = None
    source_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    protocol: str | None = None
    http_method: str | None = None
    http_uri: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    country: str | None = None
    mitre_technique: str | None = None
    mitre_tactic: str | None = None
    mitre: list[dict] = []
    summary: str = ""
    job_id: str | None = None
    triage_status: TriageT
    analyst_notes: str | None = None
    triaged_by: str | None = None
    triaged_at: datetime | None = None


class ThreatEventDetail(ThreatEventOut):
    raw_details: dict[str, Any] = {}


class ThreatPage(BaseModel):
    items: list[ThreatEventOut]
    total: int
    limit: int
    offset: int


class TriageUpdate(BaseModel):
    status: TriageT
    analyst_notes: str | None = Field(default=None, max_length=8000)
    analyst: str | None = Field(default=None, max_length=64)


class HttpBatchIn(BaseModel):
    lines: list[str] = Field(default_factory=list, description="raw nginx combined-format lines", max_length=5000)
    requests: list[HttpLogIn] = Field(default_factory=list, max_length=5000)


class HttpBatchOut(BaseModel):
    received: int
    parsed: int
    parse_errors: int
    stored: int
    grouped: int = 0
    alerts_published: int
    by_severity: dict[str, int]
    detections: list[dict]


class AnalysisJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    created_at: datetime
    finished_at: datetime | None = None
    kind: str
    source_name: str
    bundle: str
    status: str
    error: str | None = None
    summary: dict = {}


class RetrainIn(BaseModel):
    include_feedback: bool = True
    seed: int = 42
    min_feedback: int = 0


class RetrainOut(BaseModel):
    run_id: str
    status: str
    feedback_labels: int
    message: str

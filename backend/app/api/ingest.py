"""Engine B ingestion endpoint (raw nginx lines and/or structured requests)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.deps import StateDep, WriteAuth
from app.engines.web.log_parser import from_api, parse_line
from app.schemas.api import HttpBatchIn, HttpBatchOut
from app.services.pipelines import process_http_batch
from app.state import AppState

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])


@router.post("/http-batch", response_model=HttpBatchOut, dependencies=[WriteAuth])
async def http_batch(body: HttpBatchIn, st: AppState = StateDep):
    if not body.lines and not body.requests:
        raise HTTPException(400, "Provide 'lines' and/or 'requests'")
    reqs, errors = [], 0
    for line in body.lines:
        r = parse_line(line)
        if r is None:
            errors += 1
        else:
            reqs.append(r)
    reqs += [from_api(i) for i in body.requests]
    res = await process_http_batch(st, reqs, return_detections=True) if reqs else \
        {"stored": 0, "grouped": 0, "alerts_published": 0, "by_severity": {}, "detections": []}
    return HttpBatchOut(received=len(body.lines) + len(body.requests), parsed=len(reqs), parse_errors=errors,
                        stored=res["stored"], grouped=res["grouped"], alerts_published=res["alerts_published"],
                        by_severity=res["by_severity"], detections=res["detections"])

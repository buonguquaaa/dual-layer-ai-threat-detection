"""FastAPI application: Dual-Layer AI Threat Detection Platform (Network Flow + Web HTTP)."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api import ingest, models_api, network, stats, threats, ws
from app.core.config import get_settings
from app.db import session as db
from app.services.pipelines import process_http_batch
from app.state import build_state, shutdown_state, start_tailer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("tdp")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    db.init_engine(settings.database_url)
    if settings.auto_create_schema:
        await db.create_schema()
    st = await build_state(settings)
    app.state.tdp = st
    if st.web.ensemble is None:
        log.warning("No Web ONNX ensemble found in %s — bootstrapping one in the background", settings.web_model_dir)
        st.spawn(_bootstrap_web_model(st), "web-bootstrap")

    async def on_batch(batch):
        await process_http_batch(st, batch)

    await start_tailer(st, on_batch)
    log.info("Platform ready — suricata=%s redis=%s web_model=%s", st.suricata.mode, bool(st.redis),
             st.web.ensemble.version if st.web.ensemble else None)
    yield
    await shutdown_state(st)
    await db.dispose()


async def _bootstrap_web_model(st):
    import asyncio
    from app.ml.train import train
    loop = asyncio.get_running_loop()
    async with st.retrain_lock:
        res = await loop.run_in_executor(st.executor, lambda: train(st.settings.web_model_dir, trigger="bootstrap", weights=st.settings.ensemble_weights, csic_path=st.settings.csic_path if st.settings.csic_path and st.settings.csic_path.exists() else None))
    st.web.reload()
    log.info("Bootstrap web model %s promoted=%s", res["version"], res["promoted"])


app = FastAPI(title="Dual-Layer AI Threat Detection Platform", version="2.0.0", lifespan=lifespan,
              description="Network Flow (Suricata + Random Forest) and Web HTTP (CRS rules + ONNX AE/RF/IF ensemble) "
                          "detections unified into one SOC triage workflow.")
app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_origins, allow_credentials=False,
                   allow_methods=["*"], allow_headers=["*"])
for r in (threats.router, stats.router, network.router, ingest.router, models_api.router, ws.router):
    app.include_router(r)


@app.get("/health", tags=["health"])
async def health():
    st = app.state.tdp
    db_ok = True
    try:
        async with db.sessionmaker()() as s:
            await s.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    redis_ok = None
    if st.redis is not None:
        try:
            redis_ok = bool(await st.redis.ping())
        except Exception:
            redis_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "time": datetime.now(timezone.utc).isoformat(),
        "uptime_sec": int((datetime.now(timezone.utc) - st.started_at).total_seconds()),
        "database": {"ok": db_ok, "dialect": db.get_engine().dialect.name},
        "redis": {"configured": st.settings.redis_url is not None, "ok": redis_ok},
        "alert_bus": {"backend": st.bus.backend, "subscribers": st.bus.subscribers, "published": st.bus.published},
        "engines": {
            "network": {"suricata_mode": st.suricata.mode, "bundles": [b.name for b in st.bundles.list() if b.available]},
            "web_http": {"model_version": st.web.ensemble.version if st.web.ensemble else None,
                         "tailer": {"path": str(st.tailer.path), "lines_read": st.tailer.lines_read,
                                    "parse_errors": st.tailer.parse_errors} if st.tailer else None,
                         "requests_scored": st.web_counters["requests"]},
        },
    }

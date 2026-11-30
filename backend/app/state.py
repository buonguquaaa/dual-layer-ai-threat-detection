"""Process-wide runtime objects, created in the FastAPI lifespan."""
from __future__ import annotations

import asyncio
import logging
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.core.config import Settings
from app.engines.network.bundles import BundleRegistry
from app.engines.network.suricata import SuricataRunner
from app.engines.web.detector import WebDetector
from app.engines.web.geoip import GeoIPResolver
from app.engines.web.log_parser import HttpRequest
from app.engines.web.rules import RuleEngine
from app.engines.web.tailer import AccessLogTailer
from app.engines.web.window import MemoryWindow, RedisWindow
from app.services.alert_bus import AlertBus

log = logging.getLogger(__name__)


@dataclass
class AppState:
    settings: Settings
    redis: object | None
    bus: AlertBus
    bundles: BundleRegistry
    suricata: SuricataRunner
    web: WebDetector
    executor: ThreadPoolExecutor
    tailer: AccessLogTailer | None = None
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    web_counters: Counter = field(default_factory=Counter)
    web_groups: dict = field(default_factory=dict)   # (ip, category, type) -> (event_id, last_seen_epoch)
    retrain_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    background: set = field(default_factory=set)

    def spawn(self, coro, name: str) -> asyncio.Task:
        t = asyncio.create_task(coro, name=name)
        self.background.add(t)
        t.add_done_callback(self.background.discard)
        t.add_done_callback(lambda x: x.cancelled() or x.exception() is None
                            or log.error("background task %s failed: %r", name, x.exception()))
        return t


async def build_state(settings: Settings) -> AppState:
    redis = None
    if settings.redis_url:
        try:
            import redis.asyncio as aioredis
            redis = aioredis.from_url(settings.redis_url, decode_responses=True)
            await redis.ping()
            log.info("Redis connected: %s", settings.redis_url)
        except Exception as e:
            log.warning("Redis unavailable (%s) — falling back to in-process bus/windows", e)
            redis = None
    window = RedisWindow(redis, settings.window_seconds) if redis is not None else MemoryWindow(settings.window_seconds)
    rules = RuleEngine(settings.rate_anomaly_rpm, settings.error_rate_threshold, settings.error_rate_min_requests)
    web = WebDetector(settings.web_model_dir, window=window, geo=GeoIPResolver(settings.geoip_db), rules=rules)
    st = AppState(
        settings=settings, redis=redis, bus=AlertBus(redis, settings.alert_channel),
        bundles=BundleRegistry(settings.network_model_dir),
        suricata=SuricataRunner(settings.suricata_mode, settings.suricata_rules),
        web=web, executor=ThreadPoolExecutor(max_workers=4, thread_name_prefix="tdp-cpu"),
    )
    await st.bus.start()
    return st


async def start_tailer(st: AppState, on_batch) -> None:
    if st.settings.nginx_access_log:
        st.tailer = AccessLogTailer(st.settings.nginx_access_log, on_batch, from_start=st.settings.tail_from_start)
        st.tailer.start()


async def shutdown_state(st: AppState) -> None:
    if st.tailer:
        await st.tailer.stop()
    for t in list(st.background):
        t.cancel()
    await st.bus.stop()
    st.executor.shutdown(wait=False, cancel_futures=True)
    if st.redis is not None:
        try:
            await st.redis.aclose()
        except Exception:
            pass


__all__ = ["AppState", "build_state", "shutdown_state", "start_tailer", "HttpRequest"]

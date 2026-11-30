"""Alert fan-out: Redis Pub/Sub when configured (multi-replica), in-process queues otherwise."""
from __future__ import annotations

import asyncio
import json
import logging
from contextlib import suppress

log = logging.getLogger(__name__)


class AlertBus:
    def __init__(self, redis=None, channel: str = "tdp:alerts"):
        self.redis = redis
        self.channel = channel
        self._subscribers: set[asyncio.Queue] = set()
        self._reader: asyncio.Task | None = None
        self.published = 0

    @property
    def backend(self) -> str:
        return "redis" if self.redis is not None else "memory"

    async def start(self) -> None:
        if self.redis is not None:
            self._reader = asyncio.create_task(self._redis_reader(), name="alert-bus-reader")

    async def stop(self) -> None:
        if self._reader:
            self._reader.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await self._reader

    async def publish(self, message: dict) -> None:
        self.published += 1
        if self.redis is not None:
            try:
                await self.redis.publish(self.channel, json.dumps(message, default=str))
                return
            except Exception as e:  # degrade gracefully, never lose the local push
                log.warning("Redis publish failed (%s); delivering locally", e)
        self._fanout(message)

    def _fanout(self, message: dict) -> None:
        for q in list(self._subscribers):
            if q.full():
                with suppress(asyncio.QueueEmpty):
                    q.get_nowait()                 # drop oldest for slow consumers
            q.put_nowait(message)

    def subscribe(self, maxsize: int = 500) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    @property
    def subscribers(self) -> int:
        return len(self._subscribers)

    async def _redis_reader(self) -> None:
        while True:
            try:
                pubsub = self.redis.pubsub()
                await pubsub.subscribe(self.channel)
                async for msg in pubsub.listen():
                    if msg.get("type") != "message":
                        continue
                    data = msg["data"]
                    try:
                        self._fanout(json.loads(data if isinstance(data, str) else data.decode()))
                    except Exception:
                        log.exception("bad alert payload")
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.warning("Redis subscriber error (%s); retrying in 2 s", e)
                await asyncio.sleep(2)

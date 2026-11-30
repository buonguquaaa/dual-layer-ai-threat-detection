"""Per-source-IP sliding-window aggregates (default 60 s).

``RedisWindow`` keeps one sorted set per IP (score = epoch seconds, member = compact record),
so several backend replicas share the same view. ``MemoryWindow`` is the identical logic
in-process; it is used in tests, offline training and when Redis is not configured.
"""
from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass
class WindowStats:
    request_count: int = 0
    error_4xx_rate: float = 0.0
    error_5xx_rate: float = 0.0
    unique_paths: int = 0
    unique_path_ratio: float = 0.0
    mean_interarrival: float = 60.0
    post_ratio: float = 0.0

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def _stats(entries: list[tuple[float, str, int, str]], window: float) -> WindowStats:
    n = len(entries)
    if n == 0:
        return WindowStats(mean_interarrival=window)
    paths = {e[1] for e in entries}
    s4 = sum(1 for e in entries if 400 <= e[2] < 500)
    s5 = sum(1 for e in entries if e[2] >= 500)
    posts = sum(1 for e in entries if e[3] == "POST")
    ts = sorted(e[0] for e in entries)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    return WindowStats(
        request_count=n, error_4xx_rate=s4 / n, error_5xx_rate=s5 / n, unique_paths=len(paths),
        unique_path_ratio=len(paths) / n,
        mean_interarrival=(sum(gaps) / len(gaps)) if gaps else window, post_ratio=posts / n,
    )


class MemoryWindow:
    def __init__(self, seconds: int = 60, max_per_ip: int = 5000):
        self.seconds = seconds
        self.max_per_ip = max_per_ip
        self._data: dict[str, deque] = defaultdict(deque)

    def observe(self, ip: str, ts: float, path: str, status: int, method: str) -> WindowStats:
        q = self._data[ip]
        q.append((ts, path, status, method))
        cutoff = ts - self.seconds
        while q and q[0][0] < cutoff:
            q.popleft()
        while len(q) > self.max_per_ip:
            q.popleft()
        return _stats(list(q), self.seconds)

    async def aobserve(self, ip: str, ts: float, path: str, status: int, method: str) -> WindowStats:
        return self.observe(ip, ts, path, status, method)


class RedisWindow:
    def __init__(self, redis, seconds: int = 60, max_per_ip: int = 5000, prefix: str = "tdp:win:"):
        self.r = redis
        self.seconds = seconds
        self.max_per_ip = max_per_ip
        self.prefix = prefix
        self._seq = 0

    async def aobserve(self, ip: str, ts: float, path: str, status: int, method: str) -> WindowStats:
        key = self.prefix + ip
        self._seq += 1
        member = json.dumps([round(ts, 3), path[:256], status, method, self._seq, time.time_ns() % 10_000])
        pipe = self.r.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.zremrangebyscore(key, "-inf", ts - self.seconds)
        pipe.zremrangebyrank(key, 0, -self.max_per_ip - 1)
        pipe.expire(key, self.seconds * 2)
        pipe.zrange(key, 0, -1)
        *_, members = await pipe.execute()
        entries = []
        for m in members:
            t, p, st, me = json.loads(m)[:4]
            entries.append((float(t), p, int(st), me))
        return _stats(entries, self.seconds)

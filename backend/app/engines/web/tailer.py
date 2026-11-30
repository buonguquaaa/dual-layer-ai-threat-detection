"""Async tail of an nginx access.log on a shared volume.

watchdog's ``PollingObserver`` is used on purpose: inotify events do not cross Docker
bind-mounts / named volumes reliably (and do not exist on Windows hosts), polling does.
Handles log rotation (inode change / truncation) and batches lines for the detector.
"""
from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Awaitable, Callable
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers.polling import PollingObserver

from .log_parser import HttpRequest, parse_line

log = logging.getLogger(__name__)


def _log_crash(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        log.error("access-log tailer stopped: %r", task.exception())


class _Handler(FileSystemEventHandler):
    def __init__(self, target: Path, loop: asyncio.AbstractEventLoop, wake: asyncio.Event):
        self.target, self.loop, self.wake = str(target.resolve()), loop, wake

    def on_any_event(self, event):
        if str(Path(event.src_path).resolve()) == self.target:
            self.loop.call_soon_threadsafe(self.wake.set)


class AccessLogTailer:
    def __init__(self, path: Path, on_batch: Callable[[list[HttpRequest]], Awaitable[None]],
                 from_start: bool = False, batch_size: int = 200, poll_interval: float = 0.5):
        self.path = Path(path)
        self.on_batch = on_batch
        self.from_start = from_start
        self.batch_size = batch_size
        self.poll_interval = poll_interval
        self.lines_read = 0
        self.parse_errors = 0
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._observer: PollingObserver | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="access-log-tailer")
        self._task.add_done_callback(_log_crash)

    async def stop(self) -> None:
        self._stop.set()
        if self._observer:
            self._observer.stop()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        wake = asyncio.Event()
        # The log usually lives on a read-only shared volume: never touch/modify it, wait for it instead.
        while not self.path.exists() and not self._stop.is_set():
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.touch()
            except OSError:
                log.info("waiting for %s to appear", self.path)
                await asyncio.sleep(2)
        self._observer = PollingObserver(timeout=self.poll_interval)
        self._observer.schedule(_Handler(self.path, loop, wake), str(self.path.parent), recursive=False)
        self._observer.start()
        fh = open(self.path, "r", encoding="utf-8", errors="replace")
        inode = os.fstat(fh.fileno()).st_ino
        if not self.from_start:
            fh.seek(0, os.SEEK_END)
        log.info("Tailing %s (from_start=%s)", self.path, self.from_start)
        buf = ""
        try:
            while not self._stop.is_set():
                chunk = fh.read(1 << 16)
                if chunk:
                    buf += chunk
                    *lines, buf = buf.split("\n")
                    batch: list[HttpRequest] = []
                    for line in lines:
                        if not line.strip():
                            continue
                        self.lines_read += 1
                        req = parse_line(line)
                        if req is None:
                            self.parse_errors += 1
                            continue
                        batch.append(req)
                        if len(batch) >= self.batch_size:
                            await self._emit(batch)
                            batch = []
                    if batch:
                        await self._emit(batch)
                    continue
                # EOF: check rotation / truncation, then wait for watchdog or timeout
                try:
                    st = os.stat(self.path)
                    if st.st_ino != inode or st.st_size < fh.tell():
                        log.info("access.log rotated/truncated; reopening")
                        fh.close()
                        fh = open(self.path, "r", encoding="utf-8", errors="replace")
                        inode = os.fstat(fh.fileno()).st_ino
                        continue
                except FileNotFoundError:
                    pass
                wake.clear()
                try:
                    await asyncio.wait_for(wake.wait(), timeout=self.poll_interval * 2)
                except asyncio.TimeoutError:
                    pass
        finally:
            fh.close()

    async def _emit(self, batch: list[HttpRequest]) -> None:
        try:
            await self.on_batch(batch)
        except Exception:  # never kill the tailer on a downstream error
            log.exception("access-log batch processing failed")

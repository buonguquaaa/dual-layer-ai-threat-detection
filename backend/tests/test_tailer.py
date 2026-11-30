"""Stage 1 ingestion: the access.log tailer picks up appended lines and survives rotation."""
from __future__ import annotations

import asyncio
import os

from app.engines.web.tailer import AccessLogTailer

LINE = '198.51.100.{i} - - [30/Nov/2026:12:00:00 +0000] "GET /p{i} HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'


def test_tailer_reads_appends_and_rotation(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(LINE.format(i=0))           # pre-existing content is skipped (from_start=False)
    got: list = []

    async def on_batch(batch):
        got.extend(batch)

    async def run():
        t = AccessLogTailer(log, on_batch, poll_interval=0.1)
        t.start()
        await asyncio.sleep(0.4)
        with open(log, "a") as fh:
            fh.writelines(LINE.format(i=i) for i in range(1, 6))
            fh.write("not a combined log line\n")
        for _ in range(40):
            if len(got) >= 5:
                break
            await asyncio.sleep(0.1)
        if os.name == "nt":                          # logrotate copytruncate (open files can't be renamed)
            log.write_text(LINE.format(i=9))
        else:                                        # logrotate create (rename + new inode)
            os.replace(log, tmp_path / "access.log.1")
            log.write_text(LINE.format(i=9))
        for _ in range(60):
            if len(got) >= 6:
                break
            await asyncio.sleep(0.1)
        await t.stop()
        return t

    t = asyncio.run(run())
    assert [r.path for r in got] == [f"/p{i}" for i in range(1, 6)] + ["/p9"]
    assert t.parse_errors == 1

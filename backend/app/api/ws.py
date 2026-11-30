"""WebSocket live alert feed: ``/ws/alerts``."""
from __future__ import annotations

import asyncio
import hmac
from contextlib import suppress

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()


@router.websocket("/ws/alerts")
async def alerts(ws: WebSocket):
    st = ws.app.state.tdp
    if st.settings.api_key:
        token = ws.query_params.get("token", "")
        if not hmac.compare_digest(token, st.settings.api_key):
            await ws.close(code=4401)
            return
    await ws.accept()
    q = st.bus.subscribe()
    await ws.send_json({"type": "hello", "bus": st.bus.backend, "min_severity": st.settings.alert_min_severity})

    async def pump():
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=25)
            except asyncio.TimeoutError:
                msg = {"type": "ping"}
            await ws.send_json(msg)

    task = asyncio.create_task(pump())
    try:
        while True:                     # drain client frames so disconnects are detected
            await ws.receive_text()
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await task
        st.bus.unsubscribe(q)

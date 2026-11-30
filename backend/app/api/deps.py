from __future__ import annotations

import hmac

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_session
from app.state import AppState


def get_state(request: Request) -> AppState:
    return request.app.state.tdp


async def require_api_key(request: Request, x_api_key: str | None = Header(default=None)) -> None:
    """Mutating endpoints require ``X-API-Key`` when ``TDP_API_KEY`` is configured."""
    expected = request.app.state.tdp.settings.api_key
    if expected and not (x_api_key and hmac.compare_digest(x_api_key, expected)):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


SessionDep = Depends(get_session)
StateDep = Depends(get_state)
WriteAuth = Depends(require_api_key)

__all__ = ["AsyncSession", "SessionDep", "StateDep", "WriteAuth", "get_state"]

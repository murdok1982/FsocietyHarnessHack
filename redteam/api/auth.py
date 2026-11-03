"""Autenticación por API key para la API de redteam."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from redteam.api.store import Database

_bearer = HTTPBearer(auto_error=False)


def get_db(request: Request) -> Database:
    return request.app.state.db


def _api_key(
    request: Request, credentials: HTTPAuthorizationCredentials | None
) -> str | None:
    if credentials is not None and credentials.credentials:
        return credentials.credentials
    header_key = request.headers.get("X-API-Key")
    if header_key:
        return header_key
    return None


async def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    key = _api_key(request, credentials)
    if not key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="falta Authorization: Bearer <api_key> o X-API-Key",
        )
    user = db.authenticate(key)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key inválida o usuario desactivado",
        )
    return user


async def require_admin(
    user: dict[str, Any] = Depends(current_user),
) -> dict[str, Any]:
    if user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="se requiere rol admin",
        )
    return user

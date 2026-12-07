"""Bearer token authentication for the REST API (NFR-3)."""

from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..config import get_settings

_bearer = HTTPBearer(auto_error=False)


def check_token(request: Request, token: str) -> None:
    """Validate a raw bearer token against the app settings.

    Shared by the REST dependency and the MCP mount middleware.
    """
    settings = getattr(request.app.state, "settings", None) or get_settings()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing bearer token")
    if not secrets.compare_digest(token, settings.api_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid bearer token")


def require_token(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> str:
    # Read the app settings (create_app may run with non-default settings,
    # e.g. in tests); get_settings() would only see the process default.
    check_token(request, credentials.credentials if credentials else "")
    return credentials.credentials if credentials else ""

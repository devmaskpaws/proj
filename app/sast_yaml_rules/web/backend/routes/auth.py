"""Authentication routes — register, login, verify, refresh."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Form, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import deps  # access deps.user_db at call time, not import time

router = APIRouter(prefix="/api/auth", tags=["auth"])


class VerifyTokenRequest(BaseModel):
    token: str


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/register")
@deps.rate_limit("5/minute")
async def register(request: Request):
    """Register a new user (accepts form-data or JSON)."""
    try:
        username = email = password = None
        # Try form first
        try:
            form = await request.form()
            username = form.get("username")
            email = form.get("email")
            password = form.get("password")
        except Exception:
            pass
        # Fallback to JSON
        if not username or not email or not password:
            try:
                data = await request.json()
                username = username or data.get("username")
                email = email or data.get("email")
                password = password or data.get("password")
            except Exception:
                pass
        if not username or not email or not password:
            return JSONResponse(
                {"success": False, "error": "username, email and password required"},
                status_code=400,
            )
        user_id = deps.user_db.create_user(username, email, password)
        if user_id:
            token = deps.user_db.create_session(user_id)
            return {"success": True, "token": token, "user_id": user_id}
        return {"success": False, "error": "Registration failed"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/login")
@deps.rate_limit("10/minute")
async def login(
    request: Request,
    username: Optional[str] = Form(None),
    password: Optional[str] = Form(None),
):
    """Login user (accepts form-data or JSON)."""
    try:
        if not username or not password:
            try:
                data = await request.json()
                username = username or data.get("username")
                password = password or data.get("password")
            except Exception:
                pass
        if not username or not password:
            return JSONResponse(
                {"success": False, "error": "username and password required"},
                status_code=400,
            )
        user = deps.user_db.authenticate(username, password)
        if user:
            token = deps.user_db.create_session(user["id"])
            return {"success": True, "token": token, "user": user}
        return {"success": False, "error": "Invalid credentials"}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.post("/verify")
async def verify_auth(data: VerifyTokenRequest):
    """Verify authentication token."""
    try:
        user_id = deps.user_db.verify_session(data.token)
        if user_id:
            user = deps.user_db.get_user(user_id)
            return {"valid": True, "user": user}
        return {"valid": False}
    except Exception:
        return {"valid": False}


@router.post("/refresh")
async def refresh_token(
    request: Request,
    authorization: Optional[str] = Header(None),
):
    """Extend the current session by 7 days without re-authenticating."""
    token = deps.token_from_request(None, authorization)
    if not token:
        try:
            body = await request.json()
            token = body.get("token")
        except Exception:
            pass
    if not token:
        return JSONResponse({"success": False, "error": "token required"}, status_code=400)
    new_expiry = deps.user_db.refresh_session(token)
    if new_expiry:
        return {"success": True, "expires_at": new_expiry}
    return JSONResponse(
        {"success": False, "error": "invalid or expired token"}, status_code=401
    )

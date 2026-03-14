"""Custom rules, whitelist, and blacklist routes."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Form, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import deps  # access deps.user_db / deps.scan_db at call time

router = APIRouter(tags=["rules"])


class CustomRuleRequest(BaseModel):
    name: str
    description: str = ""
    language: str = "python"
    pattern: str
    severity: str = Field(default="MEDIUM", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")


# ---------------------------------------------------------------------------
# Custom rules
# ---------------------------------------------------------------------------

@router.get("/api/rules/custom")
@router.get("/api/rules/custom/")
async def list_custom_rules(
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"rules": []}
    return {"rules": deps.scan_db.get_custom_rules(user_id)}


@router.post("/api/rules/custom")
@router.post("/api/rules/custom/")
async def create_custom_rule(
    request: Request,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        name = description = language = pattern = severity = None
        # Try form first
        try:
            form = await request.form()
            name = form.get("name")
            description = form.get("description", "")
            language = form.get("language", "python")
            pattern = form.get("pattern")
            severity = form.get("severity", "MEDIUM")
        except Exception:
            pass
        # Fallback to JSON — validate with Pydantic
        if not name or not pattern:
            try:
                data = await request.json()
                try:
                    validated = CustomRuleRequest(**data)
                    name = name or validated.name
                    description = description if description is not None else validated.description
                    language = language or validated.language
                    pattern = pattern or validated.pattern
                    severity = severity or validated.severity
                except Exception as ve:
                    return JSONResponse({"success": False, "error": str(ve)}, status_code=422)
            except Exception:
                pass
        if not name or not pattern:
            return JSONResponse(
                {"success": False, "error": "name and pattern required"}, status_code=400
            )
        rule_id = deps.scan_db.create_custom_rule(
            user_id, name, description or "", language or "python", pattern, severity or "MEDIUM"
        )
        return {"success": True, "rule_id": rule_id}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.put("/api/rules/custom/{rule_id}")
@router.put("/api/rules/custom/{rule_id}/")
async def update_custom_rule(
    rule_id: str,
    name: str = Form(None),
    description: str = Form(None),
    language: str = Form(None),
    pattern: str = Form(None),
    severity: str = Form(None),
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        ok = deps.scan_db.update_custom_rule(
            rule_id, user_id,
            name=name, description=description, language=language,
            pattern=pattern, severity=severity,
        )
        return {"success": bool(ok)}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.delete("/api/rules/custom/{rule_id}")
@router.delete("/api/rules/custom/{rule_id}/")
async def delete_custom_rule(
    rule_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        ok = deps.scan_db.delete_custom_rule(rule_id, user_id)
        return {"success": bool(ok)}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ---------------------------------------------------------------------------
# Whitelist
# ---------------------------------------------------------------------------

@router.get("/api/whitelist")
@router.get("/api/whitelist/")
async def api_get_whitelist(
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"entries": []}
    return {"entries": deps.scan_db.get_whitelist(user_id)}


@router.post("/api/whitelist")
@router.post("/api/whitelist/")
async def api_add_whitelist(
    rule_id: Optional[str] = Form(None),
    file_pattern: Optional[str] = Form(None),
    line_pattern: Optional[str] = Form(None),
    reason: Optional[str] = Form(""),
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        entry_id = deps.scan_db.add_to_whitelist(
            user_id, rule_id=rule_id, file_pattern=file_pattern,
            line_pattern=line_pattern, reason=reason,
        )
        return {"success": True, "id": entry_id}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.delete("/api/whitelist/{entry_id}")
@router.delete("/api/whitelist/{entry_id}/")
async def api_remove_whitelist(
    entry_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        ok = deps.scan_db.remove_from_whitelist(entry_id, user_id)
        return {"success": bool(ok)}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ---------------------------------------------------------------------------
# Blacklist
# ---------------------------------------------------------------------------

@router.get("/api/blacklist")
@router.get("/api/blacklist/")
async def api_get_blacklist(
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"entries": []}
    return {"entries": deps.scan_db.get_blacklist(user_id)}


@router.post("/api/blacklist")
@router.post("/api/blacklist/")
async def api_add_blacklist(
    file_pattern: Optional[str] = Form(None),
    directory_pattern: Optional[str] = Form(None),
    reason: Optional[str] = Form(""),
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        entry_id = deps.scan_db.add_to_blacklist(
            user_id, file_pattern=file_pattern, directory_pattern=directory_pattern, reason=reason
        )
        return {"success": True, "id": entry_id}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.delete("/api/blacklist/{entry_id}")
@router.delete("/api/blacklist/{entry_id}/")
async def api_remove_blacklist(
    entry_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    user_token = deps.token_from_request(token, authorization)
    user_id = deps.user_db.verify_session(user_token) if user_token else None
    if not user_id:
        return {"success": False, "error": "Auth required"}
    try:
        ok = deps.scan_db.remove_from_blacklist(entry_id, user_id)
        return {"success": bool(ok)}
    except Exception as e:
        return {"success": False, "error": str(e)}

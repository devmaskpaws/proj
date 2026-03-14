"""AI-powered routes — autofix suggestions and false-positive management."""
from __future__ import annotations

import logging
from typing import Dict, Optional

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse

from . import deps

router = APIRouter(prefix="/api", tags=["ai"])
logger = logging.getLogger(__name__)

# Simple in-memory cache for autofix responses keyed by "scan_id:finding_index"
_autofix_cache: Dict[str, dict] = {}


def _auth_user(token: Optional[str], authorization: Optional[str]) -> Optional[str]:
    t = deps.token_from_request(token, authorization)
    if not t or deps.user_db is None:
        return None
    return deps.user_db.verify_session(t)


# ---------------------------------------------------------------------------
# False-positive marking
# ---------------------------------------------------------------------------

@router.post("/findings/{scan_id}/{finding_index}/false-positive")
async def toggle_false_positive(
    scan_id: str,
    finding_index: int,
    request: Request,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Toggle false-positive flag on a finding.

    Body: { reason? }
    """
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    try:
        body = await request.json()
    except Exception:
        body = {}

    reason = body.get("reason", "")

    try:
        toggled = deps.scan_db.toggle_false_positive(scan_id, finding_index, reason)
        if toggled is None:
            return JSONResponse({"error": "Finding not found"}, status_code=404)
        return JSONResponse({"success": True, "is_false_positive": toggled, "reason": reason})
    except AttributeError:
        # toggle_false_positive method not yet available (older DB class)
        return JSONResponse(
            {"error": "false-positive feature not available in current DB version"},
            status_code=501,
        )


@router.get("/findings/{scan_id}")
async def get_findings_with_fp(
    scan_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
    include_fp: bool = False,
):
    """Get findings for a scan, optionally including false positives."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    findings = deps.scan_db.get_findings(scan_id)
    if not include_fp:
        findings = [f for f in findings if not f.get("is_false_positive")]

    return JSONResponse({"scan_id": scan_id, "findings": findings, "count": len(findings)})


# ---------------------------------------------------------------------------
# AI Autofix
# ---------------------------------------------------------------------------

@router.post("/ai/autofix")
async def ai_autofix(
    request: Request,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return an AI-generated fix suggestion for a finding.

    Body: { scan_id, finding_index }
    Returns: { original_code, fixed_code, explanation }
    """
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    scan_id = body.get("scan_id")
    finding_index = body.get("finding_index", 0)

    if not scan_id:
        return JSONResponse({"error": "scan_id is required"}, status_code=400)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    findings = deps.scan_db.get_findings(scan_id)
    if not findings:
        return JSONResponse({"error": "No findings for this scan"}, status_code=404)

    try:
        finding = findings[int(finding_index)]
    except (IndexError, ValueError, TypeError):
        return JSONResponse({"error": "finding_index out of range"}, status_code=400)

    # Serve from cache if available
    cache_key = f"{scan_id}:{finding_index}"
    if cache_key in _autofix_cache:
        return JSONResponse(_autofix_cache[cache_key])

    # Build AI prompt
    vuln_type = finding.get("vulnerability_type") or finding.get("rule_id") or "security vulnerability"
    code_snippet = finding.get("code_snippet") or ""
    file_path = finding.get("file") or finding.get("file_path", "unknown")
    line = finding.get("line") or finding.get("line_number", 1)
    severity = finding.get("severity", "MEDIUM")
    description = finding.get("description", "")

    # Truncate code snippet to avoid huge prompts (model context limit)
    import os as _os
    _max_code = int(_os.environ.get("SAST_AI_MAX_CODE_CHARS", "2000"))
    code_snippet_prompt = code_snippet[:_max_code]

    prompt = (
        f"You are a security expert. The following code snippet from `{file_path}` "
        f"(line {line}) has a {severity} severity {vuln_type} vulnerability.\n\n"
        f"Vulnerability description: {description}\n\n"
        f"Code snippet:\n```\n{code_snippet_prompt}\n```\n\n"
        f"Please provide:\n"
        f"1. A fixed version of the code\n"
        f"2. A brief explanation of what was changed and why\n\n"
        f"Format your response as:\n"
        f"FIXED_CODE:\n```\n<fixed code here>\n```\n\n"
        f"EXPLANATION:\n<explanation here>"
    )

    try:
        import asyncio
        from sast_yaml_rules.ai.ai_client import AIClient, AIConfig

        ai_config = AIConfig()
        ai_client = AIClient(ai_config)
        # complete() is synchronous — run in thread to avoid blocking the event loop
        response_text = await asyncio.to_thread(ai_client.complete, prompt, 1000)

        # Parse response
        fixed_code = ""
        explanation = ""
        if response_text and "FIXED_CODE:" in response_text:
            parts = response_text.split("EXPLANATION:", 1)
            code_part = parts[0].replace("FIXED_CODE:", "").strip()
            # Strip markdown code fences
            if "```" in code_part:
                code_part = code_part.split("```")[1] if "```" in code_part else code_part
                # Remove language specifier if present
                lines_cp = code_part.splitlines()
                if lines_cp and not lines_cp[0].strip().startswith((" ", "\t")) and len(lines_cp[0].strip()) < 20:
                    code_part = "\n".join(lines_cp[1:])
            fixed_code = code_part.strip()
            if len(parts) > 1:
                explanation = parts[1].strip()
        elif response_text:
            explanation = response_text
        else:
            explanation = finding.get("recommendation", "AI did not return a response.")

        response_dict = {
            "original_code": code_snippet,
            "fixed_code": fixed_code or "(see explanation)",
            "explanation": explanation,
            "vulnerability_type": vuln_type,
            "severity": severity,
        }
        _autofix_cache[cache_key] = response_dict
        return JSONResponse(response_dict)
    except Exception as exc:
        logger.error("AI autofix failed: %s", exc)
        # Fallback: return a generic recommendation
        recommendation = finding.get("recommendation", "Review and fix the vulnerability manually.")
        response_dict = {
            "original_code": code_snippet,
            "fixed_code": "",
            "explanation": recommendation,
            "vulnerability_type": vuln_type,
            "severity": severity,
            "ai_error": str(exc),
        }
        _autofix_cache[cache_key] = response_dict
        return JSONResponse(response_dict)


# ---------------------------------------------------------------------------
# Analytics: Vulnerability Trends
# ---------------------------------------------------------------------------

@router.get("/analytics/trends")
async def get_vulnerability_trends(
    days: int = 30,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return vulnerability trend data grouped by date and severity.

    Response: { dates[], critical[], high[], medium[], low[] }
    """
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    try:
        trends = deps.scan_db.get_trends(user_id, days=days)
        return JSONResponse(trends)
    except AttributeError:
        return JSONResponse(
            {"error": "trends feature not available in current DB version"},
            status_code=501,
        )


# ---------------------------------------------------------------------------
# Baseline scan
# ---------------------------------------------------------------------------

@router.get("/scans/baseline")
async def get_current_baseline(
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return the user's current baseline scan ID."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    try:
        baseline_id = deps.scan_db.get_baseline_scan(user_id)
        return JSONResponse({"baseline_id": baseline_id})
    except AttributeError:
        return JSONResponse({"baseline_id": None})


@router.post("/scans/{scan_id}/baseline")
async def set_baseline(
    scan_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Mark a scan as the baseline for future comparisons."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    try:
        ok = deps.scan_db.set_baseline(scan_id, user_id)
        if not ok:
            return JSONResponse({"error": "Scan not found or access denied"}, status_code=404)
        return JSONResponse({"success": True, "scan_id": scan_id, "is_baseline": True})
    except AttributeError:
        return JSONResponse(
            {"error": "baseline feature not available in current DB version"},
            status_code=501,
        )


@router.get("/scans/{scan_id}/diff/{baseline_id}")
async def diff_with_baseline(
    scan_id: str,
    baseline_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return findings diff between a scan and a baseline scan."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    comparison = deps.scan_db.get_detailed_scan_comparison(scan_id, baseline_id)
    if not comparison:
        return JSONResponse({"error": "One or both scans not found"}, status_code=404)

    return JSONResponse(comparison)

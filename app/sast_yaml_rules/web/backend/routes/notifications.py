"""Notification routes — Slack webhooks and JIRA ticket creation."""
from __future__ import annotations

import json
import logging
import os
import urllib.request
import urllib.error
from typing import Optional

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse

from . import deps

router = APIRouter(prefix="/api", tags=["notifications"])
logger = logging.getLogger(__name__)

# In-memory store for Slack webhook URLs per user (production: persist to DB)
_slack_webhooks: dict = {}


def _auth_user(token: Optional[str], authorization: Optional[str]) -> Optional[str]:
    t = deps.token_from_request(token, authorization)
    if not t or deps.user_db is None:
        return None
    return deps.user_db.verify_session(t)


# ---------------------------------------------------------------------------
# Slack
# ---------------------------------------------------------------------------

@router.post("/notifications/slack")
async def configure_slack(request: Request):
    """Save a Slack incoming-webhook URL for the authenticated user.

    Body: { webhook_url }
    """
    auth_header = request.headers.get("authorization")
    token_param = request.query_params.get("token")
    user_id = _auth_user(token_param, auth_header)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    webhook_url = (body.get("webhook_url") or "").strip()
    if not webhook_url.startswith("https://hooks.slack.com/"):
        return JSONResponse({"error": "webhook_url must be a Slack incoming webhook URL"}, status_code=400)

    _slack_webhooks[user_id] = webhook_url
    return JSONResponse({"success": True, "message": "Slack webhook URL saved"})


@router.get("/notifications/slack")
async def get_slack_config(
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return whether a Slack webhook is configured for the current user."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    configured = user_id in _slack_webhooks
    return JSONResponse({"configured": configured})


@router.post("/notifications/slack/test")
async def test_slack(request: Request):
    """Send a test Slack notification."""
    auth_header = request.headers.get("authorization")
    token_param = request.query_params.get("token")
    user_id = _auth_user(token_param, auth_header)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    webhook_url = _slack_webhooks.get(user_id)
    if not webhook_url:
        return JSONResponse({"error": "No Slack webhook configured"}, status_code=404)

    payload = {
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*SAST Scanner — Test Notification* :white_check_mark:\nYour Slack integration is working correctly.",
                },
            }
        ]
    }
    ok, err = _send_slack(webhook_url, payload)
    if ok:
        return JSONResponse({"success": True})
    return JSONResponse({"error": err}, status_code=502)


@router.post("/notifications/slack/scan/{scan_id}")
async def notify_scan_slack(
    scan_id: str,
    request: Request,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Send a Slack notification with the scan summary for scan_id."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    webhook_url = _slack_webhooks.get(user_id)
    if not webhook_url:
        return JSONResponse({"error": "No Slack webhook configured"}, status_code=404)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    scan = deps.scan_db.get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Scan not found"}, status_code=404)

    findings = scan.get("findings", []) or []
    sev_counts: dict = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = (f.get("severity") or "LOW").upper()
        if sev in sev_counts:
            sev_counts[sev] += 1

    emoji = ":red_circle:" if sev_counts["CRITICAL"] + sev_counts["HIGH"] > 0 else ":large_green_circle:"
    text = (
        f"{emoji} *SAST Scan Completed* — `{scan_id[:8]}`\n"
        f"Path: `{scan.get('path', 'unknown')}`\n"
        f"Total findings: *{len(findings)}*\n"
        f"Critical: *{sev_counts['CRITICAL']}* | High: *{sev_counts['HIGH']}* | "
        f"Medium: *{sev_counts['MEDIUM']}* | Low: *{sev_counts['LOW']}*"
    )

    payload = {"blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]}
    ok, err = _send_slack(webhook_url, payload)
    if ok:
        return JSONResponse({"success": True})
    return JSONResponse({"error": err}, status_code=502)


def _send_slack(webhook_url: str, payload: dict) -> tuple:
    """POST a Slack Block Kit payload. Returns (success, error_message)."""
    try:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            webhook_url, data=data,
            headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode()
        if body == "ok":
            return True, None
        return False, f"Slack returned: {body}"
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# JIRA
# ---------------------------------------------------------------------------

@router.post("/integrations/jira/ticket")
async def create_jira_ticket(request: Request):
    """Create a JIRA issue for a specific finding.

    Body: { jira_url, email, api_token, project_key, finding_id, scan_id }
    """
    auth_header = request.headers.get("authorization")
    token_param = request.query_params.get("token")
    user_id = _auth_user(token_param, auth_header)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    required = ["jira_url", "email", "api_token", "project_key", "scan_id"]
    missing = [k for k in required if not body.get(k)]
    if missing:
        return JSONResponse({"error": f"Missing fields: {', '.join(missing)}"}, status_code=400)

    jira_url = body["jira_url"].rstrip("/")
    email = body["email"]
    api_token = body["api_token"]
    project_key = body["project_key"]
    scan_id = body["scan_id"]
    finding_id = body.get("finding_id")  # optional — use first finding if omitted

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    scan = deps.scan_db.get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Scan not found"}, status_code=404)

    findings = scan.get("findings", []) or []
    if not findings:
        return JSONResponse({"error": "No findings in this scan"}, status_code=404)

    # Pick target finding
    finding = None
    if finding_id is not None:
        try:
            idx = int(finding_id)
            if 0 <= idx < len(findings):
                finding = findings[idx]
        except (ValueError, TypeError):
            pass
    if finding is None:
        finding = findings[0]

    rule = finding.get("rule_id") or finding.get("rule_name", "SAST Finding")
    severity = finding.get("severity", "MEDIUM")
    file_path = finding.get("file") or finding.get("file_path", "unknown")
    line = finding.get("line") or finding.get("line_number", "?")
    description = finding.get("description", "")
    recommendation = finding.get("recommendation", "")

    jira_priority_map = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    jira_priority = jira_priority_map.get(severity.upper(), "Medium")

    issue_summary = f"[SAST] {rule} — {file_path}:{line}"
    issue_description = (
        f"*Scan ID:* {scan_id}\n"
        f"*File:* {file_path}\n"
        f"*Line:* {line}\n"
        f"*Severity:* {severity}\n\n"
        f"*Description:*\n{description}\n\n"
        f"*Recommendation:*\n{recommendation}"
    )

    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": issue_summary,
            "description": issue_description,
            "issuetype": {"name": "Bug"},
            "priority": {"name": jira_priority},
        }
    }

    try:
        import base64
        credentials = base64.b64encode(f"{email}:{api_token}".encode()).decode()
        api_endpoint = f"{jira_url}/rest/api/2/issue"
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            api_endpoint, data=data,
            headers={
                "Authorization": f"Basic {credentials}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read())
        return JSONResponse({
            "success": True,
            "issue_key": result.get("key"),
            "issue_url": f"{jira_url}/browse/{result.get('key')}",
        })
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode() if hasattr(exc, "read") else str(exc)
        return JSONResponse({"error": f"JIRA API error {exc.code}: {err_body[:300]}"}, status_code=502)
    except Exception as exc:
        return JSONResponse({"error": f"JIRA request failed: {exc}"}, status_code=502)

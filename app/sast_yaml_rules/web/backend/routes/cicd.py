"""CI/CD integration routes — GitHub webhooks, PR comments, pre-commit hook generator."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import asyncio
from typing import Optional

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from . import deps

router = APIRouter(prefix="/api/cicd", tags=["cicd"])
logger = logging.getLogger(__name__)

_GITHUB_WEBHOOK_SECRET = os.environ.get("GITHUB_WEBHOOK_SECRET", "")


def _verify_github_signature(payload: bytes, signature: Optional[str]) -> bool:
    """Verify X-Hub-Signature-256 header from GitHub."""
    if not _GITHUB_WEBHOOK_SECRET:
        logger.warning("GITHUB_WEBHOOK_SECRET not set — skipping signature verification")
        return True
    if not signature or not signature.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        _GITHUB_WEBHOOK_SECRET.encode(), payload, hashlib.sha256
    ).hexdigest()  # hmac.new is correct Python stdlib API
    return hmac.compare_digest(expected, signature)


@router.post("/github/webhook")
async def github_webhook(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(None),
    x_github_event: Optional[str] = Header(None),
):
    """Receive GitHub push/PR webhook events and trigger async scans.

    Verifies the X-Hub-Signature-256 header if GITHUB_WEBHOOK_SECRET is set.
    Supported events: push, pull_request.
    """
    body = await request.body()

    if not _verify_github_signature(body, x_hub_signature_256):
        return JSONResponse({"error": "Invalid webhook signature"}, status_code=401)

    try:
        payload = json.loads(body)
    except Exception:
        return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

    event = x_github_event or payload.get("event", "unknown")
    logger.info("GitHub webhook received: event=%s", event)

    if event not in ("push", "pull_request"):
        return JSONResponse({"message": f"Event '{event}' ignored"}, status_code=200)

    # Extract changed files from push event
    changed_files: list = []
    if event == "push":
        for commit in payload.get("commits", []):
            changed_files.extend(commit.get("added", []))
            changed_files.extend(commit.get("modified", []))
    elif event == "pull_request":
        # For PR events we just record the metadata; a full clone-and-scan
        # would require additional GitHub API calls.
        pr = payload.get("pull_request", {})
        changed_files = [f"PR #{pr.get('number')} — {pr.get('title', '')}"]

    # Queue an async background scan if we have a scan_db instance
    scan_id = None
    if deps.scan_db is not None and changed_files:
        import uuid
        scan_id = str(uuid.uuid4())
        repo = payload.get("repository", {}).get("full_name", "unknown")
        path_label = f"github:{repo}:{event}"
        try:
            deps.scan_db.create_scan_entry(scan_id, None, path_label, total_rules=0)
            logger.info("Created webhook-triggered scan entry %s for %s", scan_id, repo)
        except Exception as exc:
            logger.warning("Failed to create scan entry for webhook: %s", exc)
            scan_id = None

    return JSONResponse({
        "message": "Webhook received",
        "event": event,
        "changed_files_count": len(changed_files),
        "scan_id": scan_id,
    })


@router.post("/github/pr-comment")
async def post_pr_comment(request: Request):
    """Post scan findings summary as a GitHub PR comment.

    Body: { token, repo, pr_number, scan_id }
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    gh_token = body.get("token")
    repo = body.get("repo")
    pr_number = body.get("pr_number")
    scan_id = body.get("scan_id")

    if not all([gh_token, repo, pr_number, scan_id]):
        return JSONResponse(
            {"error": "token, repo, pr_number, and scan_id are required"},
            status_code=400,
        )

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan database not available"}, status_code=503)

    scan = deps.scan_db.get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Scan not found"}, status_code=404)

    findings = scan.get("findings", []) or []
    sev_counts: dict = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = (f.get("severity") or "LOW").upper()
        if sev in sev_counts:
            sev_counts[sev] += 1

    comment_lines = [
        "## SAST Security Scan Results",
        "",
        f"**Scan ID:** `{scan_id}`",
        f"**Total Findings:** {len(findings)}",
        "",
        "| Severity | Count |",
        "|----------|-------|",
        *[f"| {sev} | {cnt} |" for sev, cnt in sev_counts.items()],
        "",
    ]
    if findings:
        comment_lines.append("### Top Findings")
        for f in findings[:5]:
            file_path = f.get("file") or f.get("file_path", "unknown")
            line = f.get("line") or f.get("line_number", "?")
            rule = f.get("rule_id") or f.get("rule_name", "unknown")
            sev = f.get("severity", "LOW")
            comment_lines.append(f"- **[{sev}]** `{file_path}:{line}` — {rule}")

    comment_body = "\n".join(comment_lines)

    try:
        import urllib.request
        url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
        data = json.dumps({"body": comment_body}).encode()
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Authorization": f"token {gh_token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read())
        return JSONResponse({"success": True, "comment_id": result.get("id"), "url": result.get("html_url")})
    except Exception as exc:
        logger.error("Failed to post GitHub PR comment: %s", exc)
        return JSONResponse({"error": f"GitHub API error: {exc}"}, status_code=502)


_PRE_COMMIT_HOOKS_YAML = """\
repos:
  - repo: local
    hooks:
      - id: sast-scan
        name: SAST Security Scan
        entry: sast-scan
        language: system
        types: [python, javascript, java, go]
        pass_filenames: true
        description: Run SAST scanner on staged files
"""

_INSTALL_SCRIPT = """\
#!/bin/bash
# SAST Pre-commit Hook Installer
set -e

echo "Installing SAST pre-commit hook..."

# Install pre-commit if not present
if ! command -v pre-commit &>/dev/null; then
    pip install pre-commit
fi

# Write hook config if not present
if [ ! -f .pre-commit-config.yaml ]; then
    cat > .pre-commit-config.yaml << 'EOF'
repos:
  - repo: local
    hooks:
      - id: sast-scan
        name: SAST Security Scan
        entry: python -m sast_yaml_rules.cli
        language: system
        types: [python, javascript, java, go]
        pass_filenames: true
EOF
fi

pre-commit install
echo "Pre-commit hook installed successfully!"
"""


@router.get("/pre-commit-hook")
async def get_pre_commit_hook(
    file: str = "yaml",
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return pre-commit-hooks.yaml or install script.

    ?file=yaml  → .pre-commit-hooks.yaml content
    ?file=sh    → install.sh content
    """
    if file == "sh":
        return PlainTextResponse(
            _INSTALL_SCRIPT,
            headers={"Content-Disposition": 'attachment; filename="install-sast-hook.sh"'},
        )
    return PlainTextResponse(
        _PRE_COMMIT_HOOKS_YAML,
        headers={"Content-Disposition": 'attachment; filename=".pre-commit-hooks.yaml"'},
    )

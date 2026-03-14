"""Policy-as-Code routes — define and evaluate scan quality gates."""
from __future__ import annotations

import logging
from typing import Dict, List, Optional

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse

from . import deps

router = APIRouter(prefix="/api", tags=["policy"])
logger = logging.getLogger(__name__)

DEFAULT_POLICY: Dict = {
    "max_critical": 0,
    "max_high": -1,
    "max_medium": -1,
    "min_exploitability": 0.0,
    "fail_on_cwe": [],
    "enabled": True,
}

# In-memory store: user_id -> policy dict
_policies: Dict[str, dict] = {}


def _auth_user(token: Optional[str], authorization: Optional[str]) -> Optional[str]:
    t = deps.token_from_request(token, authorization)
    if not t or deps.user_db is None:
        return None
    return deps.user_db.verify_session(t)


@router.get("/policy")
async def get_policy(
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Return the current user's policy (or the default policy)."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    policy = _policies.get(user_id, DEFAULT_POLICY.copy())
    return JSONResponse(policy)


@router.post("/policy")
async def save_policy(
    request: Request,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Save the current user's policy."""
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON"}, status_code=400)

    # Merge with defaults to fill any missing keys
    policy = DEFAULT_POLICY.copy()
    policy.update({k: v for k, v in body.items() if k in DEFAULT_POLICY})
    _policies[user_id] = policy
    return JSONResponse({"success": True, "policy": policy})


@router.post("/policy/evaluate/{scan_id}")
async def evaluate_policy(
    scan_id: str,
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Evaluate a scan's findings against the user's policy.

    Returns: { passed, violations, counts }
    """
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if deps.scan_db is None:
        return JSONResponse({"error": "Scan DB not available"}, status_code=503)

    policy = _policies.get(user_id, DEFAULT_POLICY.copy())

    if not policy.get("enabled", True):
        return JSONResponse({"passed": True, "violations": [], "counts": {}, "policy_disabled": True})

    findings = deps.scan_db.get_findings(scan_id)
    if findings is None:
        return JSONResponse({"error": "Scan not found"}, status_code=404)

    # Count by severity
    counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = (f.get("severity") or "LOW").upper()
        if sev in counts:
            counts[sev] += 1

    violations: List[str] = []

    # Check max_critical / max_high / max_medium
    for sev_key in ("critical", "high", "medium"):
        limit = policy.get(f"max_{sev_key}", -1)
        if limit >= 0 and counts[sev_key.upper()] > limit:
            violations.append(
                f"{sev_key.upper()} findings ({counts[sev_key.upper()]}) exceed limit ({limit})"
            )

    # Check min_exploitability threshold — flag findings above threshold as risky
    min_exp = float(policy.get("min_exploitability", 0.0))
    if min_exp > 0.0:
        high_exp = [
            f for f in findings
            if (f.get("exploitability_score") or 0.0) >= min_exp
        ]
        if high_exp:
            violations.append(
                f"{len(high_exp)} finding(s) have exploitability score ≥ {min_exp}"
            )

    # Check fail_on_cwe
    forbidden_cwes = set(policy.get("fail_on_cwe", []))
    if forbidden_cwes:
        cwe_hits = [
            f for f in findings
            if (f.get("cwe_id") or "") in forbidden_cwes
        ]
        if cwe_hits:
            hit_cwes = {f.get("cwe_id") for f in cwe_hits}
            violations.append(
                f"Forbidden CWE(s) found: {', '.join(sorted(hit_cwes))}"
            )

    passed = len(violations) == 0
    return JSONResponse({"passed": passed, "violations": violations, "counts": counts})

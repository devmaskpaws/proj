"""Shared dependencies for route modules.

All route modules should import db instances, helpers, and the rate limiter
from here rather than duplicating initialisation logic in main.py.
"""
from __future__ import annotations

from typing import Optional

# ---------------------------------------------------------------------------
# Rate limiter (optional — gracefully disabled if slowapi is not installed)
# ---------------------------------------------------------------------------
try:
    from slowapi import Limiter, _rate_limit_exceeded_handler
    from slowapi.util import get_remote_address
    from slowapi.errors import RateLimitExceeded
    limiter: Optional[Limiter] = Limiter(key_func=get_remote_address)
    SLOWAPI_AVAILABLE = True
except ImportError:
    limiter = None
    SLOWAPI_AVAILABLE = False
    RateLimitExceeded = None  # type: ignore[assignment,misc]
    _rate_limit_exceeded_handler = None  # type: ignore[assignment]

# Convenience: a no-op decorator to use when the limiter is unavailable
_noop = lambda f: f  # noqa: E731


def rate_limit(rule: str):
    """Apply a rate limit rule if slowapi is available, otherwise a no-op."""
    if limiter is not None:
        return limiter.limit(rule)
    return _noop


# ---------------------------------------------------------------------------
# Database singletons — set by main.py after the app is created
# ---------------------------------------------------------------------------
user_db = None   # type: ignore[assignment]  # UserDB instance
scan_db = None   # type: ignore[assignment]  # ScanDB instance
rbac = None      # type: ignore[assignment]  # RBAC instance


# ---------------------------------------------------------------------------
# Shared helper utilities
# ---------------------------------------------------------------------------
def token_from_request(token: Optional[str], authorization: Optional[str]) -> Optional[str]:
    """Extract bearer token from query param or Authorization header."""
    if token:
        return token
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1]
    return None

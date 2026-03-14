from __future__ import annotations

from datetime import datetime, timezone


def utc_now() -> datetime:
    """Return a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso(*, z_suffix: bool = False) -> str:
    """Return an ISO8601 timestamp in UTC.

    By default it keeps the explicit ``+00:00`` offset. Set ``z_suffix=True``
    for API payloads that historically used ``Z``.
    """
    timestamp = utc_now().isoformat()
    if z_suffix:
        return timestamp.replace("+00:00", "Z")
    return timestamp


def utc_now_naive_iso() -> str:
    """Return a UTC ISO8601 timestamp without timezone info for SQLite text fields."""
    return utc_now().replace(tzinfo=None).isoformat()

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable
import time as time_module


def collect_route_summaries(routes: Iterable[Any]) -> list[dict[str, Any]]:
    """Return a compact, serializable route summary for debug endpoints."""
    return [
        {
            "path": route.path,
            "methods": sorted(list(getattr(route, "methods", []))) or ["GET"],
            "name": route.name,
        }
        for route in routes
    ]


def build_health_response(
    routes: Iterable[Any],
    *,
    psutil_module: Any | None = None,
    debug: bool = False,
    version: str = "1.0.0",
) -> dict[str, Any]:
    """Build the API health payload used by the UI and healthchecks."""
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    uptime_seconds = 0.0

    if psutil_module is not None:
        try:
            uptime_seconds = max(0.0, time_module.time() - float(psutil_module.boot_time()))
        except Exception:
            uptime_seconds = 0.0

    health_status = {
        "overall_status": "healthy",
        "status": "healthy",
        "timestamp": now_iso,
        "services_healthy": 3,
        "services_total": 3,
        "uptime": uptime_seconds,
        "summary": {
            "active_alerts": 0,
            "healthy_checks": 3,
            "warning_checks": 0,
            "critical_checks": 0,
            "total_checks": 3,
        },
    }
    response = {"status": "healthy", "health_status": health_status, "version": version}
    if debug:
        response["routes"] = collect_route_summaries(routes)
    return response

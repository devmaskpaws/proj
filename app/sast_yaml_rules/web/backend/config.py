from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Union


def resolve_rules_dir(
    env_path: Optional[str] = None,
    *,
    base_file: Optional[Union[str, Path]] = None,
) -> str:
    """Resolve the built-in rules directory for repo and container layouts."""
    if env_path:
        return env_path

    current_file = Path(base_file or __file__).resolve()
    candidates = [
        current_file.parents[3] / "tools",
        current_file.parents[4] / "app" / "tools" if len(current_file.parents) > 4 else None,
        Path("/app/tools"),
    ]

    for candidate in candidates:
        if candidate and candidate.exists():
            return str(candidate)

    fallback = next((candidate for candidate in candidates if candidate is not None), Path("/app/tools"))
    return str(fallback)


def resolve_allowed_origins(env_value: Optional[str] = None) -> list[str]:
    """Parse the allowed origins env var into a normalized list."""
    raw_value = env_value if env_value is not None else os.environ.get("SAST_ALLOWED_ORIGINS", "")
    raw_value = raw_value.strip()
    if not raw_value:
        return ["*"]
    return [origin.strip() for origin in raw_value.split(",") if origin.strip()]

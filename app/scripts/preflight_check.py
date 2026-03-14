#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def _print_result(status: str, message: str) -> None:
    print(f"[{status}] {message}")


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    failures: list[str] = []
    warnings: list[str] = []

    rules_dir = Path(os.environ.get("SAST_RULES_DIR", repo_root / "tools"))
    data_dir = repo_root / "data"
    frontend_dir = repo_root / "web" / "frontend"
    frontend_dist = frontend_dir / "dist"
    cache_file = data_dir / "result_cache.json"

    if rules_dir.exists():
        rule_files = list(rules_dir.glob("**/*.yml")) + list(rules_dir.glob("**/*.yaml"))
        if rule_files:
            _print_result("OK", f"Rules directory found: {rules_dir} ({len(rule_files)} rule files)")
        else:
            warnings.append(f"Rules directory exists but contains no YAML rules: {rules_dir}")
    else:
        failures.append(f"Rules directory not found: {rules_dir}")

    if data_dir.exists():
        _print_result("OK", f"Data directory found: {data_dir}")
    else:
        warnings.append(f"Data directory missing, it will be created at runtime: {data_dir}")

    if cache_file.exists():
        try:
            with cache_file.open("r", encoding="utf-8") as fh:
                json.load(fh)
            _print_result("OK", f"Result cache is valid JSON: {cache_file}")
        except Exception as exc:
            failures.append(f"Result cache is not valid JSON: {cache_file} ({exc})")

    if frontend_dir.exists():
        _print_result("OK", f"Frontend source found: {frontend_dir}")
        if not frontend_dist.exists():
            warnings.append(f"Frontend dist missing, run `npm run build` in {frontend_dir}")
    else:
        warnings.append(f"Frontend source directory missing: {frontend_dir}")

    ai_provider = os.environ.get("SAST_AI_PROVIDER", "ollama").strip().lower()
    if ai_provider == "google" and not os.environ.get("SAST_AI_API_KEY"):
        warnings.append("SAST_AI_PROVIDER=google but SAST_AI_API_KEY is not set")
    elif ai_provider == "ollama" and not os.environ.get("OLLAMA_BASE_URL"):
        warnings.append("OLLAMA_BASE_URL is not set; default runtime fallback will be used")

    for message in warnings:
        _print_result("WARN", message)

    for message in failures:
        _print_result("FAIL", message)

    if failures:
        return 1

    _print_result("OK", "Preflight checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

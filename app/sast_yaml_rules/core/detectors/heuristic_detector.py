from __future__ import annotations

from typing import Any, Dict, List


def match(ir: Any, rule: Dict[str, Any]) -> List[Dict[str, Any]]:
	"""Apply simple heuristics to IR based on indicators.

	Returns findings with severity derived from indicator strength.
	"""
	ind = getattr(ir, "indicators", {}) or {}
	findings: List[Dict[str, Any]] = []
	language = getattr(ir, "language", "")

	def add(line: int, code: str, kind: str, sev: str) -> None:
		findings.append({
			"line": line,
			"code_snippet": code,
			"match_type": kind,
			"severity": sev,
		})

	if language == "python":
		if ind.get("has_eval"):
			for c in getattr(ir, "calls", []):
				if getattr(c, "name", "") == "eval":
					add(getattr(c, "lineno", 1), getattr(c, "code", ""), "heuristic", "HIGH")
		if ind.get("uses_subprocess") or ind.get("uses_os_system"):
			for c in getattr(ir, "calls", []):
				if getattr(c, "name", "").startswith("subprocess.") or getattr(c, "name", "") == "os.system":
					add(getattr(c, "lineno", 1), getattr(c, "code", ""), "heuristic", "MEDIUM")
		if ind.get("has_sql_execute"):
			for c in getattr(ir, "calls", []):
				if getattr(c, "name", "").endswith("execute"):
					add(getattr(c, "lineno", 1), getattr(c, "code", ""), "heuristic", "MEDIUM")

	elif language == "javascript":
		if ind.get("has_eval"):
			for c in getattr(ir, "calls", []):
				if getattr(c, "name", "") == "eval":
					add(getattr(c, "lineno", 1), getattr(c, "code", ""), "heuristic", "HIGH")
		if ind.get("uses_innerhtml") or ind.get("uses_document_write"):
			for c in getattr(ir, "calls", []):
				name = getattr(c, "name", "")
				if "innerHTML" in name or name == "document.write":
					add(getattr(c, "lineno", 1), getattr(c, "code", ""), "heuristic", "MEDIUM")

	return findings

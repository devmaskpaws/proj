from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


_PY_SOURCES = ["input(", "request.args", "request.form", "sys.argv", "os.environ"]
_PY_SINKS = ["eval", "exec", "subprocess.", "os.system", "execute("]

_JS_SOURCES = ["req.query", "req.body", "location.search", "process.env", "window.name"]
_JS_SINKS = ["eval", "document.write", "innerHTML", "child_process.exec"]


def analyze(ir: Any, rules: List[Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
	"""Very simple taint detection within a single file.

	This tracks presence of sources and sinks in lines; if both occur in the same function or file vicinity, emits a finding.
	"""
	language = getattr(ir, "language", "")
	findings: List[Dict[str, Any]] = []
	lines = getattr(ir, "lines", [])

	if language == "python":
		source_lines = set()
		sink_calls = []
		for idx, line in enumerate(lines, start=1):
			if any(src in line for src in _PY_SOURCES):
				source_lines.add(idx)
			for sink in _PY_SINKS:
				if sink in line:
					sink_calls.append((idx, line))
		for s_line in sorted(source_lines):
			for c_line, code in sink_calls:
				if abs(c_line - s_line) <= 30:  # simple proximity heuristic
					findings.append({
						"line": c_line,
						"code_snippet": code,
						"match_type": "taint",
						"severity": "HIGH",
						"taint_path": [f"line {s_line} -> line {c_line}"],
					})

	elif language == "javascript":
		source_lines = set()
		sink_calls = []
		for idx, line in enumerate(lines, start=1):
			if any(src in line for src in _JS_SOURCES):
				source_lines.add(idx)
			for sink in _JS_SINKS:
				if sink in line:
					sink_calls.append((idx, line))
		for s_line in sorted(source_lines):
			for c_line, code in sink_calls:
				if abs(c_line - s_line) <= 30:
					findings.append({
						"line": c_line,
						"code_snippet": code,
						"match_type": "taint",
						"severity": "HIGH",
						"taint_path": [f"line {s_line} -> line {c_line}"],
					})

	return findings


def analyze_cross_file(
	all_irs: List[Tuple[str, str, Any]],
	call_graph: Any,
) -> List[Dict[str, Any]]:
	"""Track taint sources across file boundaries via function calls.

	Algorithm:
	1. Collect all taint source occurrences with (file, source_line, source_var) across all files.
	2. For each call edge in the call graph that passes a tainted variable to a function,
	   look up that function's definition file.
	3. In the definition file, check whether any of the function's parameters reach a sink
	   within a reasonable proximity window.
	4. Emit a cross-file finding with the full taint path.
	"""
	findings: List[Dict[str, Any]] = []

	# Step 1 – collect per-file sources
	# source_info: list of (file, line, source_text, language)
	source_info: List[Tuple[str, int, str, str]] = []
	for file_path, language, ir in all_irs:
		if ir is None:
			continue
		lines: List[str] = getattr(ir, "lines", [])
		sources = _PY_SOURCES if language == "python" else _JS_SOURCES if language in ("javascript", "typescript") else []
		for lineno, raw in enumerate(lines, start=1):
			for src in sources:
				if src in raw:
					source_info.append((file_path, lineno, src, language))
					break

	if not source_info:
		return findings

	# Build a quick lookup: callee_name -> FunctionDef
	get_func = call_graph.get_function_def if call_graph is not None else lambda _: None

	# Build a lookup for IR by file_path
	ir_by_file: Dict[str, Tuple[str, Any]] = {}
	for file_path, language, ir in all_irs:
		if ir is not None:
			ir_by_file[file_path] = (language, ir)

	# Step 2 – for each call edge, check if it originates near a taint source
	seen: set = set()
	for edge in (call_graph.calls if call_graph is not None else []):
		func_def = get_func(edge.callee_name)
		if func_def is None:
			continue
		# Skip intra-file edges (those are already handled by single-file analysis)
		if func_def.file == edge.caller_file:
			continue

		# Check whether any source in the caller file is close to this call edge
		matching_sources = [
			(f, sl, st)
			for (f, sl, st, _lang) in source_info
			if f == edge.caller_file and abs(sl - edge.caller_line) <= 30
		]
		if not matching_sources:
			continue

		# Step 3 – check function body for sinks
		callee_lang, callee_ir = ir_by_file.get(func_def.file, (None, None))
		if callee_ir is None:
			continue
		callee_lines: List[str] = getattr(callee_ir, "lines", [])
		sinks = _PY_SINKS if callee_lang == "python" else _JS_SINKS if callee_lang in ("javascript", "typescript") else []

		func_body_start = func_def.start_line
		func_body_end = min(func_body_start + 60, len(callee_lines))

		for sink_lineno in range(func_body_start, func_body_end + 1):
			raw_line = callee_lines[sink_lineno - 1] if 0 < sink_lineno <= len(callee_lines) else ""
			if not any(sink in raw_line for sink in sinks):
				continue

			# De-duplicate
			key = (edge.caller_file, edge.caller_line, func_def.file, sink_lineno)
			if key in seen:
				continue
			seen.add(key)

			# Step 4 – emit finding
			src_file, src_line, src_text = matching_sources[0]
			taint_path = [
				f"{src_file}:{src_line} [source: {src_text}]",
				f"  -> call {edge.callee_name}() at {edge.caller_file}:{edge.caller_line}",
				f"  -> {func_def.file}:{sink_lineno} [sink in {edge.callee_name}]",
			]
			findings.append({
				"file": func_def.file,
				"line": sink_lineno,
				"code_snippet": raw_line.strip(),
				"match_type": "taint_cross_file",
				"severity": "HIGH",
				"vulnerability_type": "Cross-File Taint Flow",
				"cwe_id": "CWE-20",
				"description": (
					f"Tainted data from {src_file}:{src_line} flows into "
					f"{edge.callee_name}() (defined in {func_def.file}) "
					f"reaching a dangerous sink at line {sink_lineno}."
				),
				"taint_path": taint_path,
			})
			logger.debug("[TAINT-XFILE] %s", " | ".join(taint_path))

	if findings:
		logger.info("[TAINT-XFILE] Found %d cross-file taint findings", len(findings))
	return findings

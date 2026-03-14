"""Simple cross-file call graph built from parsed IRs.

Only extracts the information needed to support cross-file taint analysis:
function definitions, call sites, and imports.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class FunctionDef:
	name: str
	file: str
	start_line: int
	params: List[str] = field(default_factory=list)


@dataclass
class CallEdge:
	caller_file: str
	caller_line: int
	callee_name: str
	args_text: str


# Patterns for extracting defs/calls from source lines
_PY_DEF = re.compile(r'^\s*def\s+(\w+)\s*\(([^)]*)\)')
_PY_CALL = re.compile(r'(\w+)\s*\(([^)]*)\)')
_JS_FUNC_DEF = re.compile(r'(?:function\s+(\w+)\s*\(([^)]*)\))|(?:(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>)')
_JS_CALL = re.compile(r'(\w+)\s*\(([^)]*)\)')
_PY_IMPORT = re.compile(r'^\s*(?:from\s+\S+\s+)?import\s+(.+)')
_JAVA_DEF = re.compile(
	r'(?:public|private|protected|static|final|\s)+[\w<>\[\]]+\s+(\w+)\s*\(([^)]*)\)\s*(?:throws[^{]*)?\{'
)
_GO_DEF = re.compile(r'func\s+(?:\(\w+\s+\*?\w+\)\s+)?(\w+)\s*\(([^)]*)\)')
_GENERIC_CALL = re.compile(r'\b(\w+)\s*\(([^)]*)\)')


class CallGraph:
	"""Lightweight call graph extracted from multiple source IRs."""

	def __init__(self) -> None:
		self.functions: Dict[str, FunctionDef] = {}   # name -> FunctionDef (last wins)
		self.calls: List[CallEdge] = []
		self.imports: Dict[str, List[str]] = {}       # file -> [imported names]

	def build(self, irs: List[Tuple[str, str, Any]]) -> None:
		"""Extract function defs and calls from all parsed IRs.

		*irs* is a list of (file_path, language, ir_object) tuples where each
		ir_object has a `.lines` attribute containing source lines.
		"""
		for file_path, language, ir in irs:
			if ir is None:
				continue
			lines: List[str] = getattr(ir, "lines", [])
			self._extract_from_lines(file_path, language, lines)

	def _extract_from_lines(
		self,
		file_path: str,
		language: str,
		lines: List[str],
	) -> None:
		imported: List[str] = []
		if language == "python":
			for lineno, raw in enumerate(lines, start=1):
				# Function definitions
				m = _PY_DEF.match(raw)
				if m:
					name = m.group(1)
					params = [p.strip().split(":")[0].strip() for p in m.group(2).split(",") if p.strip()]
					self.functions[name] = FunctionDef(name=name, file=file_path, start_line=lineno, params=params)
					continue
				# Imports
				imp = _PY_IMPORT.match(raw)
				if imp:
					for part in imp.group(1).split(","):
						name_part = part.strip().split(" as ")[0].strip()
						if name_part:
							imported.append(name_part)
					continue
				# Calls
				for cm in _PY_CALL.finditer(raw):
					self.calls.append(CallEdge(
						caller_file=file_path,
						caller_line=lineno,
						callee_name=cm.group(1),
						args_text=cm.group(2),
					))

		elif language in ("javascript", "typescript"):
			for lineno, raw in enumerate(lines, start=1):
				# Function definitions
				m = _JS_FUNC_DEF.search(raw)
				if m:
					if m.group(1):
						name, params_raw = m.group(1), m.group(2)
					else:
						name, params_raw = m.group(3), m.group(4)
					params = [p.strip() for p in params_raw.split(",") if p.strip()]
					self.functions[name] = FunctionDef(name=name, file=file_path, start_line=lineno, params=params)
				# Calls
				for cm in _JS_CALL.finditer(raw):
					self.calls.append(CallEdge(
						caller_file=file_path,
						caller_line=lineno,
						callee_name=cm.group(1),
						args_text=cm.group(2),
					))

		elif language == "java":
			for lineno, raw in enumerate(lines, start=1):
				# Function/method definitions
				m = _JAVA_DEF.search(raw)
				if m:
					name = m.group(1)
					params = [p.strip().split()[-1] if p.strip() else "" for p in m.group(2).split(",") if p.strip()]
					self.functions[name] = FunctionDef(name=name, file=file_path, start_line=lineno, params=params)
					continue
				# Calls
				for cm in _GENERIC_CALL.finditer(raw):
					self.calls.append(CallEdge(
						caller_file=file_path,
						caller_line=lineno,
						callee_name=cm.group(1),
						args_text=cm.group(2),
					))

		elif language == "go":
			for lineno, raw in enumerate(lines, start=1):
				# Function definitions
				m = _GO_DEF.search(raw)
				if m:
					name = m.group(1)
					params = [p.strip() for p in m.group(2).split(",") if p.strip()]
					self.functions[name] = FunctionDef(name=name, file=file_path, start_line=lineno, params=params)
					continue
				# Calls
				for cm in _GENERIC_CALL.finditer(raw):
					self.calls.append(CallEdge(
						caller_file=file_path,
						caller_line=lineno,
						callee_name=cm.group(1),
						args_text=cm.group(2),
					))

		if imported:
			self.imports[file_path] = imported

	def get_function_def(self, name: str) -> Optional[FunctionDef]:
		return self.functions.get(name)

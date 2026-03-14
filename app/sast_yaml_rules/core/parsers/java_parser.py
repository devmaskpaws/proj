from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class CallSite:
	name: str
	lineno: int
	code: str


@dataclass
class IR:
	language: str = "java"
	source: str = ""
	functions: List[str] = field(default_factory=list)
	calls: List[CallSite] = field(default_factory=list)
	assignments: List[str] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	imports: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)


_DEF_SINKS = {
	"executeQuery", "execute", "createStatement", "prepareStatement",
	"Runtime.exec", "ProcessBuilder", "getParameter", "getHeader",
	"evaluate", "eval"
}


def parse_file(path: str) -> IR:
	"""Parse a Java file into IR using regex-based parsing.
	
	For production, this should use JavaParser or similar.
	"""
	with open(path, "r", encoding="utf-8") as f:
		source = f.read()
	lines = source.splitlines()
	
	ir = IR(language="java", source=source, lines=lines)
	
	# Extract imports
	import_pattern = re.compile(r'^import\s+(?:static\s+)?([\w.]+(?:\*)?);', re.MULTILINE)
	for match in import_pattern.finditer(source):
		ir.imports.append(match.group(1))
	
	# Extract function definitions
	method_pattern = re.compile(r'\b(public|private|protected|static)\s+(?:final\s+)?\w+\s+(\w+)\s*\(', re.MULTILINE)
	for match in method_pattern.finditer(source):
		ir.functions.append(match.group(2))
	
	# Extract method calls (simple regex approach)
	call_pattern = re.compile(r'(\w+(?:\.\w+)*)\s*\(', re.MULTILINE)
	for idx, line in enumerate(lines, start=1):
		# Basic string extraction
		string_matches = re.findall(r'"(?:[^"\\]|\\.)*"', line)
		ir.strings.extend(string_matches)
		
		# Find method calls
		for match in call_pattern.finditer(line):
			call_name = match.group(1)
			if call_name not in ["if", "while", "for", "catch", "switch"]:
				ir.calls.append(CallSite(
					name=call_name,
					lineno=idx,
					code=line.strip()
				))
	
	# Set indicators
	ir.indicators = {
		"has_sql_execute": any(c.name in ["executeQuery", "execute", "createStatement"] for c in ir.calls),
		"uses_prepared_statement": any("PreparedStatement" in i for i in ir.imports),
		"uses_runtime_exec": any("Runtime.exec" in c.name or "ProcessBuilder" in c.name for c in ir.calls),
		"reads_user_input": any("getParameter" in c.name or "getHeader" in c.name for c in ir.calls),
		"has_eval": any("evaluate" in c.name or "eval" in c.name.lower() for c in ir.calls),
	}
	
	return ir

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
	language: str = "go"
	source: str = ""
	functions: List[str] = field(default_factory=list)
	calls: List[CallSite] = field(default_factory=list)
	assignments: List[str] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	imports: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)


_DEF_SINKS = {
	"exec.Command", "os/exec.Command", "sql.DB.Query", "sql.DB.Exec",
	"template.Execute", "fmt.Sprintf", "fmt.Printf"
}


def parse_file(path: str) -> IR:
	"""Parse a Go file into IR using regex-based parsing.
	
	For production, this should use go/ast or similar.
	"""
	with open(path, "r", encoding="utf-8") as f:
		source = f.read()
	lines = source.splitlines()
	
	ir = IR(language="go", source=source, lines=lines)
	
	# Extract imports
	import_pattern = re.compile(r'^import\s+(?:\(([\s\S]*?)\)|"([^"]+)"|`([^`]+)`)', re.MULTILINE)
	for match in import_pattern.finditer(source):
		if match.group(1):
			block = match.group(1)
			for imp_match in re.finditer(r'"([^"]+)"|`([^`]+)`', block):
				import_path = imp_match.group(1) or imp_match.group(2)
				if import_path:
					ir.imports.append(import_path)
			continue
		import_path = match.group(2) or match.group(3)
		if import_path:
			ir.imports.append(import_path)
	
	# Extract function definitions
	func_pattern = re.compile(r'func\s+(\w+)\s*\(', re.MULTILINE)
	for match in func_pattern.finditer(source):
		ir.functions.append(match.group(1))
	
	# Extract method calls and assignments
	for idx, line in enumerate(lines, start=1):
		# Basic string extraction
		string_matches = re.findall(r'`(?:[^`\\]|\\.)*`|"(?:[^"\\]|\\.)*"', line)
		ir.strings.extend(string_matches)
		
		# Find function calls
		call_pattern = re.compile(r'(\w+(?:\.\w+)*)\s*\(', re.MULTILINE)
		for match in call_pattern.finditer(line):
			call_name = match.group(1)
			if call_name not in ["if", "for", "switch", "case", "go", "defer"]:
				ir.calls.append(CallSite(
					name=call_name,
					lineno=idx,
					code=line.strip()
				))
		
		# Find assignments
		assign_pattern = re.compile(r'(\w+)\s*:?=\s*')
		for match in assign_pattern.finditer(line):
			ir.assignments.append(match.group(1))
	
	# Set indicators
	ir.indicators = {
		"has_sql_execute": any(
			c.name in ["Query", "Exec", "QueryRow"] or c.name.endswith((".Query", ".Exec", ".QueryRow"))
			for c in ir.calls
		),
		"uses_database_sql": any("database/sql" in i for i in ir.imports),
		"uses_exec": any("exec.Command" in c.name or "os/exec" in c.name for c in ir.calls),
		"uses_os_exec": any("os/exec" in i for i in ir.imports),
		"uses_template": any("template" in c.name for c in ir.calls),
		"uses_fmt_sprintf": any("fmt.Sprintf" in c.name for c in ir.calls),
		"has_user_input": any("os.Args" in line or "flag" in i for i in ir.imports for line in lines),
	}
	
	return ir

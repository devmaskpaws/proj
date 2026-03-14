"""TypeScript/TSX parser — regex-based IR extraction.

Extends the JS regex parser with TypeScript-specific patterns:
type annotations, interfaces, enums, decorators, and async/await.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class CallSite:
	name: str
	lineno: int
	code: str


@dataclass
class IR:
	language: str = "typescript"
	source: str = ""
	calls: List[CallSite] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)
	imports: List[str] = field(default_factory=list)
	type_defs: List[str] = field(default_factory=list)


# Dangerous sinks (same as JS plus TS-specific)
_SINK_PATTERNS = [
	(re.compile(r"\beval\s*\("), "eval"),
	(re.compile(r"document\.write\s*\("), "document.write"),
	(re.compile(r"\.innerHTML\s*="), "innerHTML"),
	(re.compile(r"child_process\.exec\s*\("), "child_process.exec"),
	(re.compile(r"execSync\s*\("), "execSync"),
	(re.compile(r"\.innerHTML\s*\+?="), "innerHTML"),
	(re.compile(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML"),
	(re.compile(r"\.outerHTML\s*="), "outerHTML"),
]

_IMPORT_RE = re.compile(r'(?:import|require)\s*[\(\{]?\s*["\']([^"\']+)["\']')
_TYPE_DEF_RE = re.compile(r'(?:interface|type|enum)\s+(\w+)')
_STRING_RE = re.compile(r'["\']([^"\'\\]{4,})["\']')


def parse_file(path: str) -> IR:
	with open(path, "r", encoding="utf-8", errors="replace") as fh:
		source = fh.read()

	lines = source.splitlines()
	ir = IR(language="typescript", source=source, lines=lines)

	for idx, line in enumerate(lines, start=1):
		stripped = line.strip()

		# Skip comments
		if stripped.startswith("//") or stripped.startswith("*"):
			continue

		# Detect dangerous call sites
		for pattern, sink_name in _SINK_PATTERNS:
			if pattern.search(line):
				ir.calls.append(CallSite(name=sink_name, lineno=idx, code=line))

		# Imports
		for m in _IMPORT_RE.finditer(line):
			ir.imports.append(m.group(1))

		# Type/Interface/Enum definitions
		for m in _TYPE_DEF_RE.finditer(line):
			ir.type_defs.append(m.group(1))

		# String literals
		for m in _STRING_RE.finditer(line):
			ir.strings.append(m.group(1))

	ir.indicators = {
		"has_eval": any(c.name == "eval" for c in ir.calls),
		"uses_innerhtml": any("innerHTML" in c.name for c in ir.calls),
		"uses_document_write": any("document.write" in c.name for c in ir.calls),
		"uses_dangerously_set_inner_html": any("dangerouslySetInnerHTML" in c.name for c in ir.calls),
		"has_exec": any("exec" in c.name.lower() for c in ir.calls),
	}
	return ir

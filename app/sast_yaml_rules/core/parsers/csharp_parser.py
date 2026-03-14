"""C# parser — regex-based IR extraction.

Detects dangerous API calls common in .NET security vulnerabilities:
SQL injection, XXE, deserialization, command injection, etc.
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
	language: str = "csharp"
	source: str = ""
	calls: List[CallSite] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)
	imports: List[str] = field(default_factory=list)


_SINK_PATTERNS = [
	# SQL injection sinks
	(re.compile(r'ExecuteNonQuery|ExecuteScalar|ExecuteReader', re.I), "sql_execute"),
	(re.compile(r'new SqlCommand\s*\(', re.I), "SqlCommand"),
	(re.compile(r'CommandText\s*=', re.I), "CommandText_assign"),
	# Command injection
	(re.compile(r'Process\.Start\s*\(', re.I), "Process.Start"),
	(re.compile(r'new ProcessStartInfo\s*\(', re.I), "ProcessStartInfo"),
	(re.compile(r'cmd\.exe|powershell', re.I), "shell_command"),
	# Deserialization
	(re.compile(r'BinaryFormatter\s*\(', re.I), "BinaryFormatter"),
	(re.compile(r'JsonConvert\.DeserializeObject|JsonSerializer\.Deserialize', re.I), "json_deserialize"),
	(re.compile(r'XmlSerializer\s*\(', re.I), "XmlSerializer"),
	(re.compile(r'ObjectStateFormatter', re.I), "ObjectStateFormatter"),
	# XXE
	(re.compile(r'XmlDocument\s*\(\s*\)|XmlReader\.Create', re.I), "xml_parse"),
	(re.compile(r'DtdProcessing\s*=\s*DtdProcessing\.Parse', re.I), "XXE_dtd_parse"),
	# Path traversal
	(re.compile(r'File\.(Read|Write|Open|Delete|Exists)', re.I), "file_access"),
	(re.compile(r'Path\.Combine\s*\(', re.I), "Path.Combine"),
	# Crypto
	(re.compile(r'MD5\.Create|SHA1\.Create|DES\.Create', re.I), "weak_crypto"),
	(re.compile(r'new RNGCryptoServiceProvider\s*\(\s*\)', re.I), "rng_crypto"),
	# Reflection
	(re.compile(r'Assembly\.Load|Type\.GetType\s*\(', re.I), "reflection"),
]

_USING_RE = re.compile(r'^\s*using\s+([\w\.]+)\s*;')
_STRING_RE = re.compile(r'"([^"\\]{4,})"')


def parse_file(path: str) -> IR:
	with open(path, "r", encoding="utf-8", errors="replace") as fh:
		source = fh.read()

	lines = source.splitlines()
	ir = IR(language="csharp", source=source, lines=lines)

	for idx, line in enumerate(lines, start=1):
		stripped = line.strip()

		# Skip single-line comments
		if stripped.startswith("//"):
			continue

		# using directives
		m = _USING_RE.match(line)
		if m:
			ir.imports.append(m.group(1))

		# Dangerous sinks
		for pattern, sink_name in _SINK_PATTERNS:
			if pattern.search(line):
				ir.calls.append(CallSite(name=sink_name, lineno=idx, code=line))

		# String literals
		for m in _STRING_RE.finditer(line):
			ir.strings.append(m.group(1))

	ir.indicators = {
		"has_sql_injection_risk": any("sql" in c.name.lower() or "Command" in c.name for c in ir.calls),
		"has_command_injection_risk": any("Process" in c.name or "shell" in c.name for c in ir.calls),
		"has_deserialization": any("BinaryFormatter" in c.name or "deserialize" in c.name.lower() for c in ir.calls),
		"has_xxe_risk": any("xml" in c.name.lower() or "XXE" in c.name for c in ir.calls),
		"has_weak_crypto": any("MD5" in c.name or "SHA1" in c.name or "DES" in c.name for c in ir.calls),
	}
	return ir

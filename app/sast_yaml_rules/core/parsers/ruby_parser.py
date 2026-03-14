"""Ruby parser — regex-based IR extraction.

Detects dangerous Ruby/Rails patterns: eval, system, SQL injection,
deserialization, and common Rails-specific vulnerabilities.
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
	language: str = "ruby"
	source: str = ""
	calls: List[CallSite] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)
	imports: List[str] = field(default_factory=list)


_SINK_PATTERNS = [
	# Code execution
	(re.compile(r'\beval\s*[\(\{]', re.I), "eval"),
	(re.compile(r'\binstance_eval\b|\bclass_eval\b|\bmodule_eval\b', re.I), "instance_eval"),
	(re.compile(r'\bsend\s*\(', re.I), "dynamic_send"),
	# OS command injection
	(re.compile(r'\bsystem\s*[\(\s]|\bexec\s*[\(\s]|%x\{', re.I), "os_exec"),
	(re.compile(r'`[^`]+`'), "backtick_exec"),
	(re.compile(r'\bOpen3\.popen\b|\bIO\.popen\b', re.I), "popen"),
	# SQL injection
	(re.compile(r'\.where\s*\(["\']\s*\#\{', re.I), "sql_string_interpolation"),
	(re.compile(r'ActiveRecord::Base\.connection\.execute', re.I), "raw_sql"),
	(re.compile(r'\.find_by_sql\s*\(', re.I), "find_by_sql"),
	# Mass assignment
	(re.compile(r'\.update_attributes\s*\(params\b', re.I), "mass_assignment"),
	(re.compile(r'attr_accessible\b', re.I), "attr_accessible"),
	# Deserialization
	(re.compile(r'\bMarshal\.load\s*\(|\bMarshal\.restore\s*\(', re.I), "marshal_load"),
	(re.compile(r'YAML\.load\s*\(', re.I), "yaml_load"),
	# File access
	(re.compile(r'\bFile\.(read|open|write|delete)\s*\(', re.I), "file_access"),
	(re.compile(r'\bDir\.(glob|entries)\s*\(', re.I), "dir_listing"),
	# Crypto
	(re.compile(r'\bMD5\b|\bOpenSSL::Digest::MD5\b', re.I), "weak_hash_md5"),
	(re.compile(r'\bSHA1\b|\bOpenSSL::Digest::SHA1\b', re.I), "weak_hash_sha1"),
	# Redirect
	(re.compile(r'\bredirect_to\s+params\b', re.I), "open_redirect"),
]

_REQUIRE_RE = re.compile(r"^\s*require(?:_relative)?\s+['\"]([^'\"]+)['\"]")
_STRING_RE = re.compile(r'["\']([^"\'\\]{4,})["\']')


def parse_file(path: str) -> IR:
	with open(path, "r", encoding="utf-8", errors="replace") as fh:
		source = fh.read()

	lines = source.splitlines()
	ir = IR(language="ruby", source=source, lines=lines)

	for idx, line in enumerate(lines, start=1):
		stripped = line.strip()

		# Skip comments
		if stripped.startswith("#"):
			continue

		# Require directives
		m = _REQUIRE_RE.match(line)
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
		"has_eval": any(c.name in ("eval", "instance_eval") for c in ir.calls),
		"has_os_exec": any("exec" in c.name for c in ir.calls),
		"has_sql_risk": any("sql" in c.name for c in ir.calls),
		"has_deserialization": any("marshal" in c.name.lower() or "yaml" in c.name.lower() for c in ir.calls),
		"has_weak_hash": any("weak_hash" in c.name for c in ir.calls),
		"has_mass_assignment": any("mass_assignment" in c.name for c in ir.calls),
	}
	return ir

"""PHP parser — regex-based IR extraction.

Detects dangerous PHP function calls: eval, exec, system, SQL injection
sinks, file inclusion, and deserialization vulnerabilities.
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
	language: str = "php"
	source: str = ""
	calls: List[CallSite] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)
	imports: List[str] = field(default_factory=list)


_SINK_PATTERNS = [
	# Code execution
	(re.compile(r'\beval\s*\(', re.I), "eval"),
	(re.compile(r'\bassert\s*\(', re.I), "assert"),
	(re.compile(r'\bpreg_replace\s*\(.*?/e', re.I), "preg_replace_e"),
	# OS command injection
	(re.compile(r'\b(exec|system|passthru|shell_exec|popen|proc_open)\s*\(', re.I), "os_exec"),
	(re.compile(r'`[^`]+`'), "backtick_exec"),
	# SQL injection
	(re.compile(r'\b(mysql_query|mysqli_query|pg_query|oci_execute)\s*\(', re.I), "sql_query"),
	(re.compile(r'\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[', re.I), "user_input"),
	# File inclusion
	(re.compile(r'\b(include|require|include_once|require_once)\s*[\(\s]', re.I), "file_include"),
	(re.compile(r'\b(file_get_contents|file_put_contents|fopen|readfile)\s*\(', re.I), "file_access"),
	# Deserialization
	(re.compile(r'\bunserialize\s*\(', re.I), "unserialize"),
	# XSS
	(re.compile(r'\becho\s+\$_(GET|POST|REQUEST|COOKIE)', re.I), "xss_echo"),
	(re.compile(r'\bprint\s+\$_(GET|POST|REQUEST|COOKIE)', re.I), "xss_print"),
	# Crypto
	(re.compile(r'\bmd5\s*\(|\bsha1\s*\(', re.I), "weak_hash"),
	# LDAP
	(re.compile(r'\bldap_search\s*\(', re.I), "ldap_search"),
]

_REQUIRE_RE = re.compile(r'(?:require|include)(?:_once)?\s*[\(\s]["\']([^"\']+)["\']', re.I)
_STRING_RE = re.compile(r'["\']([^"\'\\]{4,})["\']')


def parse_file(path: str) -> IR:
	with open(path, "r", encoding="utf-8", errors="replace") as fh:
		source = fh.read()

	lines = source.splitlines()
	ir = IR(language="php", source=source, lines=lines)

	for idx, line in enumerate(lines, start=1):
		stripped = line.strip()

		# Skip comments
		if stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("*"):
			continue

		# Require/include directives
		for m in _REQUIRE_RE.finditer(line):
			ir.imports.append(m.group(1))

		# Dangerous sinks
		for pattern, sink_name in _SINK_PATTERNS:
			if pattern.search(line):
				ir.calls.append(CallSite(name=sink_name, lineno=idx, code=line))

		# String literals
		for m in _STRING_RE.finditer(line):
			ir.strings.append(m.group(1))

	ir.indicators = {
		"has_eval": any(c.name == "eval" for c in ir.calls),
		"has_os_exec": any("exec" in c.name for c in ir.calls),
		"has_sql_risk": any("sql" in c.name for c in ir.calls),
		"has_file_include": any("include" in c.name for c in ir.calls),
		"has_unserialize": any(c.name == "unserialize" for c in ir.calls),
		"has_xss_risk": any("xss" in c.name for c in ir.calls),
		"has_weak_hash": any(c.name == "weak_hash" for c in ir.calls),
	}
	return ir

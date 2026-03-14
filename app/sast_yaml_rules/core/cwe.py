from __future__ import annotations

import re
from typing import Optional, Tuple


_CWE_MAP = {
	"SQL Injection": "CWE-89",
	"Command Injection": "CWE-78",
	"Path Traversal": "CWE-22",
	"XML External Entity (XXE)": "CWE-611",
	"Cross-Site Scripting (XSS)": "CWE-79",
	"Cross-Site Request Forgery (CSRF)": "CWE-352",
	"Server-Side Request Forgery (SSRF)": "CWE-918",
	"Insecure Deserialization": "CWE-502",
	"Hardcoded Secret": "CWE-798",
	"Weak Cryptography": "CWE-327",
	"Open Redirect": "CWE-601",
	"Race Condition": "CWE-362",
	"Improper Authorization": "CWE-284",
	"Insecure Randomness": "CWE-330",
	"Information Exposure": "CWE-200",
}

_ALIASES = {
	"sql injection": "SQL Injection",
	"sqli": "SQL Injection",
	"command injection": "Command Injection",
	"os command injection": "Command Injection",
	"rce": "Command Injection",
	"path traversal": "Path Traversal",
	"directory traversal": "Path Traversal",
	"xxe": "XML External Entity (XXE)",
	"xml external entity": "XML External Entity (XXE)",
	"xml injection": "XML External Entity (XXE)",
	"xss": "Cross-Site Scripting (XSS)",
	"cross-site scripting": "Cross-Site Scripting (XSS)",
	"csrf": "Cross-Site Request Forgery (CSRF)",
	"cross-site request forgery": "Cross-Site Request Forgery (CSRF)",
	"ssrf": "Server-Side Request Forgery (SSRF)",
	"server-side request forgery": "Server-Side Request Forgery (SSRF)",
	"insecure deserialization": "Insecure Deserialization",
	"unsafe deserialization": "Insecure Deserialization",
	"hardcoded secret": "Hardcoded Secret",
	"hardcoded credential": "Hardcoded Secret",
	"hardcoded password": "Hardcoded Secret",
	"weak crypto": "Weak Cryptography",
	"weak cryptography": "Weak Cryptography",
	"insecure random": "Insecure Randomness",
	"insecure randomness": "Insecure Randomness",
	"open redirect": "Open Redirect",
	"race condition": "Race Condition",
	"data race": "Race Condition",
	"authorization": "Improper Authorization",
	"access control": "Improper Authorization",
	"information exposure": "Information Exposure",
	"data exposure": "Information Exposure",
}


def extract_cwe_id(text: str) -> Optional[str]:
	if not text:
		return None
	match = re.search(r"\bCWE-\d+\b", text, re.IGNORECASE)
	if not match:
		return None
	return match.group(0).upper()


def normalize_vuln_type(type_text: str) -> Tuple[Optional[str], Optional[str]]:
	if not type_text:
		return None, None
	cwe_id = extract_cwe_id(type_text)
	cleaned = re.sub(r"\bCWE-\d+\b", "", type_text, flags=re.IGNORECASE)
	cleaned = cleaned.replace(":", " ").replace("-", " ").strip()
	low = cleaned.lower()
	for alias, normalized in _ALIASES.items():
		if alias in low:
			return normalized, cwe_id or _CWE_MAP.get(normalized)
	if cwe_id:
		for name, cid in _CWE_MAP.items():
			if cid == cwe_id:
				return name, cwe_id
	return cleaned.strip() or None, cwe_id


def is_supported_vuln_type(type_text: str) -> bool:
	normalized, _ = normalize_vuln_type(type_text)
	return bool(normalized and normalized in _CWE_MAP)


def infer_cwe_id(type_text: str) -> Optional[str]:
	normalized, cwe_id = normalize_vuln_type(type_text)
	if cwe_id:
		return cwe_id
	if normalized:
		return _CWE_MAP.get(normalized)
	return None

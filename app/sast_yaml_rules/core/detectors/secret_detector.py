"""Secret and sensitive-data detector.

Scans source files for hardcoded secrets, API keys, passwords, and
connection strings using pattern-based detection.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
	import yaml as _yaml
	_YAML_AVAILABLE = True
except ImportError:
	_YAML_AVAILABLE = False

logger = logging.getLogger(__name__)


@dataclass
class SecretFinding:
	rule_id: str
	secret_type: str
	file: str
	line: int
	code_snippet: str
	severity: str = "HIGH"
	description: str = ""
	recommendation: str = ""
	confidence: float = 0.85


# ---------------------------------------------------------------------------
# Compiled patterns: (rule_id, secret_type, regex, severity, description)
# ---------------------------------------------------------------------------
_PATTERNS: List[Tuple[str, str, re.Pattern, str, str]] = [
	(
		"SECRET-001",
		"AWS Access Key",
		re.compile(r'(?<![A-Z0-9])[A-Z0-9]{20}(?![A-Z0-9])'),
		"HIGH",
		"Potential AWS Access Key ID detected (20-char uppercase alphanumeric string).",
	),
	(
		"SECRET-002",
		"AWS Secret Key",
		re.compile(r'(?i)aws.{0,20}["\']?([A-Za-z0-9/+]{40})["\']?'),
		"CRITICAL",
		"Potential AWS Secret Access Key detected.",
	),
	(
		"SECRET-003",
		"Generic API Key",
		re.compile(r'(?i)(api[_\-]?key|apikey)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{16,})["\']?'),
		"HIGH",
		"Hardcoded API key detected.",
	),
	(
		"SECRET-004",
		"Generic Secret / Token",
		re.compile(r'(?i)(secret|token|auth[_\-]?token|access[_\-]?token)\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{16,})["\']'),
		"HIGH",
		"Hardcoded secret or token detected.",
	),
	(
		"SECRET-005",
		"Hardcoded Password",
		re.compile(r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\'$\{]{6,})["\']'),
		"HIGH",
		"Hardcoded password detected in source code.",
	),
	(
		"SECRET-006",
		"Database Connection String",
		re.compile(r'(?i)(mongodb|postgresql|mysql|mssql|redis|amqp)://[^"\'\s]{8,}'),
		"HIGH",
		"Hardcoded database connection string detected.",
	),
	(
		"SECRET-007",
		"Private Key Header",
		re.compile(r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----'),
		"CRITICAL",
		"Private key material detected in source file.",
	),
	(
		"SECRET-008",
		"GitHub Token",
		re.compile(r'gh[pousr]_[A-Za-z0-9]{36}'),
		"CRITICAL",
		"GitHub Personal Access Token or OAuth token detected.",
	),
	(
		"SECRET-009",
		"Slack Token",
		re.compile(r'xox[baprs]-[A-Za-z0-9\-]{10,}'),
		"HIGH",
		"Slack API token detected.",
	),
	(
		"SECRET-010",
		"Google API Key",
		re.compile(r'AIza[A-Za-z0-9_\-]{35}'),
		"HIGH",
		"Google API key detected.",
	),
	(
		"SECRET-011",
		"Stripe Key",
		re.compile(r'sk_(?:live|test)_[A-Za-z0-9]{24,}'),
		"CRITICAL",
		"Stripe secret key detected.",
	),
	(
		"SECRET-012",
		"JWT Token",
		re.compile(r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+'),
		"MEDIUM",
		"Hardcoded JWT token detected.",
	),
	(
		"SECRET-013",
		"SSH DSA Private Key",
		re.compile(r'-----BEGIN\s+DSA\s+PRIVATE\s+KEY-----'),
		"CRITICAL",
		"DSA private key detected in source file.",
	),
	(
		"SECRET-014",
		"Basic Auth in URL",
		re.compile(r'https?://[^:@\s]+:[^:@\s]+@[^/\s]+'),
		"HIGH",
		"Credentials embedded in URL detected.",
	),
	(
		"SECRET-015",
		"Env Variable Hardcoded Value",
		re.compile(r'(?i)(?:SECRET_KEY|PRIVATE_KEY|DB_PASSWORD|DATABASE_URL|JWT_SECRET)\s*=\s*["\']?[^${\s][^"\'\s]{6,}'),
		"HIGH",
		"Sensitive environment variable assignment with hardcoded value detected.",
	),
]

_WHITELIST_PATTERNS = [
	re.compile(r'(?i)example|placeholder|your[_\-]?api[_\-]?key|xxxx|1234|test|dummy|fake|sample'),
	re.compile(r'\$\{'),   # template variable
	re.compile(r'process\.env\.'),  # Node.js env reference
	re.compile(r'os\.environ'),     # Python env reference
	re.compile(r'<[A-Z_]+>'),       # XML-style placeholder
]


_yaml_rules_loaded: bool = False


def load_yaml_rules(tools_dir: str) -> None:
	"""Load additional secret patterns from YAML rule files in tools_dir/secrets/."""
	global _yaml_rules_loaded
	if _yaml_rules_loaded:
		return
	if not _YAML_AVAILABLE:
		logger.warning("[SecretDetector] PyYAML not available; skipping YAML rule loading")
		return
	secrets_dir = Path(tools_dir) / "secrets"
	if not secrets_dir.is_dir():
		return
	loaded = 0
	for yml_path in sorted(secrets_dir.glob("*.yml")):
		try:
			with open(yml_path, "r", encoding="utf-8") as fh:
				data = _yaml.safe_load(fh)
			if not isinstance(data, dict):
				continue
			file_severity = data.get("severity", "HIGH")
			file_cwe = data.get("cwe_id", "CWE-798")
			for rule in data.get("rules", []):
				rule_id = rule.get("id", "")
				name = rule.get("name", rule_id)
				pattern_str = rule.get("pattern", "")
				severity = rule.get("severity", file_severity)
				if not pattern_str:
					continue
				try:
					compiled = re.compile(pattern_str)
				except re.error as exc:
					logger.debug("[SecretDetector] Bad pattern in %s rule %s: %s", yml_path.name, rule_id, exc)
					continue
				_PATTERNS.append((rule_id, name, compiled, severity, f"YAML rule: {name} ({file_cwe})"))
				loaded += 1
		except Exception as exc:
			logger.warning("[SecretDetector] Failed to load %s: %s", yml_path, exc)
	_yaml_rules_loaded = True
	if loaded:
		logger.info("[SecretDetector] Loaded %d patterns from YAML rules in %s", loaded, secrets_dir)


def _is_likely_false_positive(code: str, matched_value: str = "") -> bool:
	"""Return True if the line is likely a placeholder/example, not a real secret."""
	check = code + matched_value
	return any(p.search(check) for p in _WHITELIST_PATTERNS)


def detect_secrets(
	file_path: str,
	source: Optional[str] = None,
) -> List[SecretFinding]:
	"""Scan *file_path* for hardcoded secrets.

	If *source* is provided it is used directly (no file I/O).
	Returns a list of SecretFinding objects.
	"""
	if source is None:
		try:
			with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
				source = fh.read()
		except OSError:
			return []

	findings: List[SecretFinding] = []
	lines = source.splitlines()
	seen: set = set()  # deduplicate (rule_id, line_no)

	for idx, line in enumerate(lines, start=1):
		stripped = line.strip()
		# Skip obvious comment lines (but not PEM headers starting with -----)
		if stripped.startswith(("#", "//", "*", "<!--")) or (
			stripped.startswith("--") and not stripped.startswith("-----BEGIN") and not stripped.startswith("-----END")
		):
			continue

		for rule_id, secret_type, pattern, severity, description in _PATTERNS:
			if not pattern.search(line):
				continue
			dedup_key = (rule_id, idx)
			if dedup_key in seen:
				continue
			# Whitelist check
			if _is_likely_false_positive(line):
				continue
			seen.add(dedup_key)
			findings.append(
				SecretFinding(
					rule_id=rule_id,
					secret_type=secret_type,
					file=file_path,
					line=idx,
					code_snippet=line[:300],
					severity=severity,
					description=description,
					recommendation=(
						f"Remove the hardcoded {secret_type} from source code. "
						"Store secrets in environment variables or a secrets manager "
						"(e.g. AWS Secrets Manager, HashiCorp Vault)."
					),
				)
			)

	return findings


def findings_to_dicts(findings: List[SecretFinding]) -> List[Dict[str, Any]]:
	"""Convert SecretFinding objects to the standard finding dict format."""
	return [
		{
			"file": f.file,
			"file_path": f.file,
			"line": f.line,
			"line_number": f.line,
			"rule_id": f.rule_id,
			"rule_name": f.rule_id,
			"vulnerability_type": f.secret_type,
			"severity": f.severity,
			"code_snippet": f.code_snippet,
			"description": f.description,
			"recommendation": f.recommendation,
			"confidence": f.confidence,
			"match_type": "secret_detector",
			"cwe_id": "CWE-798",  # Use of Hard-coded Credentials
		}
		for f in findings
	]

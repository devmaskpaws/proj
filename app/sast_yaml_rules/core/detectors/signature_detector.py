from __future__ import annotations

import os
import re
import logging
from functools import lru_cache
from typing import Any, Dict, List, Optional

from sast_yaml_rules.core.cwe import normalize_vuln_type, infer_cwe_id, is_supported_vuln_type

logger = logging.getLogger(__name__)

# Module-level compiled regex cache to avoid re-compiling the same patterns.
# Uses lru_cache on a helper so compiled patterns are reused across calls.
@lru_cache(maxsize=1024)
def _compile_pattern(pattern: str) -> Optional[re.Pattern]:
    """Compile and cache a regex pattern. Returns None on error."""
    try:
        return re.compile(pattern)
    except re.error as e:
        logger.warning("[SIGNATURE] Regex compile error (pattern truncated: %s...): %s", pattern[:50], e)
        return None


def match(ir: Any, rule: Dict[str, Any]) -> List[Dict[str, Any]]:
	"""Match signature rules on source code and call names.

	Expected rule fields: pattern (regex string)
	Returns a list of findings with line and snippet.
	"""
	pattern = rule.get("pattern")
	if not pattern or not isinstance(pattern, str):
		return []

	# Strip pattern to remove leading/trailing whitespace
	pattern = pattern.strip()
	if not pattern:
		return []

	rex = _compile_pattern(pattern)
	if rex is None:
		return []

	findings: List[Dict[str, Any]] = []
	lines = getattr(ir, "lines", [])
	if not lines:
		return []
	
	# Search full source
	for idx, line in enumerate(lines, start=1):
		if rex.search(line):
			findings.append({"line": idx, "code_snippet": line.strip(), "match_type": "signature"})

	# Search known call names if present
	calls = getattr(ir, "calls", [])
	for call in calls:
		name = getattr(call, "name", "")
		if name and rex.search(name):
			findings.append({"line": getattr(call, "lineno", 1), "code_snippet": getattr(call, "code", ""), "match_type": "signature"})
	return findings


def detect_pickle_unsafe(ir: Any) -> List[Dict[str, Any]]:
	"""Detect unsafe pickle usage."""
	findings = []
	lines = getattr(ir, "lines", [])
	for idx, line in enumerate(lines, start=1):
		if "pickle.loads" in line and "pickle.loads" not in line.replace("pickle.loads", ""):
			findings.append({
				"line": idx,
				"code_snippet": line,
				"match_type": "signature",
				"severity": "HIGH"
			})
	return findings


def detect_path_traversal(ir: Any) -> List[Dict[str, Any]]:
	"""Detect path traversal vulnerabilities."""
	findings = []
	lines = getattr(ir, "lines", [])
	for idx, line in enumerate(lines, start=1):
		if ("open(" in line or "file(" in line) and ("../" in line or "..\\" in line):
			findings.append({
				"line": idx,
				"code_snippet": line,
				"match_type": "signature",
				"severity": "HIGH"
			})
	return findings


def detect_hardcoded_secrets(ir: Any) -> List[Dict[str, Any]]:
	"""Detect hardcoded API keys and secrets."""
	findings = []
	lines = getattr(ir, "lines", [])
	secret_patterns = [
		r'["\']AKIA[0-9A-Z]{16}["\']',  # AWS Access Key (exact)
		r'["\']AKIA[A-Z0-9]+["\']',      # AWS Access Key (flexible)
		r'["\'][A-Za-z0-9+/]{40}["\']',  # Generic 40-char secret
		r'["\'][A-Za-z0-9]{32}["\']',   # Generic 32-char secret
		r'["\']sk-[A-Za-z0-9]{48}["\']', # OpenAI API key
		r'["\']sk-[A-Za-z0-9]+["\']',    # OpenAI API key (flexible)
		r'["\'][A-Za-z0-9]{20,}["\']',  # Long alphanumeric strings
	]
	
	# Additional keyword-based detection
	secret_keywords = [
		'API_KEY', 'SECRET', 'PASSWORD', 'TOKEN', 'CREDENTIAL', 
		'PRIVATE_KEY', 'ACCESS_KEY', 'AUTH_KEY'
	]
	
	for idx, line in enumerate(lines, start=1):
		line_upper = line.upper()
		
		# Check regex patterns
		for pattern in secret_patterns:
			if re.search(pattern, line):
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "HIGH"
				})
				break
		else:
			# Check for secret keywords with assignment
			for keyword in secret_keywords:
				if keyword in line_upper and ('=' in line or ':' in line):
					findings.append({
						"line": idx,
						"code_snippet": line,
						"match_type": "signature",
						"severity": "MEDIUM"
					})
					break
	return findings


def detect_command_injection(ir: Any) -> List[Dict[str, Any]]:
	"""Detect command injection vulnerabilities."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	for idx, line in enumerate(lines, start=1):
		# Check for exec/execSync with template literals or string concatenation
		if ('exec(' in line or 'execSync(' in line) and ('`' in line or '+' in line):
			findings.append({
				"line": idx,
				"code_snippet": line,
				"match_type": "signature",
				"severity": "HIGH"
			})
	return findings


def detect_open_redirect(ir: Any) -> List[Dict[str, Any]]:
	"""Detect open redirect vulnerabilities."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	for idx, line in enumerate(lines, start=1):
		# Check for redirect with user input in same line
		if ('redirect(' in line or 'res.redirect(' in line) and ('req.' in line or 'query.' in line):
			findings.append({
				"line": idx,
				"code_snippet": line,
				"match_type": "signature",
				"severity": "HIGH"
			})
		# Check for redirect with user input in nearby lines (context)
		elif 'redirect(' in line or 'res.redirect(' in line:
			# Look for user input in previous 3 lines
			context_start = max(0, idx - 4)
			context_lines = lines[context_start:idx]
			context_text = ' '.join(context_lines)
			if 'req.' in context_text or 'query.' in context_text:
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "HIGH"
				})
	return findings


def detect_sql_injection(ir: Any) -> List[Dict[str, Any]]:
	"""Detect SQL injection vulnerabilities."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	for idx, line in enumerate(lines, start=1):
		line_upper = line.upper()
		
		# Check for SQL keywords
		has_sql = any(keyword in line_upper for keyword in ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE'])
		
		if has_sql:
			# Check for dangerous string interpolation patterns
			dangerous_patterns = [
				'f"',  # f-strings
				"f'",  # f-strings with single quotes
				'%s',  # % formatting
				'%d',  # % formatting
				'%',   # % formatting
				'+',   # String concatenation
				'`',   # Template literals (JS)
				'${',  # Template literals (JS)
				'.format(',  # .format() method
				'%('  # % formatting with named parameters
			]
			
			# Check if any dangerous pattern is present
			if any(pattern in line for pattern in dangerous_patterns):
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "HIGH"
				})
			# Also check for execute() calls with user input in context
			elif 'execute(' in line:
				# Look for user input in previous lines
				context_start = max(0, idx - 3)
				context_lines = lines[context_start:idx]
				context_text = ' '.join(context_lines)
				if any(pattern in context_text for pattern in dangerous_patterns):
					findings.append({
						"line": idx,
						"code_snippet": line,
						"match_type": "signature",
						"severity": "HIGH"
					})
	return findings


def detect_weak_crypto(ir: Any) -> List[Dict[str, Any]]:
	"""Detect weak cryptographic algorithms."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	weak_algorithms = ['md5', 'sha1', 'des', 'rc4']
	
	for idx, line in enumerate(lines, start=1):
		line_lower = line.lower()
		for algo in weak_algorithms:
			if algo in line_lower and ('createHash' in line or 'createCipher' in line or 'createDecipher' in line):
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "MEDIUM"
				})
				break
	return findings


def detect_pii_data(ir: Any) -> List[Dict[str, Any]]:
	"""Detect PII (Personally Identifiable Information) data exposure."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	# PII patterns
	pii_patterns = [
		r'["\'](ssn|social_security|ssn_number)["\']',  # SSN
		r'["\'](credit_card|cc_number|card_number)["\']',  # Credit cards
		r'["\'](passport|passport_number)["\']',  # Passport
		r'["\'](driver_license|dl_number)["\']',  # Driver license
		r'["\'](phone|phone_number|mobile)["\']',  # Phone numbers
		r'["\'](email|email_address)["\']',  # Email addresses
		r'["\'](address|home_address)["\']',  # Addresses
		r'["\'](dob|date_of_birth|birth_date)["\']',  # Date of birth
	]
	
	# PII keywords in variable names
	pii_keywords = [
		'user_id', 'customer_id', 'patient_id', 'employee_id',
		'personal_info', 'private_data', 'sensitive_info',
		'credit_card', 'ssn', 'passport', 'driver_license'
	]
	
	for idx, line in enumerate(lines, start=1):
		line_lower = line.lower()
		
		# Check regex patterns
		for pattern in pii_patterns:
			if re.search(pattern, line_lower):
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "HIGH"
				})
				break
		else:
			# Check for PII keywords
			for keyword in pii_keywords:
				if keyword in line_lower and ('=' in line or ':' in line or 'var ' in line or 'let ' in line or 'const ' in line):
					findings.append({
						"line": idx,
						"code_snippet": line,
						"match_type": "signature",
						"severity": "MEDIUM"
					})
					break
	return findings


def detect_phi_data(ir: Any) -> List[Dict[str, Any]]:
	"""Detect PHI (Protected Health Information) data exposure."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	# PHI patterns
	phi_patterns = [
		r'["\'](medical_record|health_record)["\']',
		r'["\'](diagnosis|medical_diagnosis)["\']',
		r'["\'](treatment|medical_treatment)["\']',
		r'["\'](prescription|medication)["\']',
		r'["\'](patient_name|patient_id)["\']',
		r'["\'](insurance|insurance_number)["\']',
		r'["\'](medical_history|health_history)["\']',
	]
	
	# PHI keywords
	phi_keywords = [
		'patient_data', 'medical_info', 'health_data',
		'diagnosis', 'treatment', 'prescription',
		'medical_record', 'health_record'
	]
	
	for idx, line in enumerate(lines, start=1):
		line_lower = line.lower()
		
		# Check regex patterns
		for pattern in phi_patterns:
			if re.search(pattern, line_lower):
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "HIGH"
				})
				break
		else:
			# Check for PHI keywords
			for keyword in phi_keywords:
				if keyword in line_lower and ('=' in line or ':' in line or 'var ' in line or 'let ' in line or 'const ' in line):
					findings.append({
						"line": idx,
						"code_snippet": line,
						"match_type": "signature",
						"severity": "HIGH"
					})
					break
	return findings


def detect_data_exposure(ir: Any) -> List[Dict[str, Any]]:
	"""Detect potential data exposure vulnerabilities."""
	findings = []
	lines = getattr(ir, "lines", [])
	
	# Data exposure patterns
	exposure_patterns = [
		r'console\.log\s*\(',  # Console logging
		r'print\s*\(',  # Print statements
		r'logger\.(info|debug|error)\s*\(',  # Logging
		r'response\.json\s*\(',  # JSON responses
		r'JSON\.stringify\s*\(',  # JSON serialization
		r'dump\s*\(',  # Debug dumps
	]
	
	# Sensitive data in logs
	sensitive_in_logs = [
		'password', 'token', 'key', 'secret', 'credential',
		'user_id', 'email', 'phone', 'ssn', 'credit_card'
	]
	
	for idx, line in enumerate(lines, start=1):
		line_lower = line.lower()
		
		# Check for exposure patterns
		for pattern in exposure_patterns:
			if re.search(pattern, line_lower):
				# Check if sensitive data might be exposed
				for sensitive in sensitive_in_logs:
					if sensitive in line_lower:
						findings.append({
							"line": idx,
							"code_snippet": line,
							"match_type": "signature",
							"severity": "HIGH"
						})
						break
				else:
					# General exposure without specific sensitive data
					findings.append({
						"line": idx,
						"code_snippet": line,
						"match_type": "signature",
						"severity": "MEDIUM"
					})
				break
	return findings


def detect_xxe(ir: Any) -> List[Dict[str, Any]]:
	"""Detect XML External Entity (XXE) vulnerabilities in Python code.

	Heuristics:
	- Unsafe XML parsers from lxml or ElementTree with entity expansion/DTD enabled
	- Explicit DOCTYPE usage
	- SAX parser enabling external entities
	- lxml XMLParser with resolve_entities=True, load_dtd=True, no_network=False, huge_tree=True
	"""
	print("XXE Detector: Starting analysis")
	findings: List[Dict[str, Any]] = []
	lines = getattr(ir, "lines", [])
	print(f"XXE Detector: Analyzing {len(lines)} lines")

	# Precompile regexes
	import re
	patterns = [
		# lxml XMLParser with dangerous options
		re.compile(r"etree\.XMLParser\s*\(.*(resolve_entities\s*=\s*True|load_dtd\s*=\s*True|no_network\s*=\s*False).*\)", re.IGNORECASE),
		# ElementTree XMLParser with unspecified safe settings (heuristic if DOCTYPE also present)
		re.compile(r"xml\.etree\.ElementTree\.(XML|fromstring|parse)\s*\(", re.IGNORECASE),
		# SAX enabling external entities
		re.compile(r"xml\.sax\..*setFeature\s*\(.*external_(?:general|parameter)_entities.*True\)", re.IGNORECASE),
		# DOCTYPE presence (trigger)
		re.compile(r"<!DOCTYPE", re.IGNORECASE),
	]

	doctype_seen = False
	for idx, line in enumerate(lines, start=1):
		low = line.strip()
		if not low:
			continue
		matched = False
		for rx in patterns:
			if rx.search(low):
				matched = True
				if "<!DOCTYPE" in low.upper():
					doctype_seen = True
				print(f"XXE Detector: Found pattern match on line {idx}: {line.strip()}")
				break
		if matched:
			findings.append({
				"line": idx,
				"code_snippet": line,
				"match_type": "signature",
				"severity": "HIGH",
				"vulnerability_type": "XXE",
				"description": "Potential XXE: XML parser or document may process external entities / DTD.",
				"recommendation": "Disable external entity resolution and DTD (e.g., resolve_entities=False, no_network=True, forbid_dtd/forbid_entities) or use defusedxml-safe parsers."
			})

	# If ElementTree usage detected and DOCTYPE seen somewhere in file, add a contextual finding
	if doctype_seen:
		for idx, line in enumerate(lines, start=1):
			if re.search(r"xml\.etree\.ElementTree\.(XML|fromstring|parse)\s*\(", line, re.IGNORECASE):
				print(f"XXE Detector: Found ElementTree + DOCTYPE pattern on line {idx}: {line.strip()}")
				findings.append({
					"line": idx,
					"code_snippet": line,
					"match_type": "signature",
					"severity": "HIGH",
					"vulnerability_type": "XXE",
					"description": "Potential XXE: ElementTree may expand external entities when DOCTYPE is present.",
					"recommendation": "Reject documents with DOCTYPE and use defusedxml or disable DTD/entity expansion."
				})

	print(f"XXE Detector: Found {len(findings)} XXE vulnerabilities")
	return findings


def _has_any(text: str, keywords: List[str]) -> bool:
	return any(k in text for k in keywords)


def _validate_ai_finding(vuln_type: str, code_snippet: str, source_text: str) -> bool:
	if not vuln_type:
		return False
	text = (code_snippet or "").lower()
	source = source_text or ""
	if vuln_type == "XML External Entity (XXE)":
		return _has_any(source, ["<!doctype", "entity", "xml.etree", "lxml", "xml.dom", "minidom", "sax", "defusedxml"])
	if vuln_type == "SQL Injection":
		return _has_any(source, ["select ", "insert ", "update ", "delete ", "execute", "query", "sql"])
	if vuln_type == "Command Injection":
		return _has_any(source, ["os.system", "subprocess", "popen", "runtime.getruntime().exec", "exec(", "eval("])
	if vuln_type == "Path Traversal":
		return _has_any(source, ["../", "..\\", "path.join", "os.path", "filepath"])
	if vuln_type == "Cross-Site Scripting (XSS)":
		return _has_any(source, ["innerhtml", "document.write", "dangerouslysetinnerhtml", "v-html", "res.send", "render"])
	if vuln_type == "Race Condition":
		return _has_any(source, ["thread", "mutex", "lock", "async", "await", "goroutine", "concurrent", "multiprocessing", "fork"])
	if vuln_type == "Hardcoded Secret":
		return _has_any(source, ["api_key", "secret", "password", "token", "credential", "private_key", "access_key"])
	return True

def detect_ai_vulnerabilities(ir: Any, ai_client: Any) -> List[Dict[str, Any]]:
	"""Detect vulnerabilities using AI/LLM analysis."""
	if not ai_client or not ai_client.available():
		return []
	
	findings = []
	lines = getattr(ir, "lines", [])
	source_code = '\n'.join(lines)
	language = getattr(ir, "language", "unknown")
	
	# Get file path from IR if available
	file_path = getattr(ir, "file_path", "unknown")
	
	# Limit to first 2000 lines for very large files to avoid timeout
	if len(lines) > 2000:
		logger.info(f"[AI] detect_ai_vulnerabilities: Large file detected ({len(lines)} lines), analyzing first 2000 lines for {file_path}")
		source_code = '\n'.join(lines[:2000])
	
	logger.info(f"[AI] Request: detect_ai_vulnerabilities for {file_path} (source_code_chars: {len(source_code)}, lines: {len(lines)}, language: {language})")
	
	# Import the prompt generation function
	from sast_yaml_rules.ai.json_prompts import get_security_analysis_prompt, parse_ai_response
	
	# Generate structured prompt
	prompt = get_security_analysis_prompt(source_code, language)
	
	try:
		strict_types = os.environ.get("SAST_AI_STRICT_TYPES", "true").strip().lower() not in {"0", "false", "no"}
		source_lower = source_code.lower()
		response = ai_client.complete(prompt)
		if response:
			logger.info(f"[AI] Response: detect_ai_vulnerabilities for {file_path} (response_chars: {len(response)}, first_500_chars: {response[:500]}...)")
			# Parse the structured response
			parsed = parse_ai_response(response)
			vulnerabilities = parsed.get("vulnerabilities", [])
			
			for vuln in vulnerabilities:
				raw_type = str(vuln.get("type", "")).strip()
				normalized_type, cwe_id = normalize_vuln_type(raw_type)
				cwe_id = vuln.get("cwe_id") or cwe_id
				if strict_types and not is_supported_vuln_type(raw_type):
					continue
				code_snippet = vuln.get("code_snippet", "") or ""
				if normalized_type and not _validate_ai_finding(normalized_type, code_snippet, source_lower):
					continue
				if not cwe_id:
					cwe_id = infer_cwe_id(raw_type)
				findings.append({
					"line": int(vuln.get("line", 1)),
					"code_snippet": code_snippet,
					"match_type": "ai",
					"severity": vuln.get("severity", "MEDIUM"),
					"vulnerability_type": normalized_type or raw_type or "Unknown",
					"cwe_id": cwe_id,
					"description": vuln.get("description", ""),
					"recommendation": vuln.get("recommendation", ""),
					"attack_vector": vuln.get("attack_vector", ""),
					"impact": vuln.get("impact", "")
				})

			# If parsing yielded nothing, fallback to a generic AI finding using raw text
			if not findings:
				clean_text = response.strip()
				if clean_text.startswith('```'):
					clean_text = clean_text.split('\n', 1)[1] if '\n' in clean_text else clean_text
				if clean_text.endswith('```'):
					clean_text = clean_text.rsplit('\n', 1)[0]
				lower_text = clean_text.lower()
				if "vulnerabilities" in lower_text or clean_text.lstrip().startswith("{"):
					logger.warning(f"[AI] detect_ai_vulnerabilities for {file_path}: response looked like JSON but no findings parsed")
				else:
					findings.append({
						"line": 1,
						"code_snippet": '',
						"match_type": "ai",
						"severity": "MEDIUM",
						"vulnerability_type": "AI Analysis",
						"description": clean_text[:2000],
						"recommendation": ''
					})
			
			logger.info(f"[AI] detect_ai_vulnerabilities for {file_path}: found {len(findings)} vulnerabilities")
		else:
			logger.warning(f"[AI] detect_ai_vulnerabilities for {file_path}: No response from AI")
	except Exception as e:
		logger.error(f"[AI] detect_ai_vulnerabilities error for {file_path}: {e}", exc_info=True)
		# If AI fails, return empty results
		pass
	
	return findings

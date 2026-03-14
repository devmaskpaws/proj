from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
import hashlib
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from sast_yaml_rules.core.yaml_loader import load_tools_dir
from sast_yaml_rules.core.normalizer import normalize_tools, Rule
from sast_yaml_rules.core.parsers import python_parser, js_parser, java_parser, go_parser
try:
    from sast_yaml_rules.core.parsers import typescript_parser as _ts_parser
    _TS_AVAILABLE = True
except ImportError:
    _TS_AVAILABLE = False
    _ts_parser = None  # type: ignore[assignment]
try:
    from sast_yaml_rules.core.parsers import csharp_parser as _cs_parser
    _CS_AVAILABLE = True
except ImportError:
    _CS_AVAILABLE = False
    _cs_parser = None  # type: ignore[assignment]
try:
    from sast_yaml_rules.core.parsers import php_parser as _php_parser
    _PHP_AVAILABLE = True
except ImportError:
    _PHP_AVAILABLE = False
    _php_parser = None  # type: ignore[assignment]
try:
    from sast_yaml_rules.core.parsers import ruby_parser as _rb_parser
    _RB_AVAILABLE = True
except ImportError:
    _RB_AVAILABLE = False
    _rb_parser = None  # type: ignore[assignment]
try:
    from sast_yaml_rules.core.detectors import secret_detector as _secret_detector
    _SECRET_DETECTOR_AVAILABLE = True
except ImportError:
    _SECRET_DETECTOR_AVAILABLE = False
    _secret_detector = None  # type: ignore[assignment]
from sast_yaml_rules.core.detectors import signature_detector, heuristic_detector, taint_detector
try:
    from sast_yaml_rules.core.dataflow.call_graph import CallGraph as _CallGraph
    _CALL_GRAPH_AVAILABLE = True
except ImportError:
    _CALL_GRAPH_AVAILABLE = False
    _CallGraph = None  # type: ignore[assignment,misc]
from sast_yaml_rules.core.rule_store import save_rules
from sast_yaml_rules.core.dependency_scanner import scan_dependencies, DependencyVulnerability
from sast_yaml_rules.ai.ai_client import AIClient, AIConfig
from sast_yaml_rules.ai.explain import explain_finding, explain_findings_batch
from sast_yaml_rules.ml.filter_model import ModelWrapper, predict_proba
from sast_yaml_rules.core.cwe import extract_cwe_id, infer_cwe_id, normalize_vuln_type
from sast_yaml_rules.time_utils import utc_now_iso

logger = logging.getLogger(__name__)

# --- Constants (previously magic numbers) ---
_RULES_CACHE_MAX_SIZE: int = 20          # Max number of rule-sets to keep in LRU cache
_AI_BATCH_SIZE_DEFAULT: int = 10         # Default AI explanation batch size
_AI_MAX_TOKENS_FULL: int = 2000         # Max tokens for full AI explanation
_AI_MAX_TOKENS_CONCISE: int = 300        # Max tokens for concise AI explanation
_AI_RATE_LIMIT_COOLDOWN: int = 60        # Cooldown in seconds after rate limiting
_BUILTIN_CONFIDENCE: float = 0.8         # Default confidence for built-in findings
_AI_CONFIDENCE: float = 0.9             # Default confidence for AI findings
_DEFAULT_CONFIDENCE: float = 0.5        # Default confidence for rule-based findings
_MAX_SNIPPET_LEN: int = 500             # Max code snippet length


class _LRUCache:
    """Thread-safe LRU cache with bounded size to prevent memory leaks."""

    def __init__(self, maxsize: int = _RULES_CACHE_MAX_SIZE) -> None:
        self._cache: OrderedDict = OrderedDict()
        self._maxsize = maxsize

    def get(self, key: str, default=None):
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        return default

    def __contains__(self, key: str) -> bool:
        return key in self._cache

    def __setitem__(self, key: str, value: Any) -> None:
        if key in self._cache:
            self._cache.move_to_end(key)
        self._cache[key] = value
        if len(self._cache) > self._maxsize:
            evicted_key, _ = self._cache.popitem(last=False)
            logger.debug("LRU cache evicted key %s...", evicted_key[:8])

    def __getitem__(self, key: str) -> Any:
        self._cache.move_to_end(key)
        return self._cache[key]

    def clear(self) -> None:
        self._cache.clear()

    def __len__(self) -> int:
        return len(self._cache)

    def keys(self):
        return self._cache.keys()

    def values(self):
        return self._cache.values()

    def items(self):
        return self._cache.items()


# Bounded LRU cache replacing the old unbounded dict
_rules_cache: _LRUCache = _LRUCache(maxsize=_RULES_CACHE_MAX_SIZE)


def _get_rules_cache_key(rules_dir: str, languages: Optional[List[str]] = None) -> str:
	"""Generate cache key for rules based on directory and languages."""
	key_data = f"{rules_dir}:{sorted(languages) if languages else 'all'}"
	return hashlib.md5(key_data.encode()).hexdigest()


def _load_rules_cached(rules_dir: str, languages: Optional[List[str]] = None,
                       normalized_rules_path: Optional[str] = None) -> List[Dict[str, Any]]:
	"""Load rules with LRU caching for performance."""
	cache_key = _get_rules_cache_key(rules_dir, languages)

	if cache_key in _rules_cache:
		logger.debug("Using cached rules (key: %s...)", cache_key[:8])
		return _rules_cache[cache_key]

	# Load rules normally
	rules = _load_rules(rules_dir, normalized_rules_path)

	# Store in LRU cache
	_rules_cache[cache_key] = rules
	logger.info("Cached %d rules (key: %s...)", len(rules), cache_key[:8])

	return rules


def _batch_ai_explanations(findings: List[Dict[str, Any]], ai_client: AIClient,
                           batch_size: int = _AI_BATCH_SIZE_DEFAULT) -> List[Dict[str, Any]]:
	"""Process AI explanations in batches for better performance."""
	if not ai_client or not findings:
		return findings

	# Group findings by file to batch similar requests
	file_groups: Dict[str, List[Dict[str, Any]]] = {}
	for finding in findings:
		file_path = finding.get("file", "")
		if file_path not in file_groups:
			file_groups[file_path] = []
		file_groups[file_path].append(finding)

	# Process each file group
	for file_path, file_findings in file_groups.items():
		for i in range(0, len(file_findings), batch_size):
			batch = file_findings[i:i + batch_size]
			for finding in batch:
				try:
					ai_res = explain_finding(finding, {"tool_name": "Batch AI", "rule_type": "batch"}, ai_client)
					if ai_res and ai_res.text:
						finding["description"] = ai_res.text
				except Exception as e:
					logger.warning("AI explanation failed for %s: %s", finding.get("file", "unknown"), e)
					continue

	return findings


def clear_rules_cache() -> None:
	"""Clear the rules cache to free memory."""
	_rules_cache.clear()
	logger.info("Rules cache cleared")


def get_rules_cache_stats() -> Dict[str, Any]:
	"""Get statistics about the rules cache."""
	return {
		"cache_size": len(_rules_cache),
		"cache_keys": list(_rules_cache.keys()),
		"total_rules_cached": sum(len(rules) for rules in _rules_cache.values()),
		"cache_max_size": _RULES_CACHE_MAX_SIZE,
	}


@dataclass
class ScanParams:
	path: str
	rules_dir: str
	output: Optional[str] = None
	include_deprecated: bool = False
	languages: Optional[List[str]] = None
	jobs: int = 4
	ai_batch_size: int = 5
	dry_run: bool = False
	ai: bool = False
	ml: bool = False
	dependencies: bool = False
	progress_callback: Optional[Any] = None
	# Incremental scanning: dict of {file_path: sha256_hash} from the previous scan.
	# Files whose hash hasn't changed will be skipped entirely.
	previous_file_hashes: Optional[Dict[str, str]] = None


def _compute_file_hash(path: str) -> str:
	"""Return the SHA-256 hex-digest of a file's contents."""
	sha256 = hashlib.sha256()
	with open(path, "rb") as fh:
		for chunk in iter(lambda: fh.read(65536), b""):
			sha256.update(chunk)
	return sha256.hexdigest()


def _compute_exploitability(finding: Dict[str, Any]) -> float:
	"""Compute a 0–1 exploitability score for a finding."""
	sev_base = {"CRITICAL": 0.95, "HIGH": 0.75, "MEDIUM": 0.50, "LOW": 0.25}
	score = sev_base.get((finding.get("severity") or "LOW").upper(), 0.25)
	av = (finding.get("attack_vector") or "").lower()
	if "network" in av or "remote" in av:
		score = min(1.0, score + 0.1)
	cwe = finding.get("cwe_id") or ""
	high_risk_cwes = {"CWE-89", "CWE-79", "CWE-78", "CWE-502", "CWE-22", "CWE-798"}
	if cwe in high_risk_cwes:
		score = min(1.0, score + 0.1)
	if finding.get("match_type") == "taint":
		score *= 0.85
	return round(score, 2)


def _deduplicate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
	"""Remove duplicate findings.

	Two findings are considered duplicates when they share the same
	(file, line, rule_id / vulnerability_type) triple.  When duplicates are
	found the one with higher confidence is kept.
	"""
	best: Dict[tuple, Dict[str, Any]] = {}
	for f in findings:
		key = (
			f.get("file", ""),
			int(f.get("line") or 0),
			f.get("rule_id") or f.get("vulnerability_type") or "",
		)
		existing = best.get(key)
		if existing is None:
			best[key] = f
		else:
			# keep the finding with the higher final_confidence
			if float(f.get("final_confidence") or 0) > float(existing.get("final_confidence") or 0):
				best[key] = f
	return list(best.values())


def _load_rules(rules_dir: str, normalized_rules_path: Optional[str] = None) -> List[Rule]:
	# Prefer normalized rules file if present
	if normalized_rules_path and os.path.exists(normalized_rules_path):
		with open(normalized_rules_path, "r", encoding="utf-8") as f:
			return json.load(f)
	# Else load from YAML dir and normalize
	tools = load_tools_dir(rules_dir)
	rules = normalize_tools(tools)
	# Persist to JSON + SQLite in data dir sibling to tools
	base_dir = os.path.dirname(rules_dir)
	json_out = os.path.join(base_dir, "normalized_rules.json")
	db_out = os.path.join(base_dir, "rules.db")
	save_rules(rules, db_path=db_out, json_path=json_out)
	return rules


_EXT_TO_LANG = {
	".py": "python",
	".js": "javascript",
	".jsx": "javascript",
	".java": "java",
	".go": "go",
	".ts": "typescript",
	".tsx": "typescript",
	".cs": "csharp",
	".php": "php",
	".rb": "ruby",
}

# Extended extensions that should be scanned (for real-time scanner compatibility)
_SUPPORTED_EXTENSIONS = {
	'.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.php',
	'.rb', '.cs', '.cpp', '.c', '.h', '.hpp', '.xml', '.json',
	'.yaml', '.yml', '.sql', '.sh', '.bash', '.ps1', '.bat'
}


def _iter_files(root: str, languages: Optional[List[str]]) -> List[Tuple[str, str]]:
	matches: List[Tuple[str, str]] = []
	for dirpath, _, filenames in os.walk(root):
		for fn in filenames:
			full = os.path.join(dirpath, fn)
			ext = os.path.splitext(fn)[1].lower()
			lang = _EXT_TO_LANG.get(ext)
			
			# If file has a language mapping, use it (with language filter if provided)
			if lang:
				if languages and lang not in languages:
					continue
				matches.append((full, lang))
			# Otherwise, if extension is in supported list, still include it
			# This allows scanning files like .sh, .yml even if they don't have a parser
			elif ext in _SUPPORTED_EXTENSIONS:
				# Include file for generic text scanning (pattern matching)
				# Always include generic files regardless of language filter
				matches.append((full, "generic"))  # "generic" language for text-based scanning
	return matches


def _parse_file(path: str, language: str) -> Any:
	if language == "generic":
		# For generic files (sh, yml, etc.), return a simple IR with file content
		# Use SimpleNamespace to create an object with attributes (not a dict)
		with open(path, 'r', encoding='utf-8', errors='ignore') as f:
			content = f.read()
		ir = SimpleNamespace()
		ir.lines = content.splitlines()
		ir.content = content
		ir.language = "generic"
		ir.file_path = path
		ir.calls = []  # Empty list for calls
		return ir
	if language == "python":
		return python_parser.parse_file(path)
	if language == "javascript":
		return js_parser.parse_file(path)
	if language == "java":
		return java_parser.parse_file(path)
	if language == "go":
		return go_parser.parse_file(path)
	if language == "typescript" and _TS_AVAILABLE and _ts_parser:
		return _ts_parser.parse_file(path)
	if language == "csharp" and _CS_AVAILABLE and _cs_parser:
		return _cs_parser.parse_file(path)
	if language == "php" and _PHP_AVAILABLE and _php_parser:
		return _php_parser.parse_file(path)
	if language == "ruby" and _RB_AVAILABLE and _rb_parser:
		return _rb_parser.parse_file(path)
	# Fallback: treat as generic text file
	with open(path, 'r', encoding='utf-8', errors='ignore') as f:
		content = f.read()
	ir = SimpleNamespace()
	ir.lines = content.splitlines()
	ir.content = content
	ir.language = language
	ir.file_path = path
	ir.calls = []
	return ir


def _rule_applies_to_language(rule: Rule, language: str) -> bool:
	langs = rule.get("languages") or []
	# If rule has no language specified, apply to all languages
	if not langs:
		return True
	# Check if language matches (case-insensitive)
	lang_lower = language.lower()
	langs_lower = [l.lower() if isinstance(l, str) else str(l).lower() for l in langs]
	return lang_lower in langs_lower


def _run_detectors(ir: Any, rule: Rule) -> List[Dict[str, Any]]:
	findings: List[Dict[str, Any]] = []
	rule_type = rule.get("rule_type", "heuristic")
	pattern = rule.get("pattern")
	tool_name = rule.get("tool_name", "").lower()
	
	# Original rule-based detection - this should be the primary path
	if rule_type == "signature" and isinstance(pattern, str) and pattern and pattern.strip():
		# Use signature detector for regex patterns
		findings.extend(signature_detector.match(ir, rule))
	elif rule_type == "heuristic":
		findings.extend(heuristic_detector.match(ir, rule))
	elif rule_type == "taint":
		findings.extend(taint_detector.analyze(ir, [rule]))
	
	# Run rule-specific detectors based on tool name or pattern (as fallback/additional)
	# Only if no findings from pattern matching
	if not findings:
		if "pickle" in tool_name or (pattern and "pickle" in str(pattern)):
			findings.extend(signature_detector.detect_pickle_unsafe(ir))
		if "path" in tool_name or "traversal" in tool_name or "directory" in tool_name:
			findings.extend(signature_detector.detect_path_traversal(ir))
		if "secret" in tool_name or "key" in tool_name or "credential" in tool_name:
			findings.extend(signature_detector.detect_hardcoded_secrets(ir))
	
	return findings


def _run_builtin_detectors(ir: Any) -> List[Dict[str, Any]]:
	"""Run built-in detectors that should always run regardless of rules."""
	findings = []
	# Traditional security vulnerabilities
	findings.extend(signature_detector.detect_pickle_unsafe(ir))
	findings.extend(signature_detector.detect_path_traversal(ir))
	findings.extend(signature_detector.detect_hardcoded_secrets(ir))
	findings.extend(signature_detector.detect_command_injection(ir))
	findings.extend(signature_detector.detect_open_redirect(ir))
	findings.extend(signature_detector.detect_sql_injection(ir))
	findings.extend(signature_detector.detect_weak_crypto(ir))
	# XXE detection
	findings.extend(signature_detector.detect_xxe(ir))
	
	# Bearer-style data privacy detectors
	findings.extend(signature_detector.detect_pii_data(ir))
	findings.extend(signature_detector.detect_phi_data(ir))
	findings.extend(signature_detector.detect_data_exposure(ir))
	
	return findings


def _severity_from_rule(rule: Rule, finding: Dict[str, Any]) -> str:
	# Check metadata first
	if "metadata" in rule and isinstance(rule["metadata"], dict):
		meta_severity = rule["metadata"].get("severity")
		if meta_severity:
			return str(meta_severity).upper()
	
	# Check rule directly
	if "severity" in rule:
		return str(rule["severity"]).upper()
	
	if finding.get("severity"):
		return finding["severity"]
	
	if rule.get("rule_type") == "taint":
		return "HIGH"
	if rule.get("rule_type") == "signature":
		return "MEDIUM"
	return "LOW"


def scan(params: ScanParams) -> Dict[str, Any]:
	"""Run the scan and return a report dict.

	If output is provided, write JSON report to that path.
	"""
	logger.info("[ENGINE] Starting scan with progress_callback: %s", params.progress_callback is not None)
	
	# Start timing
	start_time = time.time()
	start_time_iso = utc_now_iso(z_suffix=True)
	
	# Initialize statistics
	stats = {
		"start_time": start_time_iso,
		"files_scanned": 0,
		"lines_scanned": 0,
		"ai_enabled": params.ai,
		"ai_model": None,
		"ai_requests_count": 0,
		"ai_response_times": [],
		"cache_hits": 0,
		"cache_misses": 0
	}
	
	rules = _load_rules_cached(params.rules_dir, params.languages,
	                           normalized_rules_path=os.path.join(os.path.dirname(params.rules_dir), "normalized_rules.json"))
	logger.info("[ENGINE] Loaded %d total rules from %s", len(rules), params.rules_dir)
	if params.languages:
		params.languages = [l.lower() for l in params.languages]

	# Optimize rules by pre-filtering based on languages
	if params.languages:
		rules_before = len(rules)
		rules = [rule for rule in rules if _rule_applies_to_language(rule, params.languages[0]) or
		         any(_rule_applies_to_language(rule, lang) for lang in params.languages)]
		logger.info("[ENGINE] Optimized rules count: %d (filtered from %d by languages: %s)",
		            len(rules), rules_before, params.languages)

		rule_types: Dict[str, int] = {}
		for rule in rules:
			rt = rule.get("rule_type", "unknown")
			rule_types[rt] = rule_types.get(rt, 0) + 1
		logger.debug("[ENGINE] Rule types distribution: %s", rule_types)

		rules_with_patterns = sum(1 for r in rules if r.get("pattern") and isinstance(r.get("pattern"), str) and r.get("pattern", ""))
		logger.debug("[ENGINE] Rules with valid patterns: %d out of %d", rules_with_patterns, len(rules))

	files = _iter_files(params.path, params.languages)
	if params.dry_run:
		return {
			"scan_id": str(uuid.uuid4()),
			"path": os.path.abspath(params.path),
			"timestamp": start_time_iso,
			"findings": [],
			"stats": {"files": len(files), "rules": len(rules)},
		}

	# --- Incremental scanning: skip files whose content hasn't changed ---
	current_file_hashes: Dict[str, str] = {}
	if params.previous_file_hashes:
		filtered_files = []
		skipped = 0
		for path, lang in files:
			try:
				fhash = _compute_file_hash(path)
				current_file_hashes[path] = fhash
				if params.previous_file_hashes.get(path) == fhash:
					skipped += 1
					continue
			except Exception:
				pass
			filtered_files.append((path, lang))
		if skipped:
			logger.info("[ENGINE] Incremental scan: skipped %d unchanged files out of %d total", skipped, len(files))
		files = filtered_files
	else:
		# Compute hashes for all files (to return for next incremental scan)
		for path, _ in files:
			try:
				current_file_hashes[path] = _compute_file_hash(path)
			except Exception:
				pass

	# Parse files in parallel
	irs: List[Tuple[str, str, Any]] = []
	with ThreadPoolExecutor(max_workers=max(1, params.jobs)) as ex:
		futures = {ex.submit(_parse_file, path, lang): (path, lang) for path, lang in files}
		for fut in as_completed(futures):
			path, lang = futures[fut]
			try:
				ir = fut.result()
				if ir:
					irs.append((path, lang, ir))
			except Exception as e:
				logger.warning("[ENGINE] Error parsing %s (%s): %s", path, lang, e)
				continue

	# Prepare optional AI/ML
	ai_client: Optional[AIClient] = None
	ai_explain_mode = os.environ.get("SAST_AI_EXPLAIN_MODE", "").strip().lower()
	ai_explain_batch_size = int(os.environ.get("SAST_AI_EXPLAIN_BATCH_SIZE", "10"))
	ai_detector_enabled = os.environ.get("SAST_AI_DETECTOR_ENABLED", "true").strip().lower() not in {"0", "false", "no"}
	if params.ai:
		provider = os.environ.get("SAST_AI_PROVIDER", "none").strip().lower()
		api_key = os.environ.get("SAST_AI_API_KEY")
		model = os.environ.get("SAST_AI_MODEL")
		# Auto-select provider if not explicitly set
		if provider in {"", "none"}:
			if api_key:
				provider = "google"
			elif os.environ.get("OLLAMA_BASE_URL"):
				provider = "ollama"
		if not model:
			if provider == "ollama":
					model = os.environ.get("OLLAMA_MODEL") or "qwen3.5:9b"
			elif provider == "google":
				model = "gemini-1.5-flash"
		logger.info("AI Config: provider=%s, api_key=%s, model=%s", provider, "***" if api_key else "None", model)
		ai_client = AIClient(AIConfig(provider=provider, api_key=api_key, model=model))
		logger.info("AI Client available: %s", ai_client.available() if ai_client else False)
		if not ai_explain_mode:
			ai_explain_mode = "batch" if provider == "google" else "per_finding"
		
		# Update stats with AI model info
		stats["ai_model"] = model

	ml_wrapper: Optional[ModelWrapper] = None
	# In MVP we don't train here; user can inject a model later. Just leave None.

	# Run detectors in parallel
	findings: List[Dict[str, Any]] = []
	
	def process_file(file_data):
		"""Process a single file and return its findings."""
		path, lang, ir = file_data
		file_findings = []
		
		logger.debug("Processing file: %s (%s), IR type: %s", path, lang, type(ir).__name__)

		# Convert dict IR to object if needed (backward compatibility)
		# MUST be done FIRST before any attribute access
		if isinstance(ir, dict):
			ir_obj = SimpleNamespace()
			ir_obj.lines = ir.get("lines", [])
			ir_obj.content = ir.get("content", "")
			ir_obj.language = ir.get("language", lang)
			ir_obj.file_path = path
			ir_obj.calls = ir.get("calls", [])
			ir = ir_obj
			logger.debug("Converted dict IR to object for %s", path)
		
		# Read file content and ensure IR has lines
		lines_count = 0
		lines = []
		try:
			with open(path, 'r', encoding='utf-8', errors='ignore') as f:
				lines = f.readlines()
				lines_count = len(lines)
				# CRITICAL: Ensure IR has lines attribute for detectors
				if not hasattr(ir, 'lines'):
					ir.lines = lines
				elif not ir.lines or len(ir.lines) == 0:
					ir.lines = lines
		except Exception as e:
			logger.warning("Error reading file %s: %s", path, e)
			if not hasattr(ir, 'lines'):
				ir.lines = []
		
		# Run built-in detectors first (always run)
		# Ensure IR has lines before running detectors
		if not hasattr(ir, 'lines') or not ir.lines:
			ir.lines = lines if lines else []
		
		builtin_findings = _run_builtin_detectors(ir)
		logger.debug("Built-in detectors found %d findings for %s", len(builtin_findings), path)
		
		# Map match_type to short descriptions
		def get_builtin_description(match_type, code_snippet):
			"""Get short description for builtin findings."""
			if not code_snippet:
				return "Security vulnerability detected"
			
			code_lower = code_snippet.lower()
			code_orig = code_snippet
			
			# Check for specific vulnerability patterns
			if "pickle.loads" in code_orig or "pickle.load(" in code_orig:
				return "Unsafe pickle deserialization. pickle.loads() can execute arbitrary code from untrusted sources."
			elif "../" in code_orig or "..\\" in code_orig or ".." in code_orig:
				return "Path traversal vulnerability. User input may allow accessing files outside intended directory."
			elif any(kw in code_lower for kw in ["api_key", "secret", "password", "token", "credential", "private_key"]):
				return "Hardcoded secret detected. Store credentials in environment variables or secure vaults."
			elif any(cmd in code_lower for cmd in ["os.system", "subprocess", "eval(", "exec(", "__import__"]):
				return "Command injection risk. User input used in system commands without sanitization."
			elif "redirect" in code_lower or "location:" in code_lower or "window.location" in code_lower:
				return "Open redirect vulnerability. User-controlled URL used in redirect without validation."
			elif any(sql in code_lower for sql in ["execute(", "query(", "sql", "cursor.execute"]):
				return "SQL injection risk. User input concatenated into SQL query. Use parameterized queries."
			elif any(hash in code_lower for hash in ["md5", "sha1", "des", "rc4"]):
				return "Weak cryptographic algorithm. MD5/SHA1/DES/RC4 are cryptographically broken."
			elif "xml" in code_lower and ("parse" in code_lower or "etree" in code_lower):
				return "XXE vulnerability. XML parser may process external entities from untrusted input."
			elif any(pii in code_lower for pii in ["ssn", "credit_card", "passport", "phone_number", "email"]):
				return "PII data exposure. Personally identifiable information may be exposed."
			else:
				return "Security vulnerability detected in code"

		def get_builtin_vuln_type(code_snippet):
			"""Infer a normalized vulnerability type for builtin findings."""
			if not code_snippet:
				return None
			code_lower = code_snippet.lower()
			code_orig = code_snippet
			if "pickle.loads" in code_orig or "pickle.load(" in code_orig:
				return "Insecure Deserialization"
			if "../" in code_orig or "..\\" in code_orig or ".." in code_orig:
				return "Path Traversal"
			if any(kw in code_lower for kw in ["api_key", "secret", "password", "token", "credential", "private_key"]):
				return "Hardcoded Secret"
			if any(cmd in code_lower for cmd in ["os.system", "subprocess", "eval(", "exec(", "__import__"]):
				return "Command Injection"
			if "redirect" in code_lower or "location:" in code_lower or "window.location" in code_lower:
				return "Open Redirect"
			if any(sql in code_lower for sql in ["execute(", "query(", "sql", "cursor.execute"]):
				return "SQL Injection"
			if any(hash in code_lower for hash in ["md5", "sha1", "des", "rc4"]):
				return "Weak Cryptography"
			if "xml" in code_lower and ("parse" in code_lower or "etree" in code_lower):
				return "XML External Entity (XXE)"
			if any(pii in code_lower for pii in ["ssn", "credit_card", "passport", "phone_number", "email"]):
				return "Information Exposure"
			return None
		
		for f in builtin_findings:
			f_out = {
				"file": path,
				"line": f.get("line", 1),
				"rule_id": "builtin",
				"tool_name": "Built-in Detector",
				"language": lang,
				"match_type": f.get("match_type", "signature"),
				"severity": f.get("severity", "HIGH"),
				"raw_confidence": 0.8,
				"final_confidence": 0.8,
				"code_snippet": f.get("code_snippet", ""),
			}
			vuln_type = f.get("vulnerability_type") or get_builtin_vuln_type(f.get("code_snippet", ""))
			if vuln_type:
				normalized_type, cwe_id = normalize_vuln_type(vuln_type)
				f_out["vulnerability_type"] = normalized_type or vuln_type
				f_out["cwe_id"] = cwe_id or infer_cwe_id(vuln_type)
			else:
				cwe_id = extract_cwe_id(f.get("description", ""))
				if cwe_id:
					f_out["cwe_id"] = cwe_id
			# Enrich built-in findings with AI explanation (concise)
			if params.ai and ai_client and ai_explain_mode not in {"batch", "scan"}:
				ai_start = time.time()
				ai_res = explain_finding(f_out, {"tool_name": "Built-in Detector", "rule_type": "builtin"}, ai_client, concise=True)
				ai_end = time.time()
				if ai_res and ai_res.text:
					f_out["description"] = ai_res.text
					stats["ai_requests_count"] += 1
					stats["ai_response_times"].append(ai_end - ai_start)
				else:
					# Fallback to short description if AI fails
					f_out["description"] = get_builtin_description(f.get("match_type"), f.get("code_snippet", ""))
			elif not params.ai:
				# Use short description if AI is disabled
				f_out["description"] = get_builtin_description(f.get("match_type"), f.get("code_snippet", ""))
			file_findings.append(f_out)
		
		# Run AI detector if AI is enabled
		if params.ai and ai_client and ai_detector_enabled:
			ai_start = time.time()
			ai_findings = signature_detector.detect_ai_vulnerabilities(ir, ai_client)
			ai_end = time.time()
			stats["ai_requests_count"] += 1
			stats["ai_response_times"].append(ai_end - ai_start)
			
			provider_label = (ai_client.config.provider or "ai").strip()
			if provider_label == "ollama":
				tool_name = "Ollama Security Detector"
			elif provider_label == "google":
				tool_name = "Gemini Security Detector"
			else:
				tool_name = f"{provider_label.title()} Security Detector"
			for f in ai_findings:
				f_out = {
					"file": path,
					"line": f.get("line", 1),
					"rule_id": "ai_detect",
					"tool_name": tool_name,
					"language": lang,
					"match_type": f.get("match_type", "ai"),
					"severity": f.get("severity", "MEDIUM"),
					"raw_confidence": 0.9,
					"final_confidence": 0.9,
					"code_snippet": f.get("code_snippet", ""),
					"vulnerability_type": f.get("vulnerability_type", ""),
					"cwe_id": f.get("cwe_id", ""),
					"description": f.get("description", ""),
					"recommendation": f.get("recommendation", ""),
					"attack_vector": f.get("attack_vector", ""),
					"impact": f.get("impact", ""),
				}
				file_findings.append(f_out)  # FIX: Use file_findings instead of global findings
		
		# Run rule-based detectors
		rule_idx = 0
		rules_applied = 0
		rules_with_findings = 0
		signature_rules_tested = 0
		for rule in rules:
			if rule.get("deprecated") and not params.include_deprecated:
				continue
			if not _rule_applies_to_language(rule, lang):
				continue
			
			rules_applied += 1
			
			# Report progress if callback exists
			if params.progress_callback:
				params.progress_callback(rule_idx + 1, len(rules))

			# Debug: log signature rules being tested
			if rule.get("rule_type") == "signature" and rule.get("pattern"):
				signature_rules_tested += 1
				if signature_rules_tested <= 3:
					logger.debug("[ENGINE] Testing signature rule: %s with pattern: %s",
					             rule.get("id", "unknown"), rule.get("pattern", "")[:60])

			_rule_start = time.time()
			logger.debug("[ENGINE] Running rule %s (%s) on %s", rule.get("id", "?"), rule.get("rule_type", "?"), path)
			rule_findings = list(_run_detectors(ir, rule))
			_rule_elapsed = time.time() - _rule_start
			if _rule_elapsed > 0.5:
				logger.warning("[ENGINE] SLOW RULE %.2fs — id=%s type=%s tool=%s file=%s",
				               _rule_elapsed, rule.get("id", "?"), rule.get("rule_type", "?"),
				               rule.get("tool_name", "?"), path)
			if rule_findings:
				rules_with_findings += 1
				if rules_with_findings <= 5:
					logger.debug("[ENGINE] Rule %s (%s) found %d findings",
					             rule.get("id", "unknown"), rule.get("tool_name", "unknown"), len(rule_findings))
				
				# Process findings from this rule
				for f in rule_findings:
					f_out = {
						"file": path,
						"line": f.get("line", 1),
						"rule_id": rule.get("id"),
						"tool_name": rule.get("tool_name"),
						"language": lang,
						"match_type": f.get("match_type"),
						"severity": _severity_from_rule(rule, f),
						"raw_confidence": float(rule.get("confidence_hint", 0.5)),
						"final_confidence": float(rule.get("confidence_hint", 0.5)),
						"code_snippet": f.get("code_snippet", ""),
					}
					cwe_id = extract_cwe_id(str(rule.get("tool_name", ""))) or extract_cwe_id(str(rule.get("id", "")))
					if cwe_id:
						f_out["cwe_id"] = cwe_id
					vuln_type = f.get("vulnerability_type")
					if vuln_type:
						normalized_type, inferred_cwe = normalize_vuln_type(str(vuln_type))
						f_out["vulnerability_type"] = normalized_type or vuln_type
						if inferred_cwe and not f_out.get("cwe_id"):
							f_out["cwe_id"] = inferred_cwe
					if f.get("taint_path"):
						f_out["taint_path"] = f["taint_path"]
					# ML scoring if wrapper exists
					if params.ml and ml_wrapper is not None:
						proba = predict_proba(ml_wrapper, f_out)
						if proba is not None:
							f_out["final_confidence"] = float(proba)
					if params.ai and ai_client and ai_explain_mode not in {"batch", "scan"}:
						logger.info("[ENGINE][AI] explain_finding start — rule=%s file=%s line=%s",
						            rule.get("id", "?"), path, f_out.get("line"))
						_ai_t = time.time()
						ai_res = explain_finding(f_out, rule, ai_client)
						logger.info("[ENGINE][AI] explain_finding done — %.2fs", time.time() - _ai_t)
						if ai_res:
							f_out["ai_provider"] = ai_res.provider
							if ai_res.text:
								f_out["description"] = ai_res.text
					file_findings.append(f_out)
			
			rule_idx += 1
		
		if rules_applied > 0:
			logger.info("[ENGINE] File %s: Applied %d rules (%d signature), %d found issues, total findings: %d",
			            path, rules_applied, signature_rules_tested, rules_with_findings, len(file_findings))
		
		# Batch AI explanations to reduce request volume
		if params.ai and ai_client and ai_explain_mode == "batch":
			def _should_batch_explain(finding: Dict[str, Any]) -> bool:
				if finding.get("description"):
					return False
				if finding.get("match_type") == "ai" or finding.get("rule_id") == "ai_detect":
					return False
				return True
			
			explainable = [f for f in file_findings if _should_batch_explain(f)]
			if explainable:
				ai_start = time.time()
				batch_results = explain_findings_batch(
					explainable,
					ai_client,
					batch_size=ai_explain_batch_size
				)
				ai_end = time.time()
				batch_calls = (len(explainable) + ai_explain_batch_size - 1) // ai_explain_batch_size
				stats["ai_requests_count"] += batch_calls
				stats["ai_response_times"].append(ai_end - ai_start)
				for idx, finding in enumerate(explainable, start=1):
					desc = batch_results.get(idx)
					if desc:
						finding["description"] = desc
						finding["ai_provider"] = ai_client.config.provider
			# Ensure builtin findings have fallback descriptions
			for f in file_findings:
				if f.get("rule_id") == "builtin" and not f.get("description"):
					f["description"] = get_builtin_description(f.get("match_type"), f.get("code_snippet", ""))
		
		return file_findings, lines_count
	
	# Process files in parallel
	with ThreadPoolExecutor(max_workers=max(1, params.jobs)) as ex:
		futures = {ex.submit(process_file, file_data): file_data for file_data in irs}
		for fut in as_completed(futures):
			file_data = futures[fut]
			try:
				file_findings, lines_count = fut.result()
				builtin_count = sum(1 for f in file_findings if f.get("rule_id") == "builtin")
				if builtin_count > 0:
					logger.debug("[ENGINE] File %s returned %d builtin findings out of %d total",
					             file_data[0], builtin_count, len(file_findings))
				findings.extend(file_findings)
				stats["files_scanned"] += 1
				stats["lines_scanned"] += lines_count
			except Exception as e:
				logger.error("Error processing file %s: %s", file_data[0], e, exc_info=True)
				continue
	
	# Scan dependencies if enabled
	if params.dependencies:
		logger.info("Scanning dependencies for vulnerabilities...")
		try:
			# Pass ai_client if available for config file scanning
			dependency_vulns = scan_dependencies(params.path, ai_client=ai_client if params.ai else None)
			logger.info("Found %d dependency vulnerabilities", len(dependency_vulns))
			
			# Convert dependency vulnerabilities to findings format
			for dep_vuln in dependency_vulns:
				has_file_path = hasattr(dep_vuln, "file_path") and dep_vuln.file_path
				is_manifest_issue = getattr(dep_vuln, "manifest_issue", False) or (
					isinstance(dep_vuln.package_name, str) and dep_vuln.package_name.endswith("_manifest")
				)
				is_config_file = has_file_path and not is_manifest_issue
				
				if is_config_file:
					# Config file vulnerability from AI analysis
					file_path = getattr(dep_vuln, 'file_path', '')
					line_num = getattr(dep_vuln, 'line', 1)
					code_snippet = getattr(dep_vuln, 'code_snippet', '')
					recommendation = getattr(dep_vuln, 'recommendation', dep_vuln.description)
					attack_vector = getattr(dep_vuln, 'attack_vector', '')
					impact = getattr(dep_vuln, 'impact', '')
					compliance_issue = getattr(dep_vuln, 'compliance_issue', None)
					
					finding = {
						"file": file_path,
						"line": line_num,
						"rule_id": f"config_{dep_vuln.vulnerability_id}",
						"tool_name": f"{dep_vuln.package_manager.title()} Config AI Scanner",
						"language": dep_vuln.package_manager,
						"match_type": "config_ai",
						"severity": dep_vuln.severity,
						"raw_confidence": 0.85,
						"final_confidence": 0.85,
						"code_snippet": code_snippet or dep_vuln.description,
						"vulnerability_type": dep_vuln.vulnerability_id,
						"cwe_id": getattr(dep_vuln, "cwe_id", None),
						"description": dep_vuln.description,
						"recommendation": recommendation,
						"attack_vector": attack_vector,
						"impact": impact,
						"cve_id": dep_vuln.cve_id,
						"compliance_issue": compliance_issue
					}
				elif is_manifest_issue:
					file_path = getattr(dep_vuln, 'file_path', '')
					line_num = getattr(dep_vuln, 'line', 1)
					code_snippet = getattr(dep_vuln, 'code_snippet', '')
					recommendation = getattr(dep_vuln, 'recommendation', dep_vuln.description)
					attack_vector = getattr(dep_vuln, 'attack_vector', '')
					impact = getattr(dep_vuln, 'impact', '')
					finding = {
						"file": file_path or f"dependencies/{dep_vuln.package_manager}",
						"line": line_num,
						"rule_id": f"manifest_{dep_vuln.vulnerability_id}",
						"tool_name": f"{dep_vuln.package_manager.title()} Dependency Manifest AI Scanner",
						"language": dep_vuln.package_manager,
						"match_type": "dependency_ai",
						"severity": dep_vuln.severity,
						"raw_confidence": 0.8,
						"final_confidence": 0.8,
						"code_snippet": code_snippet or dep_vuln.description,
						"vulnerability_type": dep_vuln.vulnerability_id,
						"cwe_id": getattr(dep_vuln, "cwe_id", None),
						"description": dep_vuln.description,
						"recommendation": recommendation,
						"attack_vector": attack_vector,
						"impact": impact,
					}
				else:
					# Regular dependency vulnerability
					finding = {
						"file": f"dependencies/{dep_vuln.package_manager}",
						"line": 1,
						"rule_id": f"dep_{dep_vuln.vulnerability_id}",
						"tool_name": f"{dep_vuln.package_manager.title()} Dependency Scanner",
						"language": dep_vuln.package_manager,
						"match_type": "dependency",
						"severity": dep_vuln.severity,
						"raw_confidence": 0.9,
						"final_confidence": 0.9,
						"code_snippet": f"Package: {dep_vuln.package_name}@{dep_vuln.version}",
						"vulnerability_type": dep_vuln.vulnerability_id,
						"description": dep_vuln.description,
						"recommendation": f"Update {dep_vuln.package_name} to version {dep_vuln.fixed_version}" if dep_vuln.fixed_version else f"Review {dep_vuln.package_name} for security updates",
						"attack_vector": f"Dependency vulnerability in {dep_vuln.package_name}",
						"impact": f"Potential security risk from vulnerable dependency {dep_vuln.package_name}",
						"cve_id": dep_vuln.cve_id,
						"cwe_id": getattr(dep_vuln, "cwe_id", None),
						"cvss_score": dep_vuln.cvss_score,
						"package_name": dep_vuln.package_name,
						"package_version": dep_vuln.version,
						"vulnerability_id": dep_vuln.vulnerability_id,
						"affected_versions": dep_vuln.affected_versions,
						"fixed_version": dep_vuln.fixed_version,
						"references": dep_vuln.references
					}
				findings.append(finding)
				
		except Exception as e:
			logger.error("Error scanning dependencies: %s", e, exc_info=True)

	# Scan-level AI explanations (single/limited prompt)
	if params.ai and ai_client and ai_explain_mode == "scan":
		def _should_scan_explain(finding: Dict[str, Any]) -> bool:
			if finding.get("description"):
				return False
			if finding.get("match_type") in {"ai", "config_ai", "dependency", "dependency_ai"}:
				return False
			if finding.get("rule_id") == "ai_detect":
				return False
			return True
		
		explainable = [f for f in findings if _should_scan_explain(f)]
		if explainable:
			ai_start = time.time()
			batch_results = explain_findings_batch(
				explainable,
				ai_client,
				batch_size=ai_explain_batch_size
			)
			ai_end = time.time()
			batch_calls = (len(explainable) + ai_explain_batch_size - 1) // ai_explain_batch_size
			stats["ai_requests_count"] += batch_calls
			stats["ai_response_times"].append(ai_end - ai_start)
			for idx, finding in enumerate(explainable, start=1):
				desc = batch_results.get(idx)
				if desc:
					finding["description"] = desc
					finding["ai_provider"] = ai_client.config.provider
		# Fallback descriptions for builtin findings
		for f in findings:
			if f.get("rule_id") == "builtin" and not f.get("description"):
				f["description"] = "Security vulnerability detected in code"

	# Finish timing and calculate final statistics
	end_time = time.time()
	end_time_iso = utc_now_iso(z_suffix=True)
	duration_seconds = end_time - start_time
	
	# Calculate average AI response time
	ai_response_time_avg = sum(stats["ai_response_times"]) / len(stats["ai_response_times"]) if stats["ai_response_times"] else None
	
	# Finalize statistics
	final_stats = {
		"start_time": stats["start_time"],
		"end_time": end_time_iso,
		"duration_seconds": round(duration_seconds, 2),
		"files_scanned": stats["files_scanned"],
		"lines_scanned": stats["lines_scanned"],
		"ai_enabled": stats["ai_enabled"],
		"ai_model": stats["ai_model"],
		"ai_requests_count": stats["ai_requests_count"],
		"ai_response_time_avg": round(ai_response_time_avg, 3) if ai_response_time_avg else None,
		"cache_hits": stats["cache_hits"],
		"cache_misses": stats["cache_misses"]
	}
	
	# Cross-file taint analysis
	if _CALL_GRAPH_AVAILABLE and _CallGraph is not None:
		try:
			call_graph = _CallGraph()
			call_graph.build(irs)
			cross_findings = taint_detector.analyze_cross_file(irs, call_graph)
			if cross_findings:
				findings.extend(cross_findings)
				logger.info("[ENGINE] Cross-file taint added %d findings", len(cross_findings))
		except Exception as _cg_exc:
			logger.warning("[ENGINE] Cross-file taint error: %s", _cg_exc)

	# Load YAML secret rules (idempotent – runs once per process)
	if _SECRET_DETECTOR_AVAILABLE and _secret_detector is not None:
		try:
			_secret_detector.load_yaml_rules(params.rules_dir)
		except Exception as _lyr_exc:
			logger.warning("[ENGINE] load_yaml_rules error: %s", _lyr_exc)

	# Run secret detector on all scanned files
	if _SECRET_DETECTOR_AVAILABLE and _secret_detector is not None:
		try:
			for path, lang in files:
				secret_hits = _secret_detector.detect_secrets(path)
				if secret_hits:
					findings.extend(_secret_detector.findings_to_dicts(secret_hits))
					logger.debug("[ENGINE] Secret detector found %d secrets in %s", len(secret_hits), path)
		except Exception as _sd_exc:
			logger.warning("[ENGINE] Secret detector error: %s", _sd_exc)

	# Deduplicate findings before building the report
	before_dedup = len(findings)
	findings = _deduplicate_findings(findings)
	dedup_removed = before_dedup - len(findings)
	if dedup_removed:
		logger.info("[ENGINE] Deduplication removed %d duplicate findings (%d → %d)",
		            dedup_removed, before_dedup, len(findings))

	final_stats["findings_before_dedup"] = before_dedup
	final_stats["duplicates_removed"] = dedup_removed

	# Compute exploitability score for every finding
	for finding in findings:
		finding["exploitability_score"] = _compute_exploitability(finding)

	report = {
		"scan_id": str(uuid.uuid4()),
		"path": os.path.abspath(params.path),
		"timestamp": start_time_iso,
		"findings": findings,
		"statistics": final_stats,
		# Expose current file hashes so the caller can pass them back for incremental scans
		"file_hashes": current_file_hashes,
	}
	if params.output:
		os.makedirs(os.path.dirname(params.output), exist_ok=True)
		with open(params.output, "w", encoding="utf-8") as f:
			json.dump(report, f, ensure_ascii=False, indent=2)
	return report

from __future__ import annotations

import json
import os
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .ai_client import AIClient, AIConfig

logger = logging.getLogger("uvicorn.error")


def _strip_code_fences(text: Optional[str]) -> Optional[str]:
	if not text:
		return text
	cleaned = re.sub(r"```[a-z0-9_-]*\n?([\s\S]*?)```", lambda m: m.group(1).strip(), text, flags=re.IGNORECASE)
	cleaned = cleaned.replace("```", "")
	return cleaned.strip()


@dataclass
class AIResult:
	text: Optional[str]
	provider: str


_MAX_PROMPT_CODE_CHARS = int(os.environ.get("SAST_AI_MAX_CODE_CHARS", "2000"))


def build_prompt(finding: Dict[str, Any], rule: Dict[str, Any], concise: bool = False) -> str:
	code = (finding.get("code_snippet", "") or "")[:_MAX_PROMPT_CODE_CHARS]
	taint = "\n".join(rule.get("taint_path", []) if finding.get("taint_path") else [])
	severity = finding.get("severity", "MEDIUM")
	file_path = finding.get("file", "")
	line_num = finding.get("line", 0)
	
	if concise:
		# Concise prompt for builtin findings - no fluff, just facts
		return (
			"You are a security expert. Provide a BRIEF, technical explanation of this vulnerability.\n"
			"REQUIREMENTS:\n"
			"- Maximum 2-3 sentences\n"
			"- No introductory phrases like 'Okay, let's analyze' or 'This code snippet'\n"
			"- Start directly with the vulnerability type\n"
			"- Be specific and technical\n"
			"- Include a concrete fix example if relevant\n"
			"- Do NOT use Markdown or code fences\n"
			"\n"
			f"Vulnerability: {rule.get('tool_name', 'Security Issue')}\n"
			f"Severity: {severity}\n"
			f"File: {file_path}:{line_num}\n"
			f"Code: {code}\n"
			f"{'Taint path: ' + taint if taint else ''}\n"
			"\n"
			"Format: [Vulnerability type]. [Why it's dangerous in one sentence]. [Fix: specific solution].\n"
			"Example: 'SQL injection vulnerability. User input is directly concatenated into SQL query without sanitization, allowing attackers to execute arbitrary database commands. Fix: Use parameterized queries: cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))'\n"
		)
	else:
		# Standard prompt for rule-based findings
		return (
			"You are a security expert.\n"
			"Explain the vulnerability concisely (2-3 sentences) and propose a specific fix.\n"
			"Avoid verbose explanations and introductory phrases.\n"
			"Do NOT use Markdown or code fences.\n"
			f"Rule: {rule.get('tool_name')} ({rule.get('rule_type')})\n"
			f"Pattern: {rule.get('pattern')}\n"
			f"Code:\n{code}\n"
			f"{'Taint path: ' + taint if taint else ''}\n"
		)


def _get_context_lines(file_path: str, center_line: int, window: int = 20) -> str:
	"""Return ±window lines around center_line with the vulnerable line marked."""
	try:
		with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
			lines = fh.readlines()
		start = max(0, center_line - window - 1)
		end = min(len(lines), center_line + window)
		result = []
		for i, line in enumerate(lines[start:end], start=start + 1):
			marker = ">>>" if i == center_line else "   "
			result.append(f"{marker} {i:4d}: {line.rstrip()}")
		return "\n".join(result)
	except OSError:
		return ""


def build_batch_prompt(items: List[Dict[str, Any]]) -> str:
	"""Build a prompt for batch explanations."""
	return (
		"You are a security expert.\n"
		"Provide a concise technical explanation and a fix for each item.\n"
		"The 'context (>>> marks vulnerable line)' field shows ±20 lines around the vulnerable line.\n"
		"Requirements:\n"
		"- 2-3 sentences total per item\n"
		"- Start directly with the vulnerability type or issue (use cwe_id/type if provided)\n"
		"- Include a concrete fix in the same text\n"
		"- Do NOT use Markdown or code fences\n"
		"- No extra text outside JSON\n"
		"\n"
		"Return ONLY valid JSON in this exact format:\n"
		"{\"items\":[{\"id\":1,\"description\":\"...\"}]}\n"
		"\n"
		f"Items:\n{json.dumps(items)}\n"
	)


def _parse_batch_response(response: str) -> Dict[int, str]:
	"""Parse batch response JSON into id->description mapping."""
	try:
		cleaned = response.strip()
		if cleaned.startswith("```json"):
			cleaned = cleaned[7:]
		if cleaned.startswith("```"):
			cleaned = cleaned[3:]
		if cleaned.endswith("```"):
			cleaned = cleaned[:-3]
		cleaned = cleaned.strip()
		start_idx = cleaned.find("{")
		end_idx = cleaned.rfind("}")
		if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
			cleaned = cleaned[start_idx:end_idx + 1]
		data = json.loads(cleaned)
		items = data.get("items", [])
		result: Dict[int, str] = {}
		if isinstance(items, list):
			for item in items:
				if not isinstance(item, dict):
					continue
				try:
					item_id = int(item.get("id"))
				except Exception:
					continue
				desc = _strip_code_fences(str(item.get("description") or "").strip())
				if desc:
					result[item_id] = desc
		return result
	except Exception:
		return {}


def explain_findings_batch(
	findings: List[Dict[str, Any]],
	client: Optional[AIClient] = None,
	batch_size: int = 10
) -> Dict[int, str]:
	client = client or AIClient()
	if not client.available():
		logger.debug("[AI] explain_findings_batch: AI client not available")
		return {}
	items = []
	for idx, finding in enumerate(findings, start=1):
		file_path = finding.get("file") or finding.get("file_path") or ""
		line_num = int(finding.get("line") or finding.get("line_number") or 0)
		if file_path and line_num:
			context = _get_context_lines(file_path, line_num)
		else:
			context = (finding.get("code_snippet") or "")[:600]
		items.append({
			"id": idx,
			"vulnerability_type": finding.get("vulnerability_type") or "",
			"cwe_id": finding.get("cwe_id") or "",
			"rule_id": finding.get("rule_id") or "",
			"tool": finding.get("tool_name") or finding.get("rule_id") or "Security Issue",
			"severity": finding.get("severity") or "MEDIUM",
			"file": file_path,
			"line": line_num,
			"context (>>> marks vulnerable line)": context,
		})
	results: Dict[int, str] = {}
	for start in range(0, len(items), batch_size):
		batch = items[start:start + batch_size]
		prompt = build_batch_prompt(batch)
		max_tokens_env = os.environ.get("SAST_AI_EXPLAIN_MAX_TOKENS", "").strip()
		max_tokens = 1500
		if max_tokens_env:
			try:
				max_tokens = int(max_tokens_env)
			except ValueError:
				max_tokens = 1500
		text = client.complete(prompt, max_tokens=max_tokens)
		parsed = _parse_batch_response(text or "")
		if parsed:
			for item_id, desc in parsed.items():
				results[item_id] = desc
	return results


def explain_finding(finding: Dict[str, Any], rule: Dict[str, Any], client: Optional[AIClient] = None, concise: bool = False) -> AIResult:
	client = client or AIClient()
	if not client.available():
		logger.debug(f"[AI] explain_finding: AI client not available")
		return AIResult(text=None, provider="none")
	prompt = build_prompt(finding, rule, concise=concise)
	# Use fewer tokens for concise prompts
	max_tokens = 300 if concise else 500
	
	file_path = finding.get("file", "unknown")
	line_num = finding.get("line", 0)
	rule_name = rule.get("tool_name", "unknown")
	logger.info(f"[AI] Request: explain_finding for {file_path}:{line_num} (rule: {rule_name}, concise: {concise}, prompt_chars: {len(prompt)})")
	
	text = client.complete(prompt, max_tokens=max_tokens)
	
	if text:
		text = _strip_code_fences(text) or text
		logger.info(f"[AI] Response: explain_finding for {file_path}:{line_num} (response_chars: {len(text)}, provider: {client.config.provider})")
	else:
		logger.warning(f"[AI] Response: explain_finding for {file_path}:{line_num} - No response from AI")
	
	# Post-process to remove common verbose phrases and trim length
	if text:
		# Remove verbose introductory phrases
		verbose_phrases = [
			"okay, let's analyze",
			"okay, here's",
			"okay, let's",
			"this code snippet",
			"based on the provided",
			"let me analyze",
			"here's an analysis",
			"okay, let's analyze this situation",
			"okay, here's an analysis",
		]
		text_lower = text.lower()
		for phrase in verbose_phrases:
			if text_lower.startswith(phrase):
				# Find the first sentence after the phrase
				sentences = text.split('.')
				if len(sentences) > 1:
					# Skip first sentence if it starts with verbose phrase
					text = '. '.join(sentences[1:]).strip()
					if text and not text[0].isupper():
						text = text[0].upper() + text[1:]
				break
		
		# Trim to reasonable length (max 500 chars for concise, 800 for normal)
		max_len = 500 if concise else 800
		if len(text) > max_len:
			# Try to cut at sentence boundary
			truncated = text[:max_len]
			last_period = truncated.rfind('.')
			if last_period > max_len * 0.7:  # If we have a period in the last 30%
				text = text[:last_period + 1]
			else:
				text = truncated + "..."
	
	return AIResult(text=text, provider=client.config.provider)

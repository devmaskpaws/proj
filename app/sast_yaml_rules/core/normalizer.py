"""Tools normalizer.

Converts tool YAML documents into normalized rules.
"""
from __future__ import annotations

import json
import os
import re
import unicodedata
from typing import Any, Dict, List, Optional, TypedDict

try:
	from slugify import slugify as _external_slugify
except Exception:
	_external_slugify = None


class Rule(TypedDict, total=False):
	id: str
	tool_name: str
	tool_source: Optional[str]
	tool_homepage: Optional[str]
	tool_license: Optional[str]
	languages: List[str]
	categories: List[str]
	deprecated: bool
	rule_type: str
	pattern: str
	confidence_hint: float
	examples: List[str]
	metadata: Dict[str, Any]
	rule_query: str
	ast_pattern: Dict[str, Any]


_LANGUAGE_TAG_MAP = {
	"python": "python",
	"py": "python",
	"javascript": "javascript",
	"js": "javascript",
	"node": "javascript",
	"typescript": "javascript",
	"ts": "javascript",
	"php": "php",
	"java": "java",
	"go": "go",
	"golang": "go",
	"c": "c/cpp",
	"cpp": "c/cpp",
}


def _infer_languages(tool: Dict[str, Any]) -> List[str]:
	langs: List[str] = []
	tags = tool.get("tags") or []
	if isinstance(tags, str):
		tags = [tags]
	for t in tags:
		key = str(t).strip().lower()
		if key in _LANGUAGE_TAG_MAP:
			mapped = _LANGUAGE_TAG_MAP[key]
			if mapped not in langs:
				langs.append(mapped)
	return langs


def _infer_rule_type(tool: Dict[str, Any]) -> str:
	desc = str(tool.get("description", "")).lower()
	name = str(tool.get("name", "")).lower()
	cats = [str(c).lower() for c in (tool.get("categories") or [])]
	if "taint" in desc or "taint" in name:
		return "taint"
	if any(c in {"taint", "flow"} for c in cats):
		return "taint"
	# default heuristic when not explicit
	if any(c in {"linter", "analysis", "security"} for c in cats):
		return "heuristic"
	return "heuristic"


def _make_rule_id(base: str, index: int) -> str:
	slug = _slugify(base) or "tool"
	return f"{slug}_{index:03d}"


def _slugify(value: str) -> str:
	"""Generate a stable slug without requiring python-slugify at runtime."""
	if _external_slugify is not None:
		try:
			return str(_external_slugify(value))
		except Exception:
			pass

	normalized = unicodedata.normalize("NFKD", str(value or ""))
	ascii_value = normalized.encode("ascii", "ignore").decode("ascii")
	return re.sub(r"[^a-zA-Z0-9]+", "-", ascii_value).strip("-").lower()


def normalize_tool(tool: Dict[str, Any]) -> List[Rule]:
	"""Normalize a single tool descriptor into 1..N rules.

	If explicit rule-like fields exist (e.g., `pattern`, `rules` list), convert directly.
	Otherwise, create heuristic/taint rules inferred from description/tags/categories.
	"""
	tool_name = str(tool.get("name"))
	deprecated = bool(tool.get("deprecated", False))
	categories = tool.get("categories") or []
	if isinstance(categories, str):
		categories = [categories]
	languages = _infer_languages(tool)
	rule_type = _infer_rule_type(tool)
	tool_source = tool.get("source") or tool.get("tool_source")
	tool_homepage = tool.get("homepage") or tool.get("tool_homepage")
	tool_license = tool.get("license") or tool.get("tool_license")
	examples: List[str] = []
	if isinstance(tool.get("examples"), list):
		examples = [str(e) for e in tool["examples"]]
	elif isinstance(tool.get("description"), str):
		examples = [tool["description"]]

	# Check for nested rules structure (our new format)
	nested_rules = tool.get("rules")
	if isinstance(nested_rules, list):
		rules_list = []
		for idx, nested_rule in enumerate(nested_rules):
			if isinstance(nested_rule, dict):
				rule_id = str(nested_rule.get("id", f"{tool_name}_rule_{idx}"))
				rule_pattern = str(nested_rule.get("pattern", ""))
				if rule_pattern:
					rule_langs = nested_rule.get("language") or tool.get("language") or languages
					if isinstance(rule_langs, str):
						rule_langs = [rule_langs]
					if not rule_langs:
						rule_langs = languages
					
					rules_list.append(
						Rule(
							id=rule_id,
							tool_name=tool_name,
							tool_source=tool_source,
							tool_homepage=tool_homepage,
							tool_license=tool_license,
							languages=rule_langs or [],
							categories=[str(c) for c in categories],
							deprecated=deprecated,
							rule_type="signature",
							pattern=rule_pattern,
							confidence_hint=0.8,
							examples=examples,
							metadata={
								"description": nested_rule.get("description", ""),
								"recommendation": nested_rule.get("recommendation", ""),
								"severity": nested_rule.get("severity", "MEDIUM"),
								"original_description": tool.get("description", ""),
							},
							rule_query="",
							ast_pattern={},
						)
					)
		if rules_list:
			return rules_list

	# explicit pattern
	explicit_pattern: Optional[str] = None
	if isinstance(tool.get("pattern"), str) and tool["pattern"].strip():
		explicit_pattern = tool["pattern"].strip()
	
	# handle patterns (list of patterns from bearer YAML)
	patterns_list: List[str] = []
	if isinstance(tool.get("patterns"), list):
		patterns_list = [str(p).strip() for p in tool["patterns"] if isinstance(p, str)]
	elif isinstance(tool.get("patterns"), str):
		patterns_list = [tool["patterns"].strip()]
	
	# passthrough query and ast_pattern
	rule_query = tool.get("rule", {}).get("query") if isinstance(tool.get("rule"), dict) else tool.get("query")
	ast_pattern = tool.get("rule", {}).get("ast_pattern") if isinstance(tool.get("rule"), dict) else tool.get("ast_pattern")

	rules: List[Rule] = []
	confidence_base = 0.4 if deprecated else 0.6
	
	# Handle patterns list (from bearer YAML format)
	if patterns_list:
		for idx, pat in enumerate(patterns_list):
			rules.append(
				Rule(
					id=_make_rule_id(tool_name, idx + 1),
					tool_name=tool_name,
					tool_source=tool_source,
					tool_homepage=tool_homepage,
					tool_license=tool_license,
					languages=languages or [],
					categories=[str(c) for c in categories],
					deprecated=deprecated,
					rule_type="signature",
					pattern=pat,
					confidence_hint=confidence_base + 0.2,
					examples=examples,
					metadata={
						"original_description": tool.get("description", ""),
						"original_metadata": tool.get("metadata", {}),
					},
					rule_query="",
					ast_pattern={},
				)
			)
	elif explicit_pattern or rule_query or ast_pattern:
		rules.append(
			Rule(
				id=_make_rule_id(tool_name, 1),
				tool_name=tool_name,
				tool_source=tool_source,
				tool_homepage=tool_homepage,
				tool_license=tool_license,
				languages=languages or [],
				categories=[str(c) for c in categories],
				deprecated=deprecated,
				rule_type="signature" if explicit_pattern or rule_query else ("heuristic" if rule_type != "taint" else "taint"),
				pattern=explicit_pattern or "",
				confidence_hint=confidence_base + 0.2,
				examples=examples,
				metadata={
					"original_description": tool.get("description", ""),
				},
				rule_query=str(rule_query) if rule_query else "",
				ast_pattern=ast_pattern if isinstance(ast_pattern, dict) else {},
			)
		)
	else:
		# heuristic rule generated from description/tags
		desc = str(tool.get("description", "")).lower()
		pattern_desc = "heuristic"
		if "eval" in desc:
			pattern_desc = "heuristic: eval usage"
		elif "subprocess" in desc or "exec" in desc:
			pattern_desc = "heuristic: subprocess/exec usage"
		elif "sql" in desc:
			pattern_desc = "heuristic: sql-execution risk"
		elif "taint" in desc:
			pattern_desc = "taint-analysis heuristic"
		rules.append(
			Rule(
				id=_make_rule_id(tool_name, 1),
				tool_name=tool_name,
				tool_source=tool_source,
				tool_homepage=tool_homepage,
				tool_license=tool_license,
				languages=languages or [],
				categories=[str(c) for c in categories],
				deprecated=deprecated,
				rule_type=rule_type,
				pattern=pattern_desc,
				confidence_hint=confidence_base,
				examples=examples,
				metadata={
					"original_description": tool.get("description", ""),
				},
			)
		)
	return rules


def normalize_tools(tools: List[Dict[str, Any]], output_json_path: Optional[str] = None) -> List[Rule]:
	"""Normalize a list of tools and optionally save JSON to path.

	Args:
		tools: List of tool dicts.
		output_json_path: If provided, save the rules as a JSON array to this path.
	"""
	all_rules: List[Rule] = []
	for tool in tools:
		all_rules.extend(normalize_tool(tool))
	if output_json_path:
		os.makedirs(os.path.dirname(output_json_path), exist_ok=True)
		with open(output_json_path, "w", encoding="utf-8") as f:
			json.dump(all_rules, f, ensure_ascii=False, indent=2)
	return all_rules

from __future__ import annotations

from typing import Any, Dict, List, Optional
from dataclasses import dataclass


@dataclass
class Rule:
	id: str
	name: str
	description: str
	rule_type: str  # signature, heuristic, taint
	pattern: Optional[str] = None
	languages: Optional[List[str]] = None
	severity: str = "MEDIUM"
	confidence_hint: float = 0.5
	tool_name: str = ""
	deprecated: bool = False


class RulesEngine:
	"""Rules engine for managing and applying security rules."""
	
	def __init__(self):
		self.rules: List[Rule] = []
	
	def add_rule(self, rule: Rule) -> None:
		"""Add a rule to the engine."""
		self.rules.append(rule)
	
	def get_rules_by_language(self, language: str) -> List[Rule]:
		"""Get rules applicable to a specific language."""
		return [
			rule for rule in self.rules
			if not rule.languages or language in rule.languages
		]
	
	def get_rules_by_type(self, rule_type: str) -> List[Rule]:
		"""Get rules of a specific type."""
		return [rule for rule in self.rules if rule.rule_type == rule_type]
	
	def get_active_rules(self) -> List[Rule]:
		"""Get all non-deprecated rules."""
		return [rule for rule in self.rules if not rule.deprecated]
	
	def find_rule_by_id(self, rule_id: str) -> Optional[Rule]:
		"""Find a rule by its ID."""
		for rule in self.rules:
			if rule.id == rule_id:
				return rule
		return None

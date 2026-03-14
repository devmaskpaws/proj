from __future__ import annotations

from typing import Any, Dict, List
import re


def extract_features(finding: Dict[str, Any]) -> List[float]:
	"""Extract feature vector from a finding.
	
	Features:
	- severity (0=LOW, 0.5=MEDIUM, 1=HIGH)
	- language (0=python, 1=javascript, 2=java, 3=go)
	- match_type (0=signature, 0.5=heuristic, 1=taint)
	- code_length (normalized)
	- has_dangerous_keywords (boolean)
	- confidence score
	"""
	sev = finding.get("severity", "LOW")
	sev_map = {"LOW": 0.0, "MEDIUM": 0.5, "HIGH": 1.0}
	
	lang = finding.get("language", "python")
	lang_map = {"python": 0.0, "javascript": 1.0, "java": 2.0, "go": 3.0}
	
	mt = finding.get("match_type", "heuristic")
	mt_map = {"signature": 0.0, "heuristic": 0.5, "taint": 1.0}
	
	code_snippet = finding.get("code_snippet", "")
	code_length = min(1.0, len(code_snippet) / 500.0)  # Normalize to [0, 1]
	
	# Dangerous keywords
	dangerous_keywords = [
		"eval", "exec", "pickle", "shell", "system",
		"sql", "query", "execute", "subprocess", "open"
	]
	has_dangerous = any(kw in code_snippet.lower() for kw in dangerous_keywords)
	
	# Confidence score
	confidence = finding.get("final_confidence", 0.5)
	
	return [
		sev_map.get(sev, 0.0),
		lang_map.get(lang, 0.0),
		mt_map.get(mt, 0.0),
		code_length,
		1.0 if has_dangerous else 0.0,
		confidence
	]


def extract_text_features(code: str) -> Dict[str, int]:
	"""Extract text-based features from code snippet."""
	features = {
		"length": len(code),
		"has_special_chars": len(re.findall(r'[^\w\s]', code)),
		"has_quotes": code.count('"') + code.count("'"),
		"has_brackets": code.count('(') + code.count('['),
		"has_operators": len(re.findall(r'[+\-*/%&=]', code)),
	}
	return features


def get_label_from_finding(finding: Dict[str, Any]) -> int:
	"""Determine if a finding is a true positive (1) or false positive (0).
	
	This is a heuristic. In production, labels would come from human annotation.
	"""
	severity = finding.get("severity", "LOW")
	match_type = finding.get("match_type", "")
	
	# High confidence rules
	if severity == "HIGH" and match_type in ["taint", "signature"]:
		return 1
	
	# Medium confidence
	if severity == "MEDIUM" and match_type in ["signature", "heuristic"]:
		return 1
	
	# Low confidence defaults to false positive
	if severity == "LOW":
		return 0
	
	return 1

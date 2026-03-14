from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

try:
	from sklearn.ensemble import RandomForestClassifier  # type: ignore
	from sklearn.model_selection import train_test_split  # type: ignore
	from sklearn.metrics import classification_report  # type: ignore
	_SKLEARN_OK = True
except Exception:
	_SKLEARN_OK = False


@dataclass
class ModelWrapper:
	model: Any | None


def _featurize(finding: Dict[str, Any]) -> List[float]:
	sev = finding.get("severity", "LOW")
	sev_map = {"LOW": 0.0, "MEDIUM": 0.5, "HIGH": 1.0}
	lang = finding.get("language", "")
	lang_map = {"python": 0.0, "javascript": 1.0}
	mt = finding.get("match_type", "heuristic")
	mt_map = {"signature": 0.0, "heuristic": 0.5, "taint": 1.0}
	length = float(len(finding.get("code_snippet", "")))
	return [sev_map.get(sev, 0.0), lang_map.get(lang, 0.0), mt_map.get(mt, 0.0), length]


def train_model(synthetic_findings: List[Tuple[Dict[str, Any], int]]) -> ModelWrapper:
	if not _SKLEARN_OK:
		return ModelWrapper(model=None)
	x = [_featurize(f) for f, _ in synthetic_findings]
	y = [label for _, label in synthetic_findings]
	clf = RandomForestClassifier(n_estimators=64, random_state=42)
	clf.fit(x, y)
	return ModelWrapper(model=clf)


def predict_proba(wrapper: ModelWrapper, finding: Dict[str, Any]) -> Optional[float]:
	if not _SKLEARN_OK or wrapper.model is None:
		return None
	x = [_featurize(finding)]
	proba = wrapper.model.predict_proba(x)
	if proba.shape[1] == 2:
		return float(proba[0][1])
	return float(proba[0].max())

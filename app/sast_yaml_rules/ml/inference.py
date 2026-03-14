from __future__ import annotations

import pickle
import os
from typing import Optional, Dict, Any

from sast_yaml_rules.ml.filter_model import ModelWrapper, predict_proba


def load_model(model_path: str = "sast_yaml_rules/ml/model.pkl") -> Optional[ModelWrapper]:
	"""Load trained model from file."""
	if not os.path.exists(model_path):
		return None
	
	try:
		with open(model_path, 'rb') as f:
			return pickle.load(f)
	except Exception as e:
		print(f"Error loading model: {e}")
		return None


def predict_finding(model: ModelWrapper, finding: Dict[str, Any]) -> float:
	"""Predict if a finding is a true positive.
	
	Returns probability [0, 1] that finding is a true positive.
	"""
	if model is None:
		return 0.5  # Default confidence if no model
	
	probability = predict_proba(model, finding)
	return probability if probability is not None else 0.5


def filter_findings(
	findings: list[Dict[str, Any]],
	threshold: float = 0.5
) -> list[Dict[str, Any]]:
	"""Filter findings based on ML predictions.
	
	Returns only findings predicted to be true positives with confidence >= threshold.
	"""
	model = load_model()
	
	if model is None:
		# No model available, return all findings
		return findings
	
	filtered = []
	for finding in findings:
		prob = predict_finding(model, finding)
		if prob >= threshold:
			finding['ml_confidence'] = prob
			filtered.append(finding)
	
	return filtered


def update_confidence_scores(findings: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
	"""Update confidence scores in findings using ML predictions."""
	model = load_model()
	
	if model is None:
		return findings
	
	for finding in findings:
		prob = predict_finding(model, finding)
		# Combine raw confidence with ML prediction
		raw_conf = finding.get('raw_confidence', 0.5)
		combined = (raw_conf + prob) / 2.0
		finding['final_confidence'] = combined
		finding['ml_confidence'] = prob
	
	return findings

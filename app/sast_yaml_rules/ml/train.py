from __future__ import annotations

import json
import os
from typing import List, Tuple, Dict, Any

from sast_yaml_rules.ml.features import extract_features, get_label_from_finding
from sast_yaml_rules.ml.filter_model import train_model


def load_findings_from_reports(reports_dir: str) -> List[Dict[str, Any]]:
	"""Load findings from JSON report files."""
	all_findings = []
	
	if not os.path.exists(reports_dir):
		print(f"Reports directory not found: {reports_dir}")
		return []
	
	for filename in os.listdir(reports_dir):
		if not filename.endswith('.json'):
			continue
		
		filepath = os.path.join(reports_dir, filename)
		try:
			with open(filepath, 'r', encoding='utf-8') as f:
				report = json.load(f)
				findings = report.get('findings', [])
				all_findings.extend(findings)
		except Exception as e:
			print(f"Error loading {filepath}: {e}")
	
	return all_findings


def prepare_training_data(findings: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any], int]]:
	"""Prepare findings for training."""
	training_data = []
	
	for finding in findings:
		label = get_label_from_finding(finding)
		training_data.append((finding, label))
	
	return training_data


def main():
	"""Main training script."""
	# Load findings from reports directory
	reports_dir = "sast_yaml_rules/data/reports"
	findings = load_findings_from_reports(reports_dir)
	
	if not findings:
		print("No findings found. Run some scans first to generate training data.")
		return
	
	print(f"Loaded {len(findings)} findings from reports")
	
	# Prepare training data
	training_data = prepare_training_data(findings)
	
	# Train model
	print("Training model...")
	model_wrapper = train_model(training_data)
	
	# Save model
	model_path = "sast_yaml_rules/ml/model.pkl"
	os.makedirs(os.path.dirname(model_path), exist_ok=True)
	
	try:
		import pickle
		with open(model_path, 'wb') as f:
			pickle.dump(model_wrapper, f)
		print(f"Model saved to {model_path}")
	except Exception as e:
		print(f"Error saving model: {e}")


if __name__ == "__main__":
	main()

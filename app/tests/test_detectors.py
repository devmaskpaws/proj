"""Tests for security detectors."""
import pytest
from sast_yaml_rules.core.parsers import python_parser
from sast_yaml_rules.core.detectors import signature_detector, heuristic_detector, taint_detector
from sast_yaml_rules.core.ir.schema import IR, CallSite


def test_signature_detector_pickle():
	"""Test pickle unsafe detection."""
	ir = IR(
		language="python",
		lines=[
			"import pickle",
			"data = b'not_pickle_data'",
			"result = pickle.loads(data)",
		],
		source="import pickle\nresult = pickle.loads(data)"
	)
	
	findings = signature_detector.detect_pickle_unsafe(ir)
	assert len(findings) > 0
	assert findings[0]["severity"] == "HIGH"


def test_signature_detector_sql_injection():
	"""Test SQL injection detection."""
	ir = IR(
		language="python",
		lines=[
			"user_input = request.args.get('id')",
			"query = f'SELECT * FROM users WHERE id = {user_input}'",
			"cursor.execute(query)",
		],
		source="query = f'SELECT * FROM users WHERE id = {user_input}'"
	)
	
	findings = signature_detector.detect_sql_injection(ir)
	assert len(findings) > 0


def test_heuristic_detector_eval():
	"""Test heuristic detector for eval usage."""
	ir = IR(
		language="python",
		calls=[CallSite(name="eval", lineno=5, code="eval(user_input)")],
		indicators={"has_eval": True}
	)
	
	rule = {"rule_type": "heuristic", "pattern": "eval"}
	findings = heuristic_detector.match(ir, rule)
	assert len(findings) > 0
	assert findings[0]["severity"] == "HIGH"


def test_taint_detector_basic():
	"""Test basic taint analysis."""
	ir = IR(
		language="python",
		lines=[
			"user_input = input('Enter: ')",
			"result = eval(user_input)",
		],
		source="user_input = input('Enter: ')\nresult = eval(user_input)"
	)
	
	findings = taint_detector.analyze(ir, None)
	assert len(findings) > 0
	assert findings[0]["match_type"] == "taint"
	assert findings[0]["severity"] == "HIGH"
	assert "taint_path" in findings[0]
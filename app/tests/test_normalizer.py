from sast_yaml_rules.core.normalizer import _make_rule_id, normalize_tool


def test_normalize_tool_pyt_taint_python():
	tool = {
		"name": "PyT - Python Taint",
		"description": "A static analysis tool for detecting security vulnerabilities in Python web applications.",
		"tags": ["python", "security"],
		"categories": ["linter"],
		"deprecated": True,
		"source": "https://github.com/python-security/pyt",
		"homepage": "https://github.com/python-security/pyt",
		"license": "GNU General Public License v2.0",
	}
	rules = normalize_tool(tool)
	assert len(rules) >= 1
	r = rules[0]
	assert "python" in r.get("languages", [])
	assert r.get("rule_type") in {"taint", "heuristic"}
	# Given description includes Python web apps but not explicit taint word; allow heuristic or taint
	# If taint keyword is present in description, implementation will yield taint.


def test_make_rule_id_without_external_slugify_dependency():
	assert _make_rule_id("My Tool Name", 7) == "my-tool-name_007"

import json

from sast_yaml_rules.ai.json_prompts import parse_ai_response


def test_parse_ai_response_valid_json_strips_fences():
	payload = {
		"vulnerabilities": [
			{
				"type": "CWE-78: Command Injection",
				"cwe_id": "CWE-78",
				"severity": "HIGH",
				"line": 10,
				"description": "```text\nUser input reaches os.system without validation.\n```",
				"code_snippet": "```python\nos.system(cmd)\n```",
				"recommendation": "Use subprocess.run with an allowlist.",
				"attack_vector": "```text\nAttacker controls cmd.\n```",
				"impact": "Remote code execution.",
			}
		],
		"summary": {"total_vulnerabilities": 1},
	}
	response = json.dumps(payload)
	parsed = parse_ai_response(response)
	assert len(parsed["vulnerabilities"]) == 1
	vuln = parsed["vulnerabilities"][0]
	assert vuln["cwe_id"] == "CWE-78"
	assert vuln["code_snippet"] == "os.system(cmd)"
	assert "```" not in vuln["description"]
	assert "```" not in vuln["attack_vector"]


def test_parse_ai_response_stringified_vulnerabilities():
	vulns = [
		{
			"type": "CWE-79: Cross-Site Scripting (XSS)",
			"severity": "LOW",
			"line": 2,
			"description": "Unescaped HTML output.",
			"code_snippet": "<div>{user}</div>",
			"recommendation": "Escape output.",
			"attack_vector": "Injected HTML in user input.",
			"impact": "User session hijack.",
		}
	]
	payload = {
		"vulnerabilities": json.dumps(vulns),
		"summary": {"total_vulnerabilities": 1},
	}
	parsed = parse_ai_response(json.dumps(payload))
	assert len(parsed["vulnerabilities"]) == 1
	vuln = parsed["vulnerabilities"][0]
	assert vuln["cwe_id"] == "CWE-79"
	assert vuln["code_snippet"] == "<div>{user}</div>"


def test_parse_ai_response_regex_fallback():
	response = (
		'AI RESULT: {"vulnerabilities": ['
		'{"type": "CWE-22: Path Traversal", "severity": "MEDIUM", "line": 5, '
		'"description": "User input is used in file path.", '
		'"code_snippet": "../etc/passwd", '
		'"recommendation": "Normalize and validate paths.", '
		'"attack_vector": "Attacker uses ../ to escape.", '
		'"impact": "Read arbitrary files.",'
		'}], "summary": {"total_vulnerabilities": 1}}'
	)
	parsed = parse_ai_response(response)
	assert len(parsed["vulnerabilities"]) == 1
	vuln = parsed["vulnerabilities"][0]
	assert vuln["cwe_id"] == "CWE-22"
	assert vuln["code_snippet"] == "../etc/passwd"

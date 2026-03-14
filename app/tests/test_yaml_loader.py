import json
import os
from pathlib import Path
from textwrap import dedent

from sast_yaml_rules.core.yaml_loader import load_tools_dir
from sast_yaml_rules.core.normalizer import normalize_tools


def test_yaml_loader_and_normalize(tmp_path: Path):
	# Create three YAML tool files
	tools_dir = tmp_path / "tools"
	tools_dir.mkdir(parents=True, exist_ok=True)

	# PyT tool (deprecated, taint)
	pyt_yaml = dedent(
		"""
		name: PyT - Python Taint
		description: A static analysis tool for detecting security vulnerabilities in Python web applications.
		tags: [python, security]
		categories: [linter]
		deprecated: true
		source: https://github.com/python-security/pyt
		homepage: https://github.com/python-security/pyt
		license: GNU General Public License v2.0
		"""
	)
	(tools_dir / "pyt.yaml").write_text(pyt_yaml, encoding="utf-8")

	# JS Eval Watcher (explicit pattern)
	js_yaml = dedent(
		"""
		name: JS Eval Watcher
		description: Detects dangerous uses of eval in JavaScript.
		tags: [js, security]
		categories: [security]
		pattern: "\\\beval\\\s*\\\("
		source: https://example.com/js-eval-watcher
		homepage: https://example.com/js-eval-watcher
		license: MIT
		"""
	)
	(tools_dir / "js_eval.yml").write_text(js_yaml, encoding="utf-8")

	# SecureSubprocess Checker (heuristic)
	py_yaml = dedent(
		"""
		name: SecureSubprocess Checker
		description: Heuristics to detect risky subprocess and exec usage in Python.
		tags: [python]
		categories: [security]
		source: https://example.com/secure-subprocess
		homepage: https://example.com/secure-subprocess
		license: Apache-2.0
		"""
	)
	(tools_dir / "secure_subprocess.yaml").write_text(py_yaml, encoding="utf-8")

	docs = load_tools_dir(str(tools_dir))
	assert len(docs) == 3

	output_json = tmp_path / "normalized_rules.json"
	rules = normalize_tools(docs, output_json_path=str(output_json))
	assert output_json.exists(), "normalized_rules.json should be created"
	assert len(rules) == 3

	loaded = json.loads(output_json.read_text(encoding="utf-8"))
	assert isinstance(loaded, list)
	assert any(r.get("tool_name") == "PyT - Python Taint" for r in loaded)

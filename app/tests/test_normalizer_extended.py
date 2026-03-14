"""Extended normalizer tests — language inference, rule types, edge cases."""
import pytest
from sast_yaml_rules.core.normalizer import (
    normalize_tool, normalize_tools, _infer_languages, _infer_rule_type, _slugify
)


# ── _infer_languages ──

def test_infer_python_from_tags():
    tool = {"tags": ["python", "security"]}
    assert _infer_languages(tool) == ["python"]


def test_infer_js_from_node_tag():
    tool = {"tags": ["node"]}
    assert _infer_languages(tool) == ["javascript"]


def test_infer_typescript_maps_to_javascript():
    tool = {"tags": ["typescript"]}
    assert _infer_languages(tool) == ["javascript"]


def test_infer_multiple_languages():
    tool = {"tags": ["python", "java", "go"]}
    langs = _infer_languages(tool)
    assert "python" in langs
    assert "java" in langs
    assert "go" in langs


def test_infer_golang_alias():
    tool = {"tags": ["golang"]}
    assert _infer_languages(tool) == ["go"]


def test_infer_no_tags():
    tool = {"tags": []}
    assert _infer_languages(tool) == []


def test_infer_string_tag():
    tool = {"tags": "python"}
    assert _infer_languages(tool) == ["python"]


def test_infer_no_duplicates():
    tool = {"tags": ["py", "python"]}
    langs = _infer_languages(tool)
    assert langs == ["python"]


# ── _infer_rule_type ──

def test_infer_taint_from_description():
    tool = {"description": "Performs taint analysis on data flows", "name": "tool"}
    assert _infer_rule_type(tool) == "taint"


def test_infer_taint_from_name():
    tool = {"description": "analyzer", "name": "taint-checker"}
    assert _infer_rule_type(tool) == "taint"


def test_infer_taint_from_categories():
    tool = {"description": "", "name": "", "categories": ["taint"]}
    assert _infer_rule_type(tool) == "taint"


def test_infer_heuristic_from_linter_category():
    tool = {"description": "", "name": "", "categories": ["linter"]}
    assert _infer_rule_type(tool) == "heuristic"


def test_infer_heuristic_default():
    tool = {"description": "generic tool", "name": "tool"}
    assert _infer_rule_type(tool) == "heuristic"


# ── _slugify ──

def test_slugify_simple():
    assert _slugify("My Tool Name") == "my-tool-name"


def test_slugify_special_chars():
    assert _slugify("Tool@v2.0!") == "tool-v2-0"


def test_slugify_unicode():
    result = _slugify("Анализатор")
    assert isinstance(result, str)


def test_slugify_empty():
    assert _slugify("") == ""


# ── normalize_tool ──

def test_normalize_tool_with_explicit_pattern():
    tool = {
        "name": "sql-checker",
        "pattern": r"cursor\.execute\(.*\+",
        "tags": ["python"],
        "description": "SQL injection check",
    }
    rules = normalize_tool(tool)
    assert len(rules) == 1
    assert rules[0]["rule_type"] == "signature"
    assert rules[0]["pattern"] == r"cursor\.execute\(.*\+"
    assert rules[0]["languages"] == ["python"]


def test_normalize_tool_with_patterns_list():
    tool = {
        "name": "multi-pattern",
        "patterns": ["eval\\(", "exec\\("],
        "tags": ["python"],
        "description": "Dangerous functions",
    }
    rules = normalize_tool(tool)
    assert len(rules) == 2
    assert all(r["rule_type"] == "signature" for r in rules)


def test_normalize_tool_with_nested_rules():
    tool = {
        "name": "bearer-tool",
        "rules": [
            {"id": "rule_1", "pattern": "eval\\(", "severity": "HIGH", "language": "python"},
            {"id": "rule_2", "pattern": "exec\\(", "severity": "MEDIUM"},
        ],
        "tags": ["python"],
        "description": "Bearer-style rules",
    }
    rules = normalize_tool(tool)
    assert len(rules) == 2
    assert rules[0]["id"] == "rule_1"
    assert rules[0]["metadata"]["severity"] == "HIGH"


def test_normalize_tool_heuristic_fallback():
    tool = {
        "name": "generic-tool",
        "description": "A tool for eval detection",
        "tags": ["python"],
    }
    rules = normalize_tool(tool)
    assert len(rules) == 1
    assert "eval" in rules[0]["pattern"]


def test_normalize_tool_deprecated():
    tool = {
        "name": "old-tool",
        "deprecated": True,
        "pattern": "test",
        "tags": ["python"],
        "description": "Deprecated",
    }
    rules = normalize_tool(tool)
    assert rules[0]["deprecated"] is True
    assert rules[0]["confidence_hint"] < 0.8  # lower for deprecated


def test_normalize_tool_preserves_metadata():
    tool = {
        "name": "meta-tool",
        "pattern": "test",
        "tags": ["java"],
        "source": "github",
        "homepage": "https://example.com",
        "license": "MIT",
        "description": "Test tool",
    }
    rules = normalize_tool(tool)
    assert rules[0]["tool_source"] == "github"
    assert rules[0]["tool_homepage"] == "https://example.com"
    assert rules[0]["tool_license"] == "MIT"


def test_normalize_tool_categories_string():
    tool = {
        "name": "cat-tool",
        "categories": "security",
        "pattern": "x",
        "description": "test",
    }
    rules = normalize_tool(tool)
    assert rules[0]["categories"] == ["security"]


# ── normalize_tools (batch) ──

def test_normalize_tools_batch():
    tools = [
        {"name": "tool-a", "pattern": "a", "tags": ["python"], "description": "A"},
        {"name": "tool-b", "pattern": "b", "tags": ["java"], "description": "B"},
    ]
    rules = normalize_tools(tools)
    assert len(rules) == 2


def test_normalize_tools_empty():
    rules = normalize_tools([])
    assert rules == []

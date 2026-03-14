"""Integration tests for engine.scan() — full scanning pipeline."""
import os
import time
import pytest
from sast_yaml_rules.core.engine import scan, ScanParams, load_tools_dir, normalize_tools


TESTS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "tests")
RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "tools")


def _scan(path, **kwargs):
    """Helper to scan a test app."""
    params = ScanParams(path=path, rules_dir=RULES_DIR, **kwargs)
    return scan(params)


# ── Full scan pipeline ──

class TestScanPythonApp:
    APP = os.path.join(TESTS_DIR, "python_app")

    def test_scan_returns_findings(self):
        result = _scan(self.APP)
        assert "findings" in result
        assert len(result["findings"]) > 0

    def test_scan_finds_sql_injection(self):
        result = _scan(self.APP)
        descriptions = " ".join(
            f.get("description", "") + f.get("code_snippet", "")
            for f in result["findings"]
        ).lower()
        assert "select" in descriptions or any(
            "sql" in (f.get("rule_id", "") + f.get("description", "")).lower()
            for f in result["findings"]
        )

    def test_scan_finds_hardcoded_secrets(self):
        result = _scan(self.APP)
        snippets = " ".join(f.get("code_snippet", "") for f in result["findings"])
        assert "AKIA" in snippets or "API_KEY" in snippets

    def test_scan_finds_pickle(self):
        result = _scan(self.APP)
        snippets = " ".join(f.get("code_snippet", "") for f in result["findings"])
        assert "pickle.loads" in snippets

    def test_scan_severity_distribution(self):
        result = _scan(self.APP)
        severities = [f.get("severity", "") for f in result["findings"]]
        assert "HIGH" in severities
        assert "MEDIUM" in severities

    def test_scan_all_files_analyzed(self):
        result = _scan(self.APP)
        files_with_findings = set(f.get("file", "") for f in result["findings"])
        assert len(files_with_findings) >= 3


class TestScanJSApp:
    APP = os.path.join(TESTS_DIR, "js_app")

    def test_scan_returns_findings(self):
        result = _scan(self.APP)
        assert len(result["findings"]) > 0

    def test_scan_finds_eval(self):
        result = _scan(self.APP)
        found_eval = any(
            "eval" in f.get("code_snippet", "").lower() or
            "eval" in f.get("rule_id", "").lower()
            for f in result["findings"]
        )
        assert found_eval

    def test_scan_finds_command_injection(self):
        result = _scan(self.APP)
        found = any(
            "exec" in f.get("code_snippet", "").lower()
            for f in result["findings"]
        )
        assert found


class TestScanJavaApp:
    APP = os.path.join(TESTS_DIR, "java_app")

    def test_scan_returns_findings(self):
        result = _scan(self.APP)
        assert len(result["findings"]) > 0

    def test_scan_finds_sql_or_secrets(self):
        result = _scan(self.APP)
        snippets = " ".join(f.get("code_snippet", "") for f in result["findings"])
        assert "SELECT" in snippets or "AKIA" in snippets


class TestScanGoApp:
    APP = os.path.join(TESTS_DIR, "go_app")

    def test_scan_returns_findings(self):
        result = _scan(self.APP)
        assert len(result["findings"]) > 0


# ── Performance ──

class TestScanPerformance:
    def test_scan_under_5_seconds(self):
        """All 4 test apps should scan in under 5 seconds."""
        start = time.time()
        for app in ["python_app", "js_app", "java_app", "go_app"]:
            _scan(os.path.join(TESTS_DIR, app))
        elapsed = time.time() - start
        assert elapsed < 5.0, f"Scan took {elapsed:.2f}s, expected < 5s"


# ── Dry run mode ──

def test_dry_run_returns_stats():
    params = ScanParams(
        path=os.path.join(TESTS_DIR, "python_app"),
        rules_dir=RULES_DIR,
        dry_run=True,
    )
    result = scan(params)
    assert "stats" in result or "findings" in result


# ── Language filtering ──

def test_scan_language_filter():
    """Filtering by language should still produce results for that language."""
    result = _scan(
        os.path.join(TESTS_DIR, "python_app"),
        languages=["python"],
    )
    assert len(result.get("findings", [])) > 0


# ── Empty / nonexistent path ──

def test_scan_empty_directory(tmp_path):
    result = _scan(str(tmp_path))
    assert len(result.get("findings", [])) == 0


# ── Rules loading ──

def test_load_tools_dir():
    raw = load_tools_dir(RULES_DIR)
    assert len(raw) > 0


def test_normalize_tools_from_dir():
    raw = load_tools_dir(RULES_DIR)
    rules = normalize_tools(raw)
    assert len(rules) > 0

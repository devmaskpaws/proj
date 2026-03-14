"""Unit tests for engine helper functions and CallGraph.build."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

# Ensure project root is on sys.path
_ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(_ROOT))

# Mock optional heavy dependencies that may be absent in the test environment
for _missing in ("slugify", "python_slugify"):
    sys.modules.setdefault(_missing, MagicMock())

from sast_yaml_rules.core.engine import _compute_exploitability  # noqa: E402
from sast_yaml_rules.ai.explain import _get_context_lines  # noqa: E402
from sast_yaml_rules.core.dataflow.call_graph import CallGraph  # noqa: E402


# ---------------------------------------------------------------------------
# _compute_exploitability tests
# ---------------------------------------------------------------------------

class TestComputeExploitability:
    def test_critical_base_score(self):
        finding = {"severity": "CRITICAL"}
        assert _compute_exploitability(finding) == 0.95

    def test_high_with_high_risk_cwe(self):
        finding = {"severity": "HIGH", "cwe_id": "CWE-89"}
        # 0.75 + 0.10 = 0.85
        assert _compute_exploitability(finding) == 0.85

    def test_medium_with_network_attack_vector(self):
        finding = {"severity": "MEDIUM", "attack_vector": "network"}
        # 0.50 + 0.10 = 0.60
        assert _compute_exploitability(finding) == 0.60

    def test_high_taint_match(self):
        finding = {"severity": "HIGH", "match_type": "taint"}
        # 0.75 * 0.85 = 0.6375 → round to 0.64
        assert _compute_exploitability(finding) == round(0.75 * 0.85, 2)


# ---------------------------------------------------------------------------
# _get_context_lines tests
# ---------------------------------------------------------------------------

class TestGetContextLines:
    def test_marker_on_center_line(self):
        content = "\n".join(f"line {i}" for i in range(1, 11))
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as f:
            f.write(content)
            tmp_path = f.name
        try:
            result = _get_context_lines(tmp_path, center_line=3)
            assert ">>>" in result
            # The marker should appear on line 3
            for line in result.splitlines():
                if ">>>" in line:
                    assert "3" in line
                    break
        finally:
            os.unlink(tmp_path)

    def test_nonexistent_file_returns_empty(self):
        result = _get_context_lines("/nonexistent/path/file.py", center_line=1)
        assert result == ""


# ---------------------------------------------------------------------------
# CallGraph.build tests
# ---------------------------------------------------------------------------

class TestCallGraphBuild:
    def _make_ir(self, source: str):
        """Create a minimal IR object with a .lines attribute."""
        return SimpleNamespace(lines=source.splitlines())

    def test_python_function_registered(self):
        source = "def foo(x):\n    return x\n"
        ir = self._make_ir(source)
        cg = CallGraph()
        cg.build([("test.py", "python", ir)])
        assert "foo" in cg.functions
        assert cg.functions["foo"].file == "test.py"

    def test_python_call_edge_recorded(self):
        source = "def bar():\n    pass\nfoo(x)\n"
        ir = self._make_ir(source)
        cg = CallGraph()
        cg.build([("test.py", "python", ir)])
        callee_names = {e.callee_name for e in cg.calls}
        assert "foo" in callee_names

    def test_js_function_registered(self):
        source = "function bar(a, b) {\n  return a + b;\n}\n"
        ir = self._make_ir(source)
        cg = CallGraph()
        cg.build([("test.js", "javascript", ir)])
        assert "bar" in cg.functions
        assert cg.functions["bar"].params == ["a", "b"]

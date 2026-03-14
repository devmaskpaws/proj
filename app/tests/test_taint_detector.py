"""Comprehensive tests for taint_detector — single-file and cross-file analysis."""
import pytest
from types import SimpleNamespace
from sast_yaml_rules.core.detectors import taint_detector
from sast_yaml_rules.core.ir.schema import IR


# ── Single-file taint (Python) ──

def test_taint_python_input_to_eval():
    ir = IR(language="python", lines=[
        "user = input('name: ')",
        "result = eval(user)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1
    assert findings[0]["match_type"] == "taint"
    assert findings[0]["severity"] == "HIGH"


def test_taint_python_request_to_os_system():
    ir = IR(language="python", lines=[
        "cmd = request.args.get('cmd')",
        "import os",
        "os.system(cmd)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


def test_taint_python_request_to_execute():
    ir = IR(language="python", lines=[
        "user_id = request.form.get('id')",
        "query = f'SELECT * FROM users WHERE id = {user_id}'",
        "cursor.execute(query)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


def test_taint_python_no_source():
    ir = IR(language="python", lines=[
        "data = compute(42)",
        "result = eval(data)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) == 0


def test_taint_python_no_sink():
    ir = IR(language="python", lines=[
        "user = input('name: ')",
        "print(user)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) == 0


def test_taint_python_far_apart():
    """Source and sink more than 30 lines apart should not trigger."""
    lines = ["user = input('x')"]
    lines += ["# filler"] * 35
    lines += ["eval(user)"]
    ir = IR(language="python", lines=lines)
    findings = taint_detector.analyze(ir)
    assert len(findings) == 0


def test_taint_python_within_30_lines():
    """Source and sink within 30 lines should trigger."""
    lines = ["user = input('x')"]
    lines += ["# filler"] * 25
    lines += ["eval(user)"]
    ir = IR(language="python", lines=lines)
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


def test_taint_python_subprocess():
    ir = IR(language="python", lines=[
        "cmd = sys.argv[1]",
        "subprocess.run(cmd, shell=True)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


# ── Single-file taint (JavaScript) ──

def test_taint_js_req_to_eval():
    ir = IR(language="javascript", lines=[
        "const code = req.query.code",
        "eval(code)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1
    assert findings[0]["match_type"] == "taint"


def test_taint_js_req_body_to_innerhtml():
    ir = IR(language="javascript", lines=[
        "const html = req.body.content",
        "element.innerHTML = html",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


def test_taint_js_no_source():
    ir = IR(language="javascript", lines=[
        "const data = computeValue()",
        "element.innerHTML = data",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) == 0


def test_taint_js_document_write():
    ir = IR(language="javascript", lines=[
        "const name = req.body.name",
        "document.write(name)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


def test_taint_js_child_process():
    ir = IR(language="javascript", lines=[
        "const cmd = req.query.cmd",
        "child_process.exec(cmd)",
    ])
    findings = taint_detector.analyze(ir)
    assert len(findings) >= 1


# ── Unsupported language ──

def test_taint_unsupported_language():
    ir = IR(language="rust", lines=["let x = input()", "eval(x)"])
    findings = taint_detector.analyze(ir)
    assert len(findings) == 0


# ── Cross-file taint ──

def _make_func_def(name, file, start_line):
    return SimpleNamespace(name=name, file=file, start_line=start_line)


def _make_call_edge(callee_name, caller_file, caller_line):
    return SimpleNamespace(callee_name=callee_name, caller_file=caller_file, caller_line=caller_line)


def _make_call_graph(functions, calls):
    funcs = {f.name: f for f in functions}
    return SimpleNamespace(
        calls=calls,
        get_function_def=lambda name: funcs.get(name),
    )


def test_cross_file_taint_basic():
    """Source in file A calls function in file B that has a sink."""
    ir_a = IR(language="python", lines=[
        "user = input('x')",
        "process(user)",
    ])
    ir_b = IR(language="python", lines=[
        "def process(data):",
        "    eval(data)",
    ])

    func_def = _make_func_def("process", "b.py", 1)
    call_edge = _make_call_edge("process", "a.py", 2)
    cg = _make_call_graph([func_def], [call_edge])

    all_irs = [("a.py", "python", ir_a), ("b.py", "python", ir_b)]
    findings = taint_detector.analyze_cross_file(all_irs, cg)
    assert len(findings) >= 1
    assert findings[0]["match_type"] == "taint_cross_file"
    assert findings[0]["severity"] == "HIGH"
    assert "taint_path" in findings[0]


def test_cross_file_taint_no_source():
    """No taint source → no cross-file finding."""
    ir_a = IR(language="python", lines=[
        "data = compute(42)",
        "process(data)",
    ])
    ir_b = IR(language="python", lines=[
        "def process(data):",
        "    eval(data)",
    ])

    func_def = _make_func_def("process", "b.py", 1)
    call_edge = _make_call_edge("process", "a.py", 2)
    cg = _make_call_graph([func_def], [call_edge])

    all_irs = [("a.py", "python", ir_a), ("b.py", "python", ir_b)]
    findings = taint_detector.analyze_cross_file(all_irs, cg)
    assert len(findings) == 0


def test_cross_file_taint_same_file_skipped():
    """Intra-file call edges should be skipped (handled by single-file analysis)."""
    ir_a = IR(language="python", lines=[
        "user = input('x')",
        "process(user)",
        "def process(data):",
        "    eval(data)",
    ])

    func_def = _make_func_def("process", "a.py", 3)
    call_edge = _make_call_edge("process", "a.py", 2)
    cg = _make_call_graph([func_def], [call_edge])

    all_irs = [("a.py", "python", ir_a)]
    findings = taint_detector.analyze_cross_file(all_irs, cg)
    assert len(findings) == 0


def test_cross_file_taint_no_sink():
    """Callee has no sink → no finding."""
    ir_a = IR(language="python", lines=[
        "user = input('x')",
        "process(user)",
    ])
    ir_b = IR(language="python", lines=[
        "def process(data):",
        "    print(data)",
    ])

    func_def = _make_func_def("process", "b.py", 1)
    call_edge = _make_call_edge("process", "a.py", 2)
    cg = _make_call_graph([func_def], [call_edge])

    all_irs = [("a.py", "python", ir_a), ("b.py", "python", ir_b)]
    findings = taint_detector.analyze_cross_file(all_irs, cg)
    assert len(findings) == 0


def test_cross_file_taint_deduplication():
    """Same cross-file path should not produce duplicate findings."""
    ir_a = IR(language="python", lines=[
        "user = input('x')",
        "process(user)",
    ])
    ir_b = IR(language="python", lines=[
        "def process(data):",
        "    eval(data)",
    ])

    func_def = _make_func_def("process", "b.py", 1)
    # Two identical call edges
    call_edge1 = _make_call_edge("process", "a.py", 2)
    call_edge2 = _make_call_edge("process", "a.py", 2)
    cg = _make_call_graph([func_def], [call_edge1, call_edge2])

    all_irs = [("a.py", "python", ir_a), ("b.py", "python", ir_b)]
    findings = taint_detector.analyze_cross_file(all_irs, cg)
    assert len(findings) == 1  # deduplicated

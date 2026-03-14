from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CallSite:
	name: str
	lineno: int
	col_offset: int
	code: str


@dataclass
class Assignment:
	target: str
	value_repr: str
	lineno: int


@dataclass
class IR:
	language: str = "python"
	source: str = ""
	functions: List[str] = field(default_factory=list)
	calls: List[CallSite] = field(default_factory=list)
	assignments: List[Assignment] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	imports: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)


class _Visitor(ast.NodeVisitor):
	def __init__(self, src: str) -> None:
		self.src = src.splitlines()
		self.functions: List[str] = []
		self.calls: List[CallSite] = []
		self.assignments: List[Assignment] = []
		self.strings: List[str] = []
		self.imports: List[str] = []

	def visit_FunctionDef(self, node: ast.FunctionDef) -> Any:
		self.functions.append(node.name)
		self.generic_visit(node)

	def visit_Call(self, node: ast.Call) -> Any:
		name = _call_name(node)
		code = _line_snippet(self.src, node.lineno)
		self.calls.append(CallSite(name=name or "", lineno=node.lineno, col_offset=node.col_offset, code=code))
		self.generic_visit(node)

	def visit_Assign(self, node: ast.Assign) -> Any:
		target = _name_of(node.targets[0]) if node.targets else ""
		value_repr = _expr_repr(node.value)
		self.assignments.append(Assignment(target=target, value_repr=value_repr, lineno=node.lineno))
		self.generic_visit(node)

	def visit_Import(self, node: ast.Import) -> Any:
		for n in node.names:
			self.imports.append(n.name)

	def visit_ImportFrom(self, node: ast.ImportFrom) -> Any:
		mod = node.module or ""
		for n in node.names:
			self.imports.append(f"{mod}.{n.name}" if mod else n.name)

	def visit_Constant(self, node: ast.Constant) -> Any:
		if isinstance(node.value, str):
			self.strings.append(node.value)


_DEF_SOURCES = {"input", "request.args", "request.form", "sys.argv", "os.environ", "flask.request.args", "flask.request.form"}
_DEF_SINKS = {"eval", "exec", "subprocess.Popen", "subprocess.run", "os.system", "cursor.execute", "execute", "open", "write"}


def _line_snippet(lines: List[str], lineno: int) -> str:
	if 1 <= lineno <= len(lines):
		return lines[lineno - 1]
	return ""


def _expr_repr(node: ast.AST) -> str:
	try:
		return ast.unparse(node)  # py>=3.9
	except Exception:
		return node.__class__.__name__


def _name_of(node: ast.AST) -> str:
	if isinstance(node, ast.Name):
		return node.id
	if isinstance(node, ast.Attribute):
		return f"{_name_of(node.value)}.{node.attr}"
	return ""


def _call_name(node: ast.Call) -> Optional[str]:
	if isinstance(node.func, ast.Name):
		return node.func.id
	if isinstance(node.func, ast.Attribute):
		return _name_of(node.func)
	return None


def parse_file(path: str) -> IR:
	"""Parse a Python file into IR.

	IR includes functions, calls, assignments, strings, imports, and indicators for common sources/sinks.
	"""
	with open(path, "r", encoding="utf-8") as f:
		source = f.read()
	lines = source.splitlines()
	tree = ast.parse(source)
	visitor = _Visitor(source)
	visitor.visit(tree)

	indicators = {
		"has_eval": any(c.name == "eval" for c in visitor.calls),
		"uses_subprocess": any(c.name.startswith("subprocess.") for c in visitor.calls if c.name),
		"uses_os_system": any(c.name == "os.system" for c in visitor.calls),
		"has_sql_execute": any(c.name.endswith("execute") for c in visitor.calls if c.name),
		"reads_user_input": any(s in "\n".join(lines) for s in ["input(", "request.args", "request.form", "sys.argv", "os.environ"]),
	}

	return IR(
		language="python",
		source=source,
		functions=visitor.functions,
		calls=visitor.calls,
		assignments=visitor.assignments,
		strings=visitor.strings,
		imports=visitor.imports,
		lines=lines,
		indicators=indicators,
	)

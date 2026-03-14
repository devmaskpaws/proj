from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CallSite:
	"""Represents a function or method call site."""
	name: str
	lineno: int
	col_offset: int = 0
	code: str = ""


@dataclass
class Assignment:
	"""Represents an assignment."""
	target: str
	value_repr: str
	lineno: int


@dataclass
class IR:
	"""Intermediate Representation of parsed source code."""
	language: str
	source: str = ""
	functions: List[str] = field(default_factory=list)
	calls: List[CallSite] = field(default_factory=list)
	assignments: List[Assignment] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	imports: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)
	
	def to_dict(self) -> Dict[str, Any]:
		"""Convert IR to dictionary for serialization."""
		return {
			"language": self.language,
			"source": self.source,
			"functions": self.functions,
			"calls": [
				{
					"name": c.name,
					"lineno": c.lineno,
					"col_offset": c.col_offset,
					"code": c.code
				} for c in self.calls
			],
			"assignments": [
				{
					"target": a.target,
					"value_repr": a.value_repr,
					"lineno": a.lineno
				} for a in self.assignments
			],
			"strings": self.strings,
			"imports": self.imports,
			"lines": self.lines,
			"indicators": self.indicators
		}

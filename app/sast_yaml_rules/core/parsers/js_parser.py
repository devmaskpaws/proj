from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class CallSite:
	name: str
	lineno: int
	code: str


@dataclass
class IR:
	language: str = "javascript"
	source: str = ""
	calls: List[CallSite] = field(default_factory=list)
	strings: List[str] = field(default_factory=list)
	lines: List[str] = field(default_factory=list)
	indicators: Dict[str, bool] = field(default_factory=dict)


_DEF_SINKS = {"eval", "document.write", "innerHTML", "child_process.exec"}


def _node_esprima_available() -> bool:
	return shutil.which("node") is not None


def _parse_with_esprima(path: str) -> IR:
	with open(path, "r", encoding="utf-8") as f:
		source = f.read()
	lines = source.splitlines()
	ir = IR(language="javascript", source=source, lines=lines)

	script = (
		"const fs=require('fs'); const esprima=require('esprima'); "
		"const p=process.argv[2]; const src=fs.readFileSync(p,'utf8'); "
		"const ast=esprima.parseScript(src,{loc:true,comment:true}); "
		"function walk(n,cb){cb(n); for(const k in n){const v=n[k]; if(v&&typeof v==='object'){ if(Array.isArray(v)){v.forEach(x=>x&&walk(x,cb));} else walk(v,cb);} }}; "
		"const calls=[]; walk(ast,(n)=>{ if(n.type==='CallExpression'){ let name=''; if(n.callee.type==='Identifier'){ name=n.callee.name; } else if(n.callee.type==='MemberExpression'){ function full(m){ if(m.object.type==='Identifier') return m.object.name+'.'+(m.property.name||''); if(m.object.type==='MemberExpression') return full(m.object)+'.'+(m.property.name||''); return (m.property&&m.property.name)||''; } name=full(n.callee); } calls.push({name,lineno:n.loc.start.line}); } }); "
		"console.log(JSON.stringify({calls}));"
	)

	try:
		res = subprocess.run(["node", "-e", script, path], capture_output=True, check=True, text=True)
		obj = json.loads(res.stdout)
		for c in obj.get("calls", []):
			lineno = int(c.get("lineno", 1))
			code = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
			ir.calls.append(CallSite(name=str(c.get("name", "")), lineno=lineno, code=code))
	except Exception:
		# Fallback to regex
		return _parse_with_regex(path)

	ir.indicators = {
		"has_eval": any(c.name == "eval" for c in ir.calls),
		"uses_innerhtml": any("innerHTML" in c.name for c in ir.calls),
		"uses_document_write": any("document.write" in c.name for c in ir.calls),
	}
	return ir


def _parse_with_regex(path: str) -> IR:
	with open(path, "r", encoding="utf-8") as f:
		source = f.read()
	lines = source.splitlines()
	ir = IR(language="javascript", source=source, lines=lines)
	pattern = re.compile(r"(eval|document\.write|innerHTML|child_process\.exec)\s*\(")
	for idx, line in enumerate(lines, start=1):
		for m in re.finditer(r"eval\s*\(", line):
			ir.calls.append(CallSite(name="eval", lineno=idx, code=line))
		if "document.write(" in line:
			ir.calls.append(CallSite(name="document.write", lineno=idx, code=line))
		if "innerHTML" in line:
			ir.calls.append(CallSite(name="innerHTML", lineno=idx, code=line))
		if "child_process.exec(" in line:
			ir.calls.append(CallSite(name="child_process.exec", lineno=idx, code=line))
	ir.indicators = {
		"has_eval": any(c.name == "eval" for c in ir.calls),
		"uses_innerhtml": any("innerHTML" in c.name for c in ir.calls),
		"uses_document_write": any("document.write" in c.name for c in ir.calls),
	}
	return ir


def parse_file(path: str) -> IR:
	if _node_esprima_available() and os.environ.get("SAST_USE_ESPRIMA", "1") != "0":
		return _parse_with_esprima(path)
	return _parse_with_regex(path)

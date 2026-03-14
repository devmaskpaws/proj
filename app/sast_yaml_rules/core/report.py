from __future__ import annotations

import html
import os
from string import Template
from typing import Any, Dict, List, Set


def write_html(report: Dict[str, Any], output_html_path: str) -> None:
	"""Write a minimal HTML report with filters.

	Args:
		report: Report dict produced by engine.scan
		output_html_path: Path to write HTML
	"""
	findings: List[Dict[str, Any]] = report.get("findings", [])
	title = f"SAST Report - {html.escape(report.get('path', ''))}"
	rows: List[str] = []
	tool_names: Set[str] = set()
	rule_ids: Set[str] = set()
	for f in findings:
		tool_names.add(str(f.get("tool_name", "")))
		rule_ids.add(str(f.get("rule_id", "")))
		rows.append(
			"""
			<tr>
				<td>{file}</td>
				<td>{line}</td>
				<td class="tool">{tool}</td>
				<td class="rule">{rule}</td>
				<td class="lang">{lang}</td>
				<td class="type">{match_type}</td>
				<td class="sev sev-{severity}">{severity}</td>
				<td><pre class="code"><code>{code}</code></pre></td>
			</tr>
			""".format(
				file=html.escape(f.get("file", "")),
				line=html.escape(str(f.get("line", ""))),
				tool=html.escape(f.get("tool_name", "")),
				rule=html.escape(f.get("rule_id", "")),
				lang=html.escape(f.get("language", "")),
				match_type=html.escape(f.get("match_type", "")),
				severity=html.escape(f.get("severity", "")),
				code=html.escape(f.get("code_snippet", "")),
			)
		)

	def _opts(items: List[str]) -> str:
		return "\n".join(
			["<option value=\"\">All</option>"]
			+ [f"<option>{html.escape(i)}</option>" for i in sorted(set(items))]
		)

	rows_html = "\n".join(rows)

	html_doc = Template(
		"""
<!doctype html>
<html>
<head>
	<meta charset="utf-8" />
	<title>$title</title>
	<style>
		body { font-family: sans-serif; }
		table { border-collapse: collapse; width: 100%; font-size: 14px; }
		th, td { border: 1px solid #ddd; padding: 6px; vertical-align: top; }
		pre.code { margin: 0; white-space: pre-wrap; background: #f7f7f7; padding: 6px; border-radius: 4px; }
		.controls label { margin-right: 16px; }
		.sev-HIGH { color: #b00020; font-weight: bold; }
		.sev-MEDIUM { color: #b36b00; font-weight: bold; }
		.sev-LOW { color: #2e7d32; }
	</style>
    <script>
    function filter() {
        const lang = document.getElementById('f-lang').value;
        const sev = document.getElementById('f-sev').value;
        const tool = document.getElementById('f-tool').value;
        const rule = document.getElementById('f-rule').value;
        for (const tr of document.querySelectorAll('#tbody tr')) {
            const rowLang = tr.querySelector('td.lang').textContent;
            const rowSev = tr.querySelector('td.sev').textContent;
            const rowTool = tr.querySelector('td.tool').textContent;
            const rowRule = tr.querySelector('td.rule').textContent;
            const okLang = !lang || rowLang === lang;
            const okSev = !sev || rowSev === sev;
            const okTool = !tool || rowTool === tool;
            const okRule = !rule || rowRule === rule;
            tr.style.display = (okLang && okSev && okTool && okRule) ? '' : 'none';
        }
    }
    </script>
</head>
<body>
	<h1>$title</h1>
	<p>Findings: $findings</p>
    <div class="controls">
        <label>Language:
            <select id="f-lang" onchange="filter()">
                <option value="">All</option>
                <option>python</option>
                <option>javascript</option>
            </select>
        </label>
        <label>Severity:
            <select id="f-sev" onchange="filter()">
                <option value="">All</option>
                <option>HIGH</option>
                <option>MEDIUM</option>
                <option>LOW</option>
            </select>
        </label>
        <label>Tool:
            <select id="f-tool" onchange="filter()">
                $tool_opts
            </select>
        </label>
        <label>Rule ID:
            <select id="f-rule" onchange="filter()">
                $rule_opts
            </select>
        </label>
    </div>
	<table>
		<thead>
			<tr>
				<th>File</th>
				<th>Line</th>
				<th>Tool</th>
				<th>Rule</th>
				<th>Lang</th>
				<th>Type</th>
				<th>Severity</th>
				<th>Code</th>
			</tr>
		</thead>
		<tbody id="tbody">
			$rows
		</tbody>
	</table>
</body>
</html>
"""
	).substitute(
		title=title,
		findings=len(findings),
		tool_opts=_opts(list(tool_names)),
		rule_opts=_opts(list(rule_ids)),
		rows=rows_html,
	)

	os.makedirs(os.path.dirname(output_html_path), exist_ok=True)
	with open(output_html_path, "w", encoding="utf-8") as f:
		f.write(html_doc)

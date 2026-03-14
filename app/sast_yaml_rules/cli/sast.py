from __future__ import annotations

import argparse
import os

from sast_yaml_rules.core.engine import ScanParams, scan
from sast_yaml_rules.core.report import write_html


def main() -> None:
	parser = argparse.ArgumentParser(prog="sast", description="SAST YAML Rules Scanner")
	sub = parser.add_subparsers(dest="cmd")

	p_scan = sub.add_parser("scan", help="Run a scan")
	p_scan.add_argument("path", help="Path to project directory")
	p_scan.add_argument("--rules-dir", required=True, help="Directory with YAML tool files")
	p_scan.add_argument("--output", help="Path to JSON report output")
	p_scan.add_argument("--html", help="Path to HTML report output")
	p_scan.add_argument("--include-deprecated", action="store_true")
	p_scan.add_argument("--languages", nargs="*", choices=["python", "javascript"], help="Limit languages")
	p_scan.add_argument("--jobs", type=int, default=4)
	p_scan.add_argument("--dry-run", action="store_true")
	p_scan.add_argument("--ai", action="store_true")
	p_scan.add_argument("--ml", action="store_true")

	args = parser.parse_args()
	if args.cmd != "scan":
		parser.print_help()
		return

	params = ScanParams(
		path=args.path,
		rules_dir=args.rules_dir,
		output=args.output,
		include_deprecated=bool(args.include_deprecated),
		languages=args.languages,
		jobs=int(args.jobs),
		dry_run=bool(args.dry_run),
		ai=bool(args.ai),
		ml=bool(args.ml),
	)
	report = scan(params)
	if args.html:
		write_html(report, args.html)

	# Print a short summary to stdout
	if args.dry_run and 'stats' in report:
		print(f"Dry-run: files={report['stats']['files']} rules={report['stats']['rules']}")
	else:
		print(f"Scan completed. Findings: {len(report.get('findings', []))}")
	if args.output:
		print(f"JSON report: {os.path.abspath(args.output)}")
	if args.html:
		print(f"HTML report: {os.path.abspath(args.html)}")


if __name__ == "__main__":
	main()

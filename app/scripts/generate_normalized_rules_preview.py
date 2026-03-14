from __future__ import annotations

import argparse
import json

from sast_yaml_rules.core.yaml_loader import load_tools_dir
from sast_yaml_rules.core.normalizer import normalize_tools


def main() -> None:
	p = argparse.ArgumentParser(description="Generate normalized rules preview")
	p.add_argument("tools_dir", help="Directory with YAML tool files")
	args = p.parse_args()

	tools = load_tools_dir(args.tools_dir)
	rules = normalize_tools(tools)
	print(json.dumps(rules, ensure_ascii=False, indent=2))


if __name__ == "__main__":
	main()

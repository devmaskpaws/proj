"""YAML tools loader.

Reads a directory of YAML files and parses tool descriptors.

Functions:
    load_tools_dir(path: str) -> list[dict]

Logs in JSON to stdout.
"""
from __future__ import annotations

import json
import logging
import os
from glob import glob
from typing import Any, Dict, List

import yaml

logger = logging.getLogger("sast_yaml_rules.yaml_loader")
if not logger.handlers:
	_handler = logging.StreamHandler()
	_formatter = logging.Formatter("%(message)s")
	_handler.setFormatter(_formatter)
	logger.addHandler(_handler)
logger.setLevel(logging.INFO)


def _json_log(event: str, **kwargs: Any) -> None:
	payload = {"event": event, **kwargs}
	logger.info(json.dumps(payload, ensure_ascii=False))


def _read_yaml_file(file_path: str) -> List[Dict[str, Any]]:
	"""Read a YAML file and return a list of documents as dicts.

	Args:
		file_path: Path to the YAML file.

	Returns:
		List of dicts, one per document.
	"""
	docs: List[Dict[str, Any]] = []
	try:
		with open(file_path, "r", encoding="utf-8") as f:
			raw = f.read()
		if "\x08" in raw:
			raw = raw.replace("\x08", "\\\\b")
		for doc in yaml.safe_load_all(raw):
				if doc is None:
					continue
				if not isinstance(doc, dict):
					_json_log("yaml_invalid_doc_type", file=file_path, type=str(type(doc)))
					continue
				doc["_source_file"] = file_path
				docs.append(doc)
	except yaml.YAMLError as e:
		_json_log("yaml_parse_error", file=file_path, error=str(e))
	except OSError as e:
		_json_log("file_read_error", file=file_path, error=str(e))
	return docs


def load_tools_dir(path: str) -> List[Dict[str, Any]]:
	"""Load tool descriptors from a directory of YAML files.

	Validates presence of required fields: `name` and `description`.

	Args:
		path: Directory containing .yml/.yaml files.

	Returns:
		List of valid tool dicts with `_source_file` field added.
	"""
	pattern_yaml = os.path.join(path, "**", "*.yaml")
	pattern_yml = os.path.join(path, "**", "*.yml")
	files = sorted(set(glob(pattern_yaml, recursive=True)) | set(glob(pattern_yml, recursive=True)))
	valid_docs: List[Dict[str, Any]] = []
	skipped_invalid = 0
	for fp in files:
		for doc in _read_yaml_file(fp):
			name_present = isinstance(doc.get("name"), str) and doc.get("name").strip() != ""
			desc_present = isinstance(doc.get("description"), str) and doc.get("description").strip() != ""
			if not (name_present and desc_present):
				_json_log("yaml_missing_required_fields", file=fp, has_name=name_present, has_description=desc_present)
				skipped_invalid += 1
				continue
			valid_docs.append(doc)
	_json_log("yaml_loader_summary", loaded=len(valid_docs), skipped=skipped_invalid, files=len(files))
	return valid_docs

from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Tuple


_DEFAULT_DB = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "rules.db")
_DEFAULT_JSON = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "normalized_rules.json")


def init_db(db_path: str = _DEFAULT_DB) -> str:
	"""Initialize database and return the actual path used (may differ from input if fallback is used)."""
	# Ensure the directory exists and handle permission errors
	db_dir = os.path.dirname(db_path)
	con = None
	actual_path = db_path
	
	# Try to create directory and connect
	try:
		if db_dir:  # Only create directory if path has a directory component
			os.makedirs(db_dir, exist_ok=True)
		elif not db_dir or db_dir == ".":
			# If db_path is just a filename, use current directory
			actual_path = os.path.join(os.getcwd(), os.path.basename(db_path))
			db_dir = os.path.dirname(actual_path)
			if db_dir:
				os.makedirs(db_dir, exist_ok=True)
		con = sqlite3.connect(actual_path)
	except (OSError, PermissionError, sqlite3.OperationalError):
		# If directory creation or connection fails, try using a fallback location
		import tempfile
		fallback_dir = tempfile.gettempdir()
		actual_path = os.path.join(fallback_dir, "rules.db")
		os.makedirs(fallback_dir, exist_ok=True)
		con = sqlite3.connect(actual_path)
	
	if con is None:
		raise RuntimeError(f"Failed to initialize database at {db_path}")
	con.execute("PRAGMA journal_mode=WAL;")
	con.execute(
		"""
		CREATE TABLE IF NOT EXISTS rules (
			id TEXT PRIMARY KEY,
			json TEXT NOT NULL
		);
		"""
	)
	con.execute(
		"""
		CREATE TABLE IF NOT EXISTS rules_index (
			rule_id TEXT NOT NULL,
			language TEXT,
			rule_type TEXT,
			deprecated INTEGER,
			FOREIGN KEY(rule_id) REFERENCES rules(id)
		);
		"""
	)
	con.execute("CREATE INDEX IF NOT EXISTS idx_rules_index_lang ON rules_index(language);")
	con.execute("CREATE INDEX IF NOT EXISTS idx_rules_index_type ON rules_index(rule_type);")
	con.execute("CREATE INDEX IF NOT EXISTS idx_rules_index_depr ON rules_index(deprecated);")
	con.commit()
	con.close()
	return actual_path


def save_rules(rules: List[Dict[str, Any]], db_path: str = _DEFAULT_DB, json_path: str = _DEFAULT_JSON) -> None:
	"""Persist rules to SQLite and JSON file."""
	# Initialize DB and get the actual path used (may be different if fallback was used)
	actual_db_path = init_db(db_path)
	os.makedirs(os.path.dirname(json_path), exist_ok=True)
	with open(json_path, "w", encoding="utf-8") as f:
		json.dump(rules, f, ensure_ascii=False, indent=2)

	con = sqlite3.connect(actual_db_path)
	cur = con.cursor()
	cur.execute("DELETE FROM rules_index;")
	cur.execute("DELETE FROM rules;")
	for r in rules:
		rid = str(r.get("id"))
		cur.execute("INSERT OR REPLACE INTO rules(id, json) VALUES(?, ?);", (rid, json.dumps(r, ensure_ascii=False)))
		langs = r.get("languages") or []
		if not isinstance(langs, list):
			langs = [str(langs)]
		for lang in langs or [None]:
			cur.execute(
				"INSERT INTO rules_index(rule_id, language, rule_type, deprecated) VALUES(?, ?, ?, ?);",
				(rid, lang, r.get("rule_type"), 1 if r.get("deprecated") else 0),
			)
	con.commit()
	con.close()


def get_rule(rule_id: str, db_path: str = _DEFAULT_DB) -> Optional[Dict[str, Any]]:
	con = sqlite3.connect(db_path)
	cur = con.cursor()
	row = cur.execute("SELECT json FROM rules WHERE id=?;", (rule_id,)).fetchone()
	con.close()
	if not row:
		return None
	return json.loads(row[0])


def get_rules_by_language(language: str, db_path: str = _DEFAULT_DB, include_deprecated: bool = True) -> List[Dict[str, Any]]:
	con = sqlite3.connect(db_path)
	cur = con.cursor()
	dep = None if include_deprecated else 0
	if dep is None:
		rows = cur.execute(
			"SELECT r.json FROM rules r JOIN rules_index i ON r.id=i.rule_id WHERE i.language=?;",
			(language,),
		).fetchall()
	else:
		rows = cur.execute(
			"SELECT r.json FROM rules r JOIN rules_index i ON r.id=i.rule_id WHERE i.language=? AND i.deprecated=?;",
			(language, dep),
		).fetchall()
	con.close()
	return [json.loads(r[0]) for r in rows]


def list_rules(db_path: str = _DEFAULT_DB, languages: Optional[List[str]] = None, rule_type: Optional[str] = None, include_deprecated: bool = True) -> List[Dict[str, Any]]:
	con = sqlite3.connect(db_path)
	cur = con.cursor()
	params: List[Any] = []
	where = []
	if languages:
		where.append("i.language IN (" + ",".join(["?"] * len(languages)) + ")")
		params.extend(languages)
	if rule_type:
		where.append("i.rule_type = ?")
		params.append(rule_type)
	if not include_deprecated:
		where.append("i.deprecated = 0")
	q = "SELECT DISTINCT r.json FROM rules r JOIN rules_index i ON r.id=i.rule_id"
	if where:
		q += " WHERE " + " AND ".join(where)
	rows = cur.execute(q, tuple(params)).fetchall()
	con.close()
	return [json.loads(r[0]) for r in rows]

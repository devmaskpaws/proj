from pathlib import Path

from sast_yaml_rules.core.engine import ScanParams, scan


def test_engine_dry_run(tmp_path: Path):
	params = ScanParams(
		path=str(tmp_path),
		rules_dir=str(tmp_path),  # empty dir produces 0 rules safely
		dry_run=True,
		languages=["python", "javascript"],
	)
	report = scan(params)
	assert "stats" in report
	assert isinstance(report["stats"].get("files"), int)
	assert isinstance(report["stats"].get("rules"), int)

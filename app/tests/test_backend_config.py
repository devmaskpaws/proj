from pathlib import Path

from sast_yaml_rules.web.backend.config import resolve_allowed_origins, resolve_rules_dir


def test_resolve_rules_dir_prefers_repo_tools(tmp_path: Path):
    backend_file = tmp_path / "app" / "sast_yaml_rules" / "web" / "backend" / "main.py"
    backend_file.parent.mkdir(parents=True, exist_ok=True)
    backend_file.write_text("", encoding="utf-8")

    tools_dir = tmp_path / "app" / "tools"
    tools_dir.mkdir(parents=True, exist_ok=True)

    assert resolve_rules_dir(base_file=backend_file) == str(tools_dir)


def test_resolve_rules_dir_honors_env_override(tmp_path: Path):
    custom_rules = tmp_path / "custom-rules"
    custom_rules.mkdir()

    assert resolve_rules_dir(str(custom_rules), base_file=tmp_path / "dummy.py") == str(custom_rules)


def test_resolve_allowed_origins_normalizes_commas():
    assert resolve_allowed_origins(" https://a.test , https://b.test ,, ") == [
        "https://a.test",
        "https://b.test",
    ]

from pathlib import Path

from sast_yaml_rules.core.dependency_scanner import DependencyScanner, DependencyVulnerability


def test_detect_package_managers_recursively(tmp_path: Path):
    nested_js = tmp_path / "services" / "frontend"
    nested_js.mkdir(parents=True)
    (nested_js / "package.json").write_text('{"dependencies":{"lodash":"4.17.20"}}', encoding="utf-8")

    nested_py = tmp_path / "services" / "api"
    nested_py.mkdir(parents=True)
    (nested_py / "requirements.txt").write_text("flask==2.0.0\n", encoding="utf-8")

    ignored = tmp_path / "node_modules" / "dep"
    ignored.mkdir(parents=True)
    (ignored / "package.json").write_text('{"dependencies":{"ignore-me":"1.0.0"}}', encoding="utf-8")

    scanner = DependencyScanner()

    assert set(scanner._detect_package_managers(str(tmp_path))) == {"npm", "pip"}


def test_scan_npm_manual_reads_nested_manifests(tmp_path: Path, monkeypatch):
    nested_js = tmp_path / "services" / "frontend"
    nested_js.mkdir(parents=True)
    (nested_js / "package.json").write_text(
        '{"dependencies":{"lodash":"4.17.20"},"devDependencies":{"vite":"5.0.0"}}',
        encoding="utf-8",
    )

    ignored = tmp_path / "node_modules" / "dep"
    ignored.mkdir(parents=True)
    (ignored / "package.json").write_text('{"dependencies":{"ignore-me":"1.0.0"}}', encoding="utf-8")

    calls = []

    def fake_check(package_name: str, version: str):
        calls.append((package_name, version))
        return [
            DependencyVulnerability(
                package_name=package_name,
                version=version,
                vulnerability_id=f"OSV-{package_name}",
                severity="HIGH",
                description="test",
                package_manager="npm",
            )
        ]

    scanner = DependencyScanner()
    monkeypatch.setattr(scanner, "_check_npm_vulnerability", fake_check)

    vulnerabilities = scanner._scan_npm_manual(str(tmp_path))

    assert {item.package_name for item in vulnerabilities} == {"lodash", "vite"}
    assert all(item.file_path and item.file_path.endswith("package.json") for item in vulnerabilities)
    assert ("ignore-me", "1.0.0") not in calls


def test_dependency_vulnerability_references_are_not_shared():
    first = DependencyVulnerability(
        package_name="a",
        version="1.0.0",
        vulnerability_id="OSV-1",
        severity="LOW",
        description="one",
    )
    second = DependencyVulnerability(
        package_name="b",
        version="1.0.0",
        vulnerability_id="OSV-2",
        severity="LOW",
        description="two",
    )

    first.references.append("https://example.com")

    assert second.references == []

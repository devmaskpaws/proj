# Functional test fixtures

This folder contains multi-language sample projects with intentional vulnerabilities.
Use it to run end-to-end functional checks of the SAST scanner.

## Scenarios (what to validate)
1) Scan start + progress updates (UI/API).
2) Findings appear in Results with file/line/snippet.
3) Compare shows new/fixed findings after you edit a file.
4) Export produces JSON/CSV/PDF files.
5) Custom rules + whitelist/blacklist affect findings.
6) Dependency scan picks up package files.

## Contents
- python_app: Python routes/services/utils with taint, SQLi, path traversal, hardcoded secrets, XXE.
- js_app: Express-style API with open redirect, cmd injection, weak crypto, SQLi, PII/PHI logs.
- java_app: Java handlers with SQLi and hardcoded secrets.
- go_app: Go handlers with SQLi and hardcoded secrets.
- iac: Docker/K8s/Terraform configs (for generic scanning).
- deps: package manifests for dependency scan.
- rules: minimal YAML rules pack for custom rule testing.

## Suggested scan target
- Run the scanner on `tests/` to get a mixed-language report.
- Use `tests/rules` as rules directory for a minimal custom rules pack.

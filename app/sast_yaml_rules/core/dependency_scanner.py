"""
Dependency vulnerability scanner for various package managers.
Supports npm, pip, composer, maven, gradle, go modules, etc.
Also scans configuration files (Dockerfile, Kubernetes, Terraform) using AI.
"""

import json
import logging
import os
import re
import sqlite3
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple, Iterable
from dataclasses import dataclass, field

import requests
from sast_yaml_rules.time_utils import utc_now, utc_now_naive_iso

logger = logging.getLogger(__name__)

# Default CVE-cache path (can be overridden via SAST_VULN_CACHE_PATH env var)
_DEFAULT_VULN_CACHE_PATH = os.environ.get("SAST_VULN_CACHE_PATH", "data/vuln_cache.db")
_VULN_CACHE_TTL_HOURS = int(os.environ.get("SAST_VULN_CACHE_TTL_HOURS", "24"))
_IGNORE_DIRS = {"node_modules", ".venv", "venv", ".git", "dist", "build", "vendor", "__pycache__"}
_PACKAGE_MANAGER_FILES = {
    "npm": ["package.json", "package-lock.json", "yarn.lock"],
    "pip": ["requirements.txt", "requirements-dev.txt", "requirements-prod.txt", "Pipfile", "pyproject.toml", "setup.py"],
    "composer": ["composer.json", "composer.lock"],
    "maven": ["pom.xml"],
    "gradle": ["build.gradle", "build.gradle.kts"],
    "go": ["go.mod", "go.sum"],
    "nuget": ["packages.config", "*.csproj", "*.sln"],
    "cargo": ["Cargo.toml", "Cargo.lock"],
}


class _VulnCache:
    """SQLite-backed TTL cache for CVE/OSV API responses.

    Avoids repeat network calls for the same (package, version, ecosystem) on
    every scan.  Entries expire after ``ttl_hours`` (default 24 h).
    """

    def __init__(self, cache_path: str = _DEFAULT_VULN_CACHE_PATH,
                 ttl_hours: int = _VULN_CACHE_TTL_HOURS) -> None:
        self.cache_path = cache_path
        self.ttl = timedelta(hours=ttl_hours)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(self.cache_path) or ".", exist_ok=True)
        return sqlite3.connect(self.cache_path, timeout=10.0, check_same_thread=False)

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vuln_cache (
                    cache_key TEXT PRIMARY KEY,
                    response_data TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.commit()
        finally:
            conn.close()

    def get(self, cache_key: str) -> Optional[Any]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT response_data, created_at FROM vuln_cache WHERE cache_key = ?",
                (cache_key,)
            ).fetchone()
            if row:
                cached_at = datetime.fromisoformat(row[1])
                if utc_now().replace(tzinfo=None) - cached_at < self.ttl:
                    return json.loads(row[0])
                # Expired — remove it
                conn.execute("DELETE FROM vuln_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
            return None
        except Exception as exc:
            logger.warning("VulnCache get error: %s", exc)
            return None
        finally:
            conn.close()

    def set(self, cache_key: str, data: Any) -> None:
        conn = self._connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO vuln_cache (cache_key, response_data, created_at) VALUES (?, ?, ?)",
                (cache_key, json.dumps(data), utc_now_naive_iso()),
            )
            conn.commit()
        except Exception as exc:
            logger.warning("VulnCache set error: %s", exc)
        finally:
            conn.close()

    def cleanup(self) -> int:
        """Remove all expired entries. Returns number of deleted rows."""
        threshold = (utc_now().replace(tzinfo=None) - self.ttl).isoformat()
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM vuln_cache WHERE created_at <= ?", (threshold,))
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()


# Module-level shared cache instance
_vuln_cache = _VulnCache()


@dataclass
class DependencyVulnerability:
    """Represents a vulnerability in a dependency."""
    package_name: str
    version: str
    vulnerability_id: str
    severity: str
    description: str
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    affected_versions: Optional[str] = None
    fixed_version: Optional[str] = None
    references: List[str] = field(default_factory=list)
    package_manager: str = "unknown"
    file_path: Optional[str] = None
    line: Optional[int] = None
    code_snippet: Optional[str] = None
    recommendation: Optional[str] = None
    attack_vector: Optional[str] = None
    impact: Optional[str] = None
    compliance_issue: Optional[str] = None
    manifest_issue: bool = False


class DependencyScanner:
    """Main class for scanning dependencies for vulnerabilities."""
    
    def __init__(self):
        self.vulnerability_dbs = {
            "npm": "https://registry.npmjs.org/-/npm/v1/security/advisories",
            "pip": "https://pypi.org/pypi/{}/json",  # PyPI doesn't have direct vuln API
            "composer": "https://packagist.org/packages/{}.json",
            "maven": "https://search.maven.org/solrsearch/select",
            "gradle": "https://search.maven.org/solrsearch/select",  # Same as Maven
            "go": "https://pkg.go.dev/{}/@v/{}",
            "nuget": "https://api.nuget.org/v3-flatcontainer/{}/index.json",
            "cargo": "https://crates.io/api/v1/crates/{}"
        }
        
        # Known vulnerability databases
        self.vuln_dbs = {
            "cve": "https://cve.mitre.org/cgi-bin/cvekey.cgi?keyword={}",
            "nvd": "https://nvd.nist.gov/vuln/detail/{}",
            "osv": "https://osv.dev/vulnerability/{}"
        }

    def scan_directory(self, directory: str, ai_client: Optional[Any] = None) -> List[DependencyVulnerability]:
        """Scan a directory for dependency vulnerabilities and configuration file issues.

        Package-manager scans run in parallel using a thread pool.
        AI-based scans (config files, manifest analysis) run sequentially afterwards
        to avoid overwhelming rate-limited LLM APIs.
        """
        vulnerabilities: List[DependencyVulnerability] = []

        # Detect package managers and scan them in parallel
        package_managers = self._detect_package_managers(directory)
        if package_managers:
            max_workers = min(len(package_managers), 4)
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {
                    executor.submit(self._scan_package_manager, directory, pm): pm
                    for pm in package_managers
                }
                for fut in as_completed(futures):
                    pm = futures[fut]
                    try:
                        pm_vulns = fut.result()
                        vulnerabilities.extend(pm_vulns)
                        logger.debug("Scanned %s: %d vulnerabilities found", pm, len(pm_vulns))
                    except Exception as exc:
                        logger.warning("Error scanning %s dependencies: %s", pm, exc)

        # AI-based scans — sequential to avoid rate-limit issues
        config_ai_enabled = os.environ.get("SAST_AI_CONFIG_SCAN_ENABLED", "true").strip().lower() not in {"0", "false", "no"}
        if ai_client and ai_client.available() and config_ai_enabled:
            try:
                config_vulns = self._scan_config_files(directory, ai_client)
                vulnerabilities.extend(config_vulns)
            except Exception as exc:
                logger.warning("Error scanning configuration files: %s", exc)

        dep_ai_enabled = os.environ.get("SAST_AI_DEP_SCAN_ENABLED", "true").strip().lower() not in {"0", "false", "no"}
        if ai_client and ai_client.available() and dep_ai_enabled:
            try:
                dep_manifest_vulns = self._scan_dependency_manifests(directory, ai_client)
                vulnerabilities.extend(dep_manifest_vulns)
            except Exception as exc:
                logger.warning("Error scanning dependency manifests: %s", exc)

        return self._deduplicate_vulnerabilities(vulnerabilities)

    def _detect_package_managers(self, directory: str) -> List[str]:
        """Detect which package managers are used in the directory."""
        package_managers = []
        for pm, patterns in _PACKAGE_MANAGER_FILES.items():
            if self._find_manifest_files(directory, patterns):
                package_managers.append(pm)
        return sorted(set(package_managers))

    def _find_manifest_files(self, directory: str, patterns: Iterable[str]) -> List[str]:
        """Find manifest files recursively while skipping generated/vendor directories."""
        import glob

        def _should_skip(path: str) -> bool:
            parts = set(Path(path).parts)
            return bool(parts & _IGNORE_DIRS)

        matches: List[str] = []
        for pattern in patterns:
            search_pattern = os.path.join(directory, "**", pattern)
            for match in glob.glob(search_pattern, recursive=True):
                if not os.path.isfile(match) or _should_skip(match):
                    continue
                matches.append(os.path.abspath(match))

        return sorted(set(matches))

    def _deduplicate_vulnerabilities(
        self, vulnerabilities: List[DependencyVulnerability]
    ) -> List[DependencyVulnerability]:
        """Collapse duplicate findings produced by multiple scanners or manifests."""
        unique: Dict[Tuple[str, str, str, str, str, Optional[int]], DependencyVulnerability] = {}
        for vulnerability in vulnerabilities:
            key = (
                vulnerability.package_manager,
                vulnerability.package_name,
                vulnerability.version,
                vulnerability.vulnerability_id,
                vulnerability.file_path or "",
                vulnerability.line,
            )
            unique.setdefault(key, vulnerability)
        return list(unique.values())

    def _detect_dependency_manifests(self, directory: str) -> List[Tuple[str, str]]:
        """Detect dependency manifest files to scan with AI."""
        manifest_files = []
        manifests = {
            "npm": ["package.json"],
            "pip": ["requirements.txt", "Pipfile", "pyproject.toml"],
            "composer": ["composer.json"],
            "maven": ["pom.xml"],
            "gradle": ["build.gradle", "build.gradle.kts"],
            "go": ["go.mod"],
            "nuget": ["packages.config", "*.csproj"],
            "cargo": ["Cargo.toml"],
        }

        for manifest_type, patterns in manifests.items():
            for match in self._find_manifest_files(directory, patterns):
                manifest_files.append((match, manifest_type))
        # De-duplicate
        seen = set()
        unique = []
        for path, mtype in manifest_files:
            key = (path, mtype)
            if key in seen:
                continue
            seen.add(key)
            unique.append((path, mtype))
        return unique

    def _scan_package_manager(self, directory: str, package_manager: str) -> List[DependencyVulnerability]:
        """Scan dependencies for a specific package manager."""
        if package_manager == "npm":
            return self._scan_npm(directory)
        elif package_manager == "pip":
            return self._scan_pip(directory)
        elif package_manager == "composer":
            return self._scan_composer(directory)
        elif package_manager == "maven":
            return self._scan_maven(directory)
        elif package_manager == "gradle":
            return self._scan_gradle(directory)
        elif package_manager == "go":
            return self._scan_go(directory)
        elif package_manager == "nuget":
            return self._scan_nuget(directory)
        elif package_manager == "cargo":
            return self._scan_cargo(directory)
        else:
            return []

    def _scan_npm(self, directory: str) -> List[DependencyVulnerability]:
        """Scan npm dependencies for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Try to use npm audit if available
            result = subprocess.run(
                ["npm", "audit", "--json"],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0:
                audit_data = json.loads(result.stdout)
                vulnerabilities.extend(self._parse_npm_audit(audit_data))
            else:
                # Fallback to manual package.json parsing
                vulnerabilities.extend(self._scan_npm_manual(directory))
                
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # Fallback to manual scanning
            vulnerabilities.extend(self._scan_npm_manual(directory))
        
        return vulnerabilities

    def _parse_npm_audit(self, audit_data: Dict[str, Any]) -> List[DependencyVulnerability]:
        """Parse npm audit output."""
        vulnerabilities = []
        
        for vuln_id, vuln_data in audit_data.get("vulnerabilities", {}).items():
            for finding in vuln_data.get("via", []):
                if isinstance(finding, dict) and "title" in finding:
                    vuln = DependencyVulnerability(
                        package_name=vuln_id,
                        version=vuln_data.get("range", "unknown"),
                        vulnerability_id=finding.get("id", vuln_id),
                        severity=self._normalize_severity(finding.get("severity", "medium")),
                        description=finding.get("title", ""),
                        cve_id=finding.get("cwe", ""),
                        affected_versions=vuln_data.get("range", ""),
                        fixed_version=vuln_data.get("fixAvailable", {}).get("version", ""),
                        references=finding.get("url", "").split(",") if finding.get("url") else [],
                        package_manager="npm"
                    )
                    vulnerabilities.append(vuln)
        
        return vulnerabilities

    def _scan_npm_manual(self, directory: str) -> List[DependencyVulnerability]:
        """Manually scan npm dependencies by parsing package.json."""
        vulnerabilities = []
        package_json_paths = self._find_manifest_files(directory, ["package.json"])
        if not package_json_paths:
            return vulnerabilities

        for package_json_path in package_json_paths:
            try:
                with open(package_json_path, "r", encoding="utf-8") as f:
                    package_data = json.load(f)

                all_deps: Dict[str, str] = {}
                all_deps.update(package_data.get("dependencies", {}))
                all_deps.update(package_data.get("devDependencies", {}))
                all_deps.update(package_data.get("peerDependencies", {}))

                for package_name, version in all_deps.items():
                    vulns = self._check_npm_vulnerability(package_name, version)
                    for vuln in vulns:
                        vuln.file_path = package_json_path
                    vulnerabilities.extend(vulns)

            except (json.JSONDecodeError, IOError) as exc:
                logger.warning("Error parsing package.json %s: %s", package_json_path, exc)
        
        return vulnerabilities

    def _check_npm_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific npm package for vulnerabilities (with CVE cache)."""
        vulnerabilities: List[DependencyVulnerability] = []
        cache_key = f"osv:npm:{package_name}:{version}"

        try:
            # Try cache first
            cached = _vuln_cache.get(cache_key)
            if cached is not None:
                data = cached
            else:
                response = requests.post(
                    "https://api.osv.dev/v1/query",
                    json={"package": {"name": package_name, "ecosystem": "npm"}, "version": version},
                    timeout=10,
                )
                if response.status_code != 200:
                    return vulnerabilities
                data = response.json()
                _vuln_cache.set(cache_key, data)

            for vuln in data.get("vulns", []):
                vuln_obj = DependencyVulnerability(
                    package_name=package_name,
                    version=version,
                    vulnerability_id=vuln.get("id", ""),
                    severity=self._normalize_severity(
                        vuln.get("severity", [{}])[0].get("score", "medium") if vuln.get("severity") else "medium"
                    ),
                    description=vuln.get("summary", ""),
                    cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                    affected_versions=str(vuln.get("affected", [])),
                    references=vuln.get("references", []),
                    package_manager="npm",
                )
                vulnerabilities.append(vuln_obj)

        except requests.RequestException as exc:
            logger.warning("Error checking npm vulnerability for %s: %s", package_name, exc)

        return vulnerabilities

    def _scan_pip(self, directory: str) -> List[DependencyVulnerability]:
        """Scan pip dependencies for vulnerabilities."""
        vulnerabilities = []
        
        # Try to use safety if available
        try:
            result = subprocess.run(
                ["safety", "check", "--json"],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0:
                safety_data = json.loads(result.stdout)
                vulnerabilities.extend(self._parse_safety_output(safety_data))
            else:
                # Fallback to manual requirements.txt parsing
                vulnerabilities.extend(self._scan_pip_manual(directory))
                
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # Fallback to manual scanning
            vulnerabilities.extend(self._scan_pip_manual(directory))
        
        return vulnerabilities

    def _parse_safety_output(self, safety_data: List[Dict[str, Any]]) -> List[DependencyVulnerability]:
        """Parse safety tool output."""
        vulnerabilities = []
        
        for vuln in safety_data:
            vuln_obj = DependencyVulnerability(
                package_name=vuln.get("package_name", ""),
                version=vuln.get("installed_version", ""),
                vulnerability_id=vuln.get("vulnerability_id", ""),
                severity=self._normalize_severity(vuln.get("severity", "medium")),
                description=vuln.get("advisory", ""),
                cve_id=vuln.get("cve", ""),
                affected_versions=vuln.get("specs", ""),
                fixed_version=vuln.get("fixed_version", ""),
                references=vuln.get("more_info_url", "").split(",") if vuln.get("more_info_url") else [],
                package_manager="pip"
            )
            vulnerabilities.append(vuln_obj)
        
        return vulnerabilities

    def _scan_pip_manual(self, directory: str) -> List[DependencyVulnerability]:
        """Manually scan pip dependencies."""
        vulnerabilities = []
        req_paths = self._find_manifest_files(
            directory,
            ["requirements.txt", "requirements-dev.txt", "requirements-prod.txt"],
        )

        for req_path in req_paths:
            try:
                with open(req_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            package_name, version = self._parse_pip_requirement(line)
                            if package_name:
                                vulns = self._check_pip_vulnerability(package_name, version)
                                for vuln in vulns:
                                    vuln.file_path = req_path
                                vulnerabilities.extend(vulns)
            except IOError as exc:
                logger.warning("Error reading %s: %s", req_path, exc)
        
        return vulnerabilities

    def _parse_pip_requirement(self, line: str) -> Tuple[str, str]:
        """Parse a pip requirement line."""
        # Remove comments
        line = line.split('#')[0].strip()
        
        # Handle different requirement formats
        if '==' in line:
            package_name, version = line.split('==', 1)
        elif '>=' in line:
            package_name, version = line.split('>=', 1)
        elif '<=' in line:
            package_name, version = line.split('<=', 1)
        elif '>' in line:
            package_name, version = line.split('>', 1)
        elif '<' in line:
            package_name, version = line.split('<', 1)
        elif '~=' in line:
            package_name, version = line.split('~=', 1)
        else:
            package_name = line
            version = "latest"
        
        return package_name.strip(), version.strip()

    def _check_pip_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific pip package for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Use OSV database for Python packages
            response = requests.post(
                "https://api.osv.dev/v1/query",
                json={
                    "package": {
                        "name": package_name,
                        "ecosystem": "PyPI"
                    },
                    "version": version
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=package_name,
                        version=version,
                        vulnerability_id=vuln.get("id", ""),
                        severity=self._normalize_severity(vuln.get("severity", [{}])[0].get("score", "medium")),
                        description=vuln.get("summary", ""),
                        cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                        affected_versions=str(vuln.get("affected", [])),
                        references=vuln.get("references", []),
                        package_manager="pip"
                    )
                    vulnerabilities.append(vuln_obj)
                    
        except requests.RequestException as e:
            logger.warning("Error checking pip vulnerability for %s: %s", package_name, e)
        
        return vulnerabilities

    def _scan_composer(self, directory: str) -> List[DependencyVulnerability]:
        """Scan Composer dependencies for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Try to use security-advisories if available
            result = subprocess.run(
                ["composer", "audit", "--format=json"],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0:
                audit_data = json.loads(result.stdout)
                vulnerabilities.extend(self._parse_composer_audit(audit_data))
            else:
                # Fallback to manual composer.json parsing
                vulnerabilities.extend(self._scan_composer_manual(directory))
                
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # Fallback to manual scanning
            vulnerabilities.extend(self._scan_composer_manual(directory))
        
        return vulnerabilities

    def _parse_composer_audit(self, audit_data: Dict[str, Any]) -> List[DependencyVulnerability]:
        """Parse Composer audit output."""
        vulnerabilities = []
        
        for vuln in audit_data.get("advisories", []):
            vuln_obj = DependencyVulnerability(
                package_name=vuln.get("packageName", ""),
                version=vuln.get("version", ""),
                vulnerability_id=vuln.get("advisoryId", ""),
                severity=self._normalize_severity(vuln.get("severity", "medium")),
                description=vuln.get("title", ""),
                cve_id=vuln.get("cve", ""),
                affected_versions=vuln.get("affectedVersions", ""),
                fixed_version=vuln.get("link", ""),
                references=vuln.get("link", "").split(",") if vuln.get("link") else [],
                package_manager="composer"
            )
            vulnerabilities.append(vuln_obj)
        
        return vulnerabilities

    def _scan_composer_manual(self, directory: str) -> List[DependencyVulnerability]:
        """Manually scan Composer dependencies."""
        vulnerabilities = []
        composer_paths = self._find_manifest_files(directory, ["composer.json"])
        if not composer_paths:
            return vulnerabilities

        for composer_json_path in composer_paths:
            try:
                with open(composer_json_path, "r", encoding="utf-8") as f:
                    composer_data = json.load(f)

                all_deps: Dict[str, str] = {}
                all_deps.update(composer_data.get("require", {}))
                all_deps.update(composer_data.get("require-dev", {}))

                for package_name, version in all_deps.items():
                    vulns = self._check_composer_vulnerability(package_name, version)
                    for vuln in vulns:
                        vuln.file_path = composer_json_path
                    vulnerabilities.extend(vulns)

            except (json.JSONDecodeError, IOError) as exc:
                logger.warning("Error parsing composer.json %s: %s", composer_json_path, exc)
        
        return vulnerabilities

    def _check_composer_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific Composer package for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Use OSV database for PHP packages
            response = requests.post(
                "https://api.osv.dev/v1/query",
                json={
                    "package": {
                        "name": package_name,
                        "ecosystem": "Packagist"
                    },
                    "version": version
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=package_name,
                        version=version,
                        vulnerability_id=vuln.get("id", ""),
                        severity=self._normalize_severity(vuln.get("severity", [{}])[0].get("score", "medium")),
                        description=vuln.get("summary", ""),
                        cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                        affected_versions=str(vuln.get("affected", [])),
                        references=vuln.get("references", []),
                        package_manager="composer"
                    )
                    vulnerabilities.append(vuln_obj)
                    
        except requests.RequestException as e:
            logger.warning("Error checking composer vulnerability for %s: %s", package_name, e)
        
        return vulnerabilities

    def _scan_maven(self, directory: str) -> List[DependencyVulnerability]:
        """Scan Maven dependencies for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Try to use OWASP Dependency Check if available
            result = subprocess.run(
                ["dependency-check", "--format", "JSON", "--project", "test", "--scan", directory],
                capture_output=True,
                text=True,
                timeout=300  # 5 minutes timeout
            )
            
            if result.returncode == 0:
                # Parse dependency-check output
                vulnerabilities.extend(self._parse_dependency_check_output(result.stdout))
            else:
                # Fallback to manual pom.xml parsing
                vulnerabilities.extend(self._scan_maven_manual(directory))
                
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # Fallback to manual scanning
            vulnerabilities.extend(self._scan_maven_manual(directory))
        
        return vulnerabilities

    def _scan_maven_manual(self, directory: str) -> List[DependencyVulnerability]:
        """Manually scan Maven dependencies."""
        vulnerabilities = []
        pom_paths = self._find_manifest_files(directory, ["pom.xml"])
        if not pom_paths:
            return vulnerabilities

        import xml.etree.ElementTree as ET

        for pom_xml_path in pom_paths:
            try:
                tree = ET.parse(pom_xml_path)
                root = tree.getroot()

                dependencies = []
                for dep in root.findall(".//{http://maven.apache.org/POM/4.0.0}dependency"):
                    group_id = dep.find("{http://maven.apache.org/POM/4.0.0}groupId")
                    artifact_id = dep.find("{http://maven.apache.org/POM/4.0.0}artifactId")
                    version = dep.find("{http://maven.apache.org/POM/4.0.0}version")

                    if group_id is not None and artifact_id is not None:
                        package_name = f"{group_id.text}:{artifact_id.text}"
                        package_version = version.text if version is not None else "unknown"
                        dependencies.append((package_name, package_version))

                for package_name, version in dependencies:
                    vulns = self._check_maven_vulnerability(package_name, version)
                    for vuln in vulns:
                        vuln.file_path = pom_xml_path
                    vulnerabilities.extend(vulns)

            except ET.ParseError as exc:
                logger.warning("Error parsing pom.xml %s: %s", pom_xml_path, exc)
        
        return vulnerabilities

    def _check_maven_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific Maven package for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Use OSV database for Maven packages
            response = requests.post(
                "https://api.osv.dev/v1/query",
                json={
                    "package": {
                        "name": package_name,
                        "ecosystem": "Maven"
                    },
                    "version": version
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=package_name,
                        version=version,
                        vulnerability_id=vuln.get("id", ""),
                        severity=self._normalize_severity(vuln.get("severity", [{}])[0].get("score", "medium")),
                        description=vuln.get("summary", ""),
                        cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                        affected_versions=str(vuln.get("affected", [])),
                        references=vuln.get("references", []),
                        package_manager="maven"
                    )
                    vulnerabilities.append(vuln_obj)
                    
        except requests.RequestException as e:
            logger.warning("Error checking maven vulnerability for %s: %s", package_name, e)
        
        return vulnerabilities

    def _scan_gradle(self, directory: str) -> List[DependencyVulnerability]:
        """Scan Gradle dependencies for vulnerabilities."""
        # Gradle uses similar dependency resolution as Maven
        return self._scan_maven(directory)

    def _scan_go(self, directory: str) -> List[DependencyVulnerability]:
        """Scan Go dependencies for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Try to use govulncheck if available
            result = subprocess.run(
                ["govulncheck", "-json", "./..."],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=120
            )
            
            if result.returncode == 0:
                govuln_data = json.loads(result.stdout)
                vulnerabilities.extend(self._parse_govulncheck_output(govuln_data))
            else:
                # Fallback to manual go.mod parsing
                vulnerabilities.extend(self._scan_go_manual(directory))
                
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # Fallback to manual scanning
            vulnerabilities.extend(self._scan_go_manual(directory))
        
        return vulnerabilities

    def _scan_go_manual(self, directory: str) -> List[DependencyVulnerability]:
        """Manually scan Go dependencies."""
        vulnerabilities = []
        go_mod_paths = self._find_manifest_files(directory, ["go.mod"])
        if not go_mod_paths:
            return vulnerabilities

        for go_mod_path in go_mod_paths:
            try:
                with open(go_mod_path, "r", encoding="utf-8") as f:
                    content = f.read()

                dependencies = []
                for line in content.split("\n"):
                    line = line.strip()
                    if line.startswith("require ") or (line and not line.startswith("//") and not line.startswith("module ")):
                        parts = line.split()
                        if len(parts) >= 2:
                            package_name = parts[0]
                            version = parts[1] if len(parts) > 1 else "latest"
                            dependencies.append((package_name, version))

                for package_name, version in dependencies:
                    vulns = self._check_go_vulnerability(package_name, version)
                    for vuln in vulns:
                        vuln.file_path = go_mod_path
                    vulnerabilities.extend(vulns)

            except IOError as exc:
                logger.warning("Error reading go.mod %s: %s", go_mod_path, exc)
        
        return vulnerabilities

    def _check_go_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific Go package for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Use OSV database for Go packages
            response = requests.post(
                "https://api.osv.dev/v1/query",
                json={
                    "package": {
                        "name": package_name,
                        "ecosystem": "Go"
                    },
                    "version": version
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=package_name,
                        version=version,
                        vulnerability_id=vuln.get("id", ""),
                        severity=self._normalize_severity(vuln.get("severity", [{}])[0].get("score", "medium")),
                        description=vuln.get("summary", ""),
                        cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                        affected_versions=str(vuln.get("affected", [])),
                        references=vuln.get("references", []),
                        package_manager="go"
                    )
                    vulnerabilities.append(vuln_obj)
                    
        except requests.RequestException as e:
            logger.warning("Error checking go vulnerability for %s: %s", package_name, e)
        
        return vulnerabilities

    def _scan_nuget(self, directory: str) -> List[DependencyVulnerability]:
        """Scan NuGet dependencies for vulnerabilities."""
        vulnerabilities = []
        for file_path in self._find_manifest_files(directory, ["packages.config", "*.csproj", "*.sln"]):
            try:
                if file_path.endswith("packages.config"):
                    vulns = self._parse_packages_config(file_path)
                elif file_path.endswith(".csproj"):
                    vulns = self._parse_csproj(file_path)
                else:
                    continue
                for vuln in vulns:
                    vuln.file_path = file_path
                vulnerabilities.extend(vulns)
            except Exception as exc:
                logger.warning("Error parsing %s: %s", file_path, exc)
        
        return vulnerabilities

    def _parse_packages_config(self, file_path: str) -> List[DependencyVulnerability]:
        """Parse packages.config file."""
        vulnerabilities = []
        
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            for package in root.findall("package"):
                package_name = package.get("id", "")
                package_version = package.get("version", "")
                
                if package_name:
                    vulns = self._check_nuget_vulnerability(package_name, package_version)
                    vulnerabilities.extend(vulns)
                    
        except ET.ParseError as e:
            logger.warning("Error parsing packages.config: %s", e)
        
        return vulnerabilities

    def _parse_csproj(self, file_path: str) -> List[DependencyVulnerability]:
        """Parse .csproj file for NuGet packages."""
        vulnerabilities = []
        
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            # Look for PackageReference elements
            for package_ref in root.findall(".//PackageReference"):
                package_name = package_ref.get("Include", "")
                package_version = package_ref.get("Version", "")
                
                if package_name:
                    vulns = self._check_nuget_vulnerability(package_name, package_version)
                    vulnerabilities.extend(vulns)
                    
        except ET.ParseError as e:
            logger.warning("Error parsing .csproj: %s", e)
        
        return vulnerabilities

    def _check_nuget_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific NuGet package for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Use OSV database for NuGet packages
            response = requests.post(
                "https://api.osv.dev/v1/query",
                json={
                    "package": {
                        "name": package_name,
                        "ecosystem": "NuGet"
                    },
                    "version": version
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=package_name,
                        version=version,
                        vulnerability_id=vuln.get("id", ""),
                        severity=self._normalize_severity(vuln.get("severity", [{}])[0].get("score", "medium")),
                        description=vuln.get("summary", ""),
                        cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                        affected_versions=str(vuln.get("affected", [])),
                        references=vuln.get("references", []),
                        package_manager="nuget"
                    )
                    vulnerabilities.append(vuln_obj)
                    
        except requests.RequestException as e:
            logger.warning("Error checking nuget vulnerability for %s: %s", package_name, e)
        
        return vulnerabilities

    def _scan_cargo(self, directory: str) -> List[DependencyVulnerability]:
        """Scan Cargo dependencies for vulnerabilities."""
        vulnerabilities = []
        cargo_toml_paths = self._find_manifest_files(directory, ["Cargo.toml"])
        if not cargo_toml_paths:
            return vulnerabilities
        
        try:
            # Try to use cargo audit if available
            result = subprocess.run(
                ["cargo", "audit", "--json"],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0:
                audit_data = json.loads(result.stdout)
                vulnerabilities.extend(self._parse_cargo_audit(audit_data))
            else:
                # Fallback to manual Cargo.toml parsing
                vulnerabilities.extend(self._scan_cargo_manual(directory))
                
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            # Fallback to manual scanning
            vulnerabilities.extend(self._scan_cargo_manual(directory))
        
        return vulnerabilities

    def _parse_cargo_audit(self, audit_data: Dict[str, Any]) -> List[DependencyVulnerability]:
        """Parse Cargo audit output."""
        vulnerabilities = []
        
        for vuln in audit_data.get("vulnerabilities", {}).get("list", []):
            vuln_obj = DependencyVulnerability(
                package_name=vuln.get("package", ""),
                version=vuln.get("version", ""),
                vulnerability_id=vuln.get("id", ""),
                severity=self._normalize_severity(vuln.get("severity", "medium")),
                description=vuln.get("title", ""),
                cve_id=vuln.get("cve", ""),
                affected_versions=vuln.get("versions", ""),
                references=vuln.get("url", "").split(",") if vuln.get("url") else [],
                package_manager="cargo"
            )
            vulnerabilities.append(vuln_obj)
        
        return vulnerabilities

    def _scan_cargo_manual(self, directory: str) -> List[DependencyVulnerability]:
        """Manually scan Cargo dependencies."""
        vulnerabilities = []
        cargo_toml_paths = self._find_manifest_files(directory, ["Cargo.toml"])
        if not cargo_toml_paths:
            return vulnerabilities

        for cargo_toml_path in cargo_toml_paths:
            try:
                with open(cargo_toml_path, "r", encoding="utf-8") as f:
                    content = f.read()

                dependencies = []
                in_deps_section = False

                for line in content.split("\n"):
                    line = line.strip()
                    if line.startswith("[dependencies]"):
                        in_deps_section = True
                        continue
                    if line.startswith("[") and in_deps_section:
                        break
                    if in_deps_section and line and not line.startswith("#") and "=" in line:
                        package_name = line.split("=", 1)[0].strip()
                        version_part = line.split("=", 1)[1].strip()
                        version = version_part.strip('"').strip("'")
                        dependencies.append((package_name, version))

                for package_name, version in dependencies:
                    vulns = self._check_cargo_vulnerability(package_name, version)
                    for vuln in vulns:
                        vuln.file_path = cargo_toml_path
                    vulnerabilities.extend(vulns)

            except IOError as exc:
                logger.warning("Error reading Cargo.toml %s: %s", cargo_toml_path, exc)
        
        return vulnerabilities

    def _check_cargo_vulnerability(self, package_name: str, version: str) -> List[DependencyVulnerability]:
        """Check a specific Cargo package for vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Use OSV database for Cargo packages
            response = requests.post(
                "https://api.osv.dev/v1/query",
                json={
                    "package": {
                        "name": package_name,
                        "ecosystem": "crates.io"
                    },
                    "version": version
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                for vuln in data.get("vulns", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=package_name,
                        version=version,
                        vulnerability_id=vuln.get("id", ""),
                        severity=self._normalize_severity(vuln.get("severity", [{}])[0].get("score", "medium")),
                        description=vuln.get("summary", ""),
                        cve_id=vuln.get("aliases", [""])[0] if vuln.get("aliases") else None,
                        affected_versions=str(vuln.get("affected", [])),
                        references=vuln.get("references", []),
                        package_manager="cargo"
                    )
                    vulnerabilities.append(vuln_obj)
                    
        except requests.RequestException as e:
            logger.warning("Error checking cargo vulnerability for %s: %s", package_name, e)
        
        return vulnerabilities

    def _parse_dependency_check_output(self, output: str) -> List[DependencyVulnerability]:
        """Parse OWASP Dependency Check output."""
        vulnerabilities = []
        
        try:
            data = json.loads(output)
            for dependency in data.get("dependencies", []):
                for vuln in dependency.get("vulnerabilities", []):
                    vuln_obj = DependencyVulnerability(
                        package_name=dependency.get("fileName", ""),
                        version=dependency.get("version", ""),
                        vulnerability_id=vuln.get("name", ""),
                        severity=self._normalize_severity(vuln.get("severity", "medium")),
                        description=vuln.get("description", ""),
                        cve_id=vuln.get("cve", ""),
                        cvss_score=vuln.get("cvssScore", 0.0),
                        references=vuln.get("references", []),
                        package_manager="maven"
                    )
                    vulnerabilities.append(vuln_obj)
        except json.JSONDecodeError as e:
            logger.warning("Error parsing dependency check output: %s", e)
        
        return vulnerabilities

    def _parse_govulncheck_output(self, data: Dict[str, Any]) -> List[DependencyVulnerability]:
        """Parse govulncheck output."""
        vulnerabilities = []
        
        for vuln in data.get("vulnerabilities", []):
            vuln_obj = DependencyVulnerability(
                package_name=vuln.get("pkgPath", ""),
                version=vuln.get("version", ""),
                vulnerability_id=vuln.get("osv", ""),
                severity=self._normalize_severity(vuln.get("severity", "medium")),
                description=vuln.get("summary", ""),
                cve_id=vuln.get("cve", ""),
                references=vuln.get("references", []),
                package_manager="go"
            )
            vulnerabilities.append(vuln_obj)
        
        return vulnerabilities

    def _normalize_severity(self, severity: Any) -> str:
        """Normalize severity to standard levels."""
        if isinstance(severity, (int, float)):
            if severity >= 9.0:
                return "CRITICAL"
            elif severity >= 7.0:
                return "HIGH"
            elif severity >= 4.0:
                return "MEDIUM"
            else:
                return "LOW"
        
        severity_str = str(severity).upper()
        if severity_str in ["CRITICAL", "CRIT"]:
            return "CRITICAL"
        elif severity_str in ["HIGH", "H"]:
            return "HIGH"
        elif severity_str in ["MEDIUM", "MED", "MODERATE"]:
            return "MEDIUM"
        elif severity_str in ["LOW", "L"]:
            return "LOW"
        else:
            return "MEDIUM"  # Default fallback


    def _detect_config_files(self, directory: str) -> List[Tuple[str, str]]:
        """Detect configuration files (Dockerfile, Kubernetes, Terraform) in directory."""
        config_files = []
        
        # Patterns for different config file types
        config_patterns = {
            "dockerfile": [
                "Dockerfile",
                "Dockerfile.*",
                "*.dockerfile",
                ".dockerfile"
            ],
            "kubernetes": [
                "*.yaml",
                "*.yml",
                "k8s/*.yaml",
                "k8s/*.yml",
                "kubernetes/*.yaml",
                "kubernetes/*.yml"
            ],
            "terraform": [
                "*.tf",
                "*.tfvars",
                "terraform.tfstate",
                "*.tf.json"
            ]
        }
        
        import glob
        
        for config_type, patterns in config_patterns.items():
            for pattern in patterns:
                # Handle recursive patterns
                if "/*" in pattern:
                    search_pattern = os.path.join(directory, "**", pattern.split("/")[-1])
                else:
                    search_pattern = os.path.join(directory, pattern)
                
                # Try exact match first
                exact_path = os.path.join(directory, pattern)
                if os.path.exists(exact_path) and os.path.isfile(exact_path):
                    config_files.append((exact_path, config_type))
                    continue
                
                # Try glob pattern
                matches = glob.glob(search_pattern, recursive=True)
                for match in matches:
                    if os.path.isfile(match) and (match, config_type) not in config_files:
                        config_files.append((match, config_type))
        
        return config_files
    
    def _scan_config_files(self, directory: str, ai_client: Any) -> List[DependencyVulnerability]:
        """Scan configuration files using AI analysis."""
        vulnerabilities = []
        
        config_files = self._detect_config_files(directory)
        
        if not config_files:
            return vulnerabilities
        
        logger.warning("Found %d configuration files to scan with AI", len(config_files))
        
        # Import AI prompt function
        try:
            from sast_yaml_rules.ai.json_prompts import get_config_analysis_prompt, parse_ai_response
        except ImportError:
            logger.info("Warning: Could not import AI prompt functions")
            return vulnerabilities
        
        for file_path, config_type in config_files:
            try:
                # Read file content
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                if not content.strip():
                    continue
                
                # Generate prompt
                prompt = get_config_analysis_prompt(content, config_type)
                
                # Get AI analysis
                logger.warning("Analyzing %s with AI...", file_path)
                ai_response = ai_client.complete(prompt, max_tokens=3000)
                
                if not ai_response:
                    logger.warning("No AI response for %s", file_path)
                    continue
                
                # Parse AI response
                parsed = parse_ai_response(ai_response)
                
                # Convert to DependencyVulnerability format
                for vuln in parsed.get("vulnerabilities", []):
                    # Extract line number
                    line_num = vuln.get("line", 1)
                    try:
                        line_num = int(line_num)
                    except (ValueError, TypeError):
                        line_num = 1
                    
                    # Create vulnerability object
                    dep_vuln = DependencyVulnerability(
                        package_name=f"{config_type}_config",
                        version="unknown",
                        vulnerability_id=vuln.get("type", "config_vulnerability"),
                        severity=vuln.get("severity", "MEDIUM"),
                        description=vuln.get("description", ""),
                        cve_id=vuln.get("cve_id"),
                        cwe_id=vuln.get("cwe_id"),
                        affected_versions=None,
                        fixed_version=None,
                        references=[],
                        package_manager=config_type
                    )
                    
                    # Store additional metadata in a way that can be accessed
                    # We'll add custom attributes
                    dep_vuln.file_path = file_path
                    dep_vuln.line = line_num
                    dep_vuln.code_snippet = vuln.get("code_snippet", "")
                    dep_vuln.recommendation = vuln.get("recommendation", "")
                    dep_vuln.attack_vector = vuln.get("attack_vector", "")
                    dep_vuln.impact = vuln.get("impact", "")
                    dep_vuln.compliance_issue = vuln.get("compliance_issue")
                    
                    vulnerabilities.append(dep_vuln)
                
                logger.warning(
                    "Found %d vulnerabilities in %s",
                    len(parsed.get("vulnerabilities", [])),
                    file_path,
                )
                
            except Exception as e:
                logger.warning("Error scanning config file %s: %s", file_path, e)
                import traceback
                traceback.print_exc()
                continue
        
        return vulnerabilities

    def _scan_dependency_manifests(self, directory: str, ai_client: Any) -> List[DependencyVulnerability]:
        """Scan dependency manifests using AI analysis."""
        vulnerabilities = []
        manifest_files = self._detect_dependency_manifests(directory)
        if not manifest_files:
            return vulnerabilities

        try:
            from sast_yaml_rules.ai.json_prompts import get_dependency_manifest_prompt, parse_ai_response
        except ImportError:
            logger.info("Warning: Could not import AI prompt functions for dependency manifests")
            return vulnerabilities

        max_chars = int(os.environ.get("SAST_AI_DEP_MANIFEST_MAX_CHARS", "20000"))
        for file_path, manifest_type in manifest_files:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                if not content.strip():
                    continue
                if max_chars > 0 and len(content) > max_chars:
                    content = content[:max_chars]

                prompt = get_dependency_manifest_prompt(content, manifest_type)
                logger.warning("Analyzing dependency manifest %s with AI...", file_path)
                ai_response = ai_client.complete(prompt, max_tokens=2000)
                if not ai_response:
                    logger.warning("No AI response for %s", file_path)
                    continue
                parsed = parse_ai_response(ai_response)
                for vuln in parsed.get("vulnerabilities", []):
                    line_num = vuln.get("line", 1)
                    try:
                        line_num = int(line_num)
                    except (ValueError, TypeError):
                        line_num = 1
                    dep_vuln = DependencyVulnerability(
                        package_name=f"{manifest_type}_manifest",
                        version="unknown",
                        vulnerability_id=vuln.get("type", "dependency_manifest_issue"),
                        severity=vuln.get("severity", "MEDIUM"),
                        description=vuln.get("description", ""),
                        cve_id=vuln.get("cve_id"),
                        cwe_id=vuln.get("cwe_id"),
                        affected_versions=None,
                        fixed_version=None,
                        references=[],
                        package_manager=manifest_type,
                    )
                    dep_vuln.file_path = file_path
                    dep_vuln.line = line_num
                    dep_vuln.code_snippet = vuln.get("code_snippet", "")
                    dep_vuln.recommendation = vuln.get("recommendation", "")
                    dep_vuln.attack_vector = vuln.get("attack_vector", "")
                    dep_vuln.impact = vuln.get("impact", "")
                    dep_vuln.manifest_issue = True
                    vulnerabilities.append(dep_vuln)
                logger.warning(
                    "Found %d manifest issues in %s",
                    len(parsed.get("vulnerabilities", [])),
                    file_path,
                )
            except Exception as e:
                logger.warning("Error scanning dependency manifest %s: %s", file_path, e)
                import traceback
                traceback.print_exc()
                continue

        return vulnerabilities


# Convenience function for easy integration
def scan_dependencies(directory: str, ai_client: Optional[Any] = None) -> List[DependencyVulnerability]:
    """Scan a directory for dependency vulnerabilities and configuration file issues."""
    scanner = DependencyScanner()
    return scanner.scan_directory(directory, ai_client=ai_client)

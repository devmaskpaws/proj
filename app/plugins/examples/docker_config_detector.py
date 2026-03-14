"""
Docker configuration file scanner for detecting security vulnerabilities in Dockerfiles.
"""

import re
from typing import List, Dict, Any
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import VulnerabilityDetectorPlugin


class DockerConfigDetectorPlugin(VulnerabilityDetectorPlugin):
    """
    Plugin for detecting security vulnerabilities in Docker configuration files.
    
    This plugin analyzes Dockerfiles for common security issues like:
    - Outdated base images
    - Running as root
    - Exposed ports
    - Hardcoded secrets
    - Missing security configurations
    """
    
    def __init__(self):
        super().__init__()
        self.supported_languages = ['dockerfile', 'docker']
        self.vulnerability_types = ['docker_security', 'container_security', 'image_security']
        
        # Docker security patterns
        self.patterns = {
            'outdated_images': [
                r'FROM\s+(ubuntu|debian|centos|rhel):(14\.04|16\.04|7|6)',
                r'FROM\s+(node|python|java|golang):(8|9|10|11|12)',
                r'FROM\s+(nginx|apache|mysql|postgres):(1\.\d+|2\.\d+|9\.\d+|10\.\d+)',
            ],
            'root_user': [
                r'USER\s+root',
                r'RUN\s+.*\s+&&\s+.*\s+&&\s+.*',  # Complex RUN commands often run as root
            ],
            'exposed_ports': [
                r'EXPOSE\s+(\d+)\s+(\d+)\s+(\d+)',  # Multiple ports
                r'EXPOSE\s+(22|3306|5432|6379|27017)',  # Common service ports
            ],
            'hardcoded_secrets': [
                r'ENV\s+.*(PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL)\s*=\s*["\']?[^"\'\s]+["\']?',
                r'ARG\s+.*(PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL)\s*=\s*["\']?[^"\'\s]+["\']?',
                r'RUN\s+.*echo\s+.*(PASSWORD|SECRET|KEY|TOKEN)\s*=\s*["\']?[^"\'\s]+["\']?',
            ],
            'privileged_mode': [
                r'--privileged',
                r'--cap-add=ALL',
                r'--security-opt\s+seccomp:unconfined',
            ],
            'volume_mounts': [
                r'VOLUME\s+\[["\']?/["\']?\]',  # Root volume mount
                r'VOLUME\s+\[["\']?/etc["\']?\]',  # System config mount
                r'VOLUME\s+\[["\']?/var["\']?\]',  # System data mount
            ],
            'add_instead_of_copy': [
                r'ADD\s+https?://',  # ADD with URL
                r'ADD\s+.*\.tar\.gz',  # ADD with archive
            ],
            'missing_user': [
                r'^FROM\s+.*$',  # FROM without USER
            ],
            'no_resource_limits': [
                r'^FROM\s+.*$',  # No resource limits defined
            ]
        }
        
        # Known vulnerable base images
        self.vulnerable_images = [
            'ubuntu:14.04', 'ubuntu:16.04', 'ubuntu:18.04',
            'debian:7', 'debian:8', 'debian:9',
            'centos:6', 'centos:7',
            'node:8', 'node:9', 'node:10', 'node:11',
            'python:2.7', 'python:3.6', 'python:3.7',
            'nginx:1.10', 'nginx:1.12', 'nginx:1.14',
            'mysql:5.6', 'mysql:5.7',
            'postgres:9.6', 'postgres:10',
        ]
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="docker_config_detector",
            version="1.0.0",
            description="Detects security vulnerabilities in Docker configuration files",
            author="SAST Scanner Team",
            plugin_type=PluginType.VULNERABILITY_DETECTOR,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "severity_threshold": {
                        "type": "string",
                        "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                        "default": "MEDIUM"
                    },
                    "check_outdated_images": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_root_user": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_exposed_ports": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_hardcoded_secrets": {
                        "type": "boolean",
                        "default": True
                    }
                },
                "required": []
            }
        )
    
    def initialize(self, config: Dict[str, Any] = None) -> bool:
        """Initialize the plugin."""
        try:
            self.config = config or {}
            self.severity_threshold = self.config.get('severity_threshold', 'MEDIUM')
            self.check_outdated_images = self.config.get('check_outdated_images', True)
            self.check_root_user = self.config.get('check_root_user', True)
            self.check_exposed_ports = self.config.get('check_exposed_ports', True)
            self.check_hardcoded_secrets = self.config.get('check_hardcoded_secrets', True)
            
            self.log_info("Docker Config Detector Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("Docker Config Detector Plugin cleaned up")
    
    def get_supported_languages(self) -> List[str]:
        """Get list of supported programming languages."""
        return self.supported_languages.copy()
    
    def get_vulnerability_types(self) -> List[str]:
        """Get list of vulnerability types this plugin can detect."""
        return self.vulnerability_types.copy()
    
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        """
        Detect vulnerabilities in a Docker configuration file.
        
        Args:
            file_path: Path to the file being scanned
            file_content: Content of the file
            language: Programming language of the file
            
        Returns:
            List[Dict[str, Any]]: List of detected vulnerabilities
        """
        vulnerabilities = []
        
        if language not in self.supported_languages:
            return vulnerabilities
        
        lines = file_content.split('\n')
        
        # Check for outdated base images
        if self.check_outdated_images:
            vulnerabilities.extend(self._check_outdated_images(lines, file_path))
        
        # Check for root user
        if self.check_root_user:
            vulnerabilities.extend(self._check_root_user(lines, file_path))
        
        # Check for exposed ports
        if self.check_exposed_ports:
            vulnerabilities.extend(self._check_exposed_ports(lines, file_path))
        
        # Check for hardcoded secrets
        if self.check_hardcoded_secrets:
            vulnerabilities.extend(self._check_hardcoded_secrets(lines, file_path))
        
        # Check for privileged mode
        vulnerabilities.extend(self._check_privileged_mode(lines, file_path))
        
        # Check for dangerous volume mounts
        vulnerabilities.extend(self._check_volume_mounts(lines, file_path))
        
        # Check for ADD instead of COPY
        vulnerabilities.extend(self._check_add_vs_copy(lines, file_path))
        
        # Check for missing security configurations
        vulnerabilities.extend(self._check_security_configs(lines, file_path))
        
        return vulnerabilities
    
    def _check_outdated_images(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for outdated base images."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            # Check FROM statements
            if line_lower.startswith('from '):
                for pattern in self.patterns['outdated_images']:
                    if re.search(pattern, line_lower):
                        vulnerabilities.append({
                            'type': 'docker_outdated_image',
                            'severity': 'HIGH',
                            'title': 'Outdated Base Image Detected',
                            'description': f'Using outdated base image: {line.strip()}',
                            'file_path': file_path,
                            'line_number': i + 1,
                            'line_content': line.strip(),
                            'code_snippet': line.strip(),
                            'recommendation': 'Use a recent, supported base image and regularly update it.',
                            'rule_name': 'Docker Outdated Image',
                            'utility': 'docker_config_detector',
                            'confidence': 0.9,
                            'plugin_name': self.metadata.name,
                            'plugin_version': self.metadata.version
                        })
                        break
                
                # Check against known vulnerable images
                for vulnerable_image in self.vulnerable_images:
                    if vulnerable_image in line_lower:
                        vulnerabilities.append({
                            'type': 'docker_vulnerable_image',
                            'severity': 'CRITICAL',
                            'title': 'Known Vulnerable Base Image',
                            'description': f'Using known vulnerable base image: {vulnerable_image}',
                            'file_path': file_path,
                            'line_number': i + 1,
                            'line_content': line.strip(),
                            'code_snippet': line.strip(),
                            'recommendation': f'Replace {vulnerable_image} with a recent, secure version.',
                            'rule_name': 'Docker Vulnerable Image',
                            'utility': 'docker_config_detector',
                            'confidence': 1.0,
                            'plugin_name': self.metadata.name,
                            'plugin_version': self.metadata.version
                        })
                        break
        
        return vulnerabilities
    
    def _check_root_user(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for root user usage."""
        vulnerabilities = []
        has_user_directive = False
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            if line_lower.startswith('user '):
                has_user_directive = True
                if 'root' in line_lower:
                    vulnerabilities.append({
                        'type': 'docker_root_user',
                        'severity': 'HIGH',
                        'title': 'Container Running as Root',
                        'description': 'Container is configured to run as root user, which poses security risks.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Create a non-root user and use USER directive to run the container as that user.',
                        'rule_name': 'Docker Root User',
                        'utility': 'docker_config_detector',
                        'confidence': 0.9,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
        
        # Check if no USER directive is specified (defaults to root)
        if not has_user_directive:
            vulnerabilities.append({
                'type': 'docker_no_user_directive',
                'severity': 'MEDIUM',
                'title': 'No User Directive Specified',
                'description': 'No USER directive specified, container will run as root by default.',
                'file_path': file_path,
                'line_number': 1,
                'line_content': 'FROM ...',
                'code_snippet': 'FROM ...',
                'recommendation': 'Add USER directive to run container as non-root user.',
                'rule_name': 'Docker No User Directive',
                'utility': 'docker_config_detector',
                'confidence': 0.8,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities
    
    def _check_exposed_ports(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for exposed ports."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            if line_lower.startswith('expose '):
                # Check for multiple ports
                if re.search(self.patterns['exposed_ports'][0], line_lower):
                    vulnerabilities.append({
                        'type': 'docker_multiple_exposed_ports',
                        'severity': 'MEDIUM',
                        'title': 'Multiple Ports Exposed',
                        'description': 'Multiple ports are exposed, which increases attack surface.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Only expose necessary ports and consider using reverse proxy.',
                        'rule_name': 'Docker Multiple Exposed Ports',
                        'utility': 'docker_config_detector',
                        'confidence': 0.7,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                
                # Check for common service ports
                if re.search(self.patterns['exposed_ports'][1], line_lower):
                    vulnerabilities.append({
                        'type': 'docker_service_ports_exposed',
                        'severity': 'HIGH',
                        'title': 'Service Ports Exposed',
                        'description': 'Common service ports (SSH, database, etc.) are exposed.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Avoid exposing service ports directly, use proper networking.',
                        'rule_name': 'Docker Service Ports Exposed',
                        'utility': 'docker_config_detector',
                        'confidence': 0.8,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
        
        return vulnerabilities
    
    def _check_hardcoded_secrets(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for hardcoded secrets."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['hardcoded_secrets']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'docker_hardcoded_secret',
                        'severity': 'CRITICAL',
                        'title': 'Hardcoded Secret Detected',
                        'description': 'Hardcoded secret found in Dockerfile, which poses serious security risk.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Use Docker secrets, environment variables, or external secret management.',
                        'rule_name': 'Docker Hardcoded Secret',
                        'utility': 'docker_config_detector',
                        'confidence': 0.95,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_privileged_mode(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for privileged mode usage."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['privileged_mode']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'docker_privileged_mode',
                        'severity': 'CRITICAL',
                        'title': 'Privileged Mode Detected',
                        'description': 'Container is configured to run in privileged mode, which grants full host access.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Avoid privileged mode, use specific capabilities if needed.',
                        'rule_name': 'Docker Privileged Mode',
                        'utility': 'docker_config_detector',
                        'confidence': 1.0,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_volume_mounts(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for dangerous volume mounts."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['volume_mounts']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'docker_dangerous_volume',
                        'severity': 'HIGH',
                        'title': 'Dangerous Volume Mount',
                        'description': 'Volume mount provides access to sensitive host directories.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Avoid mounting sensitive host directories, use specific data volumes.',
                        'rule_name': 'Docker Dangerous Volume',
                        'utility': 'docker_config_detector',
                        'confidence': 0.9,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_add_vs_copy(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for ADD instead of COPY."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['add_instead_of_copy']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'docker_add_instead_of_copy',
                        'severity': 'MEDIUM',
                        'title': 'ADD Instead of COPY',
                        'description': 'Using ADD instead of COPY can introduce security risks.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Use COPY instead of ADD for local files to avoid security issues.',
                        'rule_name': 'Docker ADD Instead of COPY',
                        'utility': 'docker_config_detector',
                        'confidence': 0.7,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_security_configs(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for missing security configurations."""
        vulnerabilities = []
        
        has_healthcheck = False
        has_label_security = False
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            if line_lower.startswith('healthcheck '):
                has_healthcheck = True
            
            if 'label' in line_lower and 'security' in line_lower:
                has_label_security = True
        
        # Check for missing healthcheck
        if not has_healthcheck:
            vulnerabilities.append({
                'type': 'docker_no_healthcheck',
                'severity': 'LOW',
                'title': 'No Health Check Configured',
                'description': 'No health check is configured for the container.',
                'file_path': file_path,
                'line_number': 1,
                'line_content': 'FROM ...',
                'code_snippet': 'FROM ...',
                'recommendation': 'Add HEALTHCHECK directive to monitor container health.',
                'rule_name': 'Docker No Health Check',
                'utility': 'docker_config_detector',
                'confidence': 0.6,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities

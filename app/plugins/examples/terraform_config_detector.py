"""
Terraform configuration file scanner for detecting security vulnerabilities in IaC files.
"""

import re
from typing import List, Dict, Any
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import VulnerabilityDetectorPlugin


class TerraformConfigDetectorPlugin(VulnerabilityDetectorPlugin):
    """
    Plugin for detecting security vulnerabilities in Terraform configuration files.
    
    This plugin analyzes Terraform files for common security issues like:
    - Public resources
    - Hardcoded secrets
    - Insecure security groups
    - Missing encryption
    - Insecure default configurations
    """
    
    def __init__(self):
        super().__init__()
        self.supported_languages = ['terraform', 'hcl', 'tf']
        self.vulnerability_types = ['terraform_security', 'iac_security', 'infrastructure_security']
        
        # Terraform security patterns
        self.patterns = {
            'public_resources': [
                r'publicly_accessible\s*=\s*true',
                r'public\s*=\s*true',
                r'publicly_readable\s*=\s*true',
            ],
            'hardcoded_secrets': [
                r'password\s*=\s*["\'][^"\']+["\']',
                r'secret\s*=\s*["\'][^"\']+["\']',
                r'api_key\s*=\s*["\'][^"\']+["\']',
                r'access_key\s*=\s*["\'][^"\']+["\']',
                r'secret_key\s*=\s*["\'][^"\']+["\']',
                r'token\s*=\s*["\'][^"\']+["\']',
                r'credential\s*=\s*["\'][^"\']+["\']',
            ],
            'insecure_security_groups': [
                r'cidr_blocks\s*=\s*\[["\']0\.0\.0\.0/0["\']\]',
                r'from_port\s*=\s*0',
                r'to_port\s*=\s*65535',
                r'protocol\s*=\s*["\']-1["\']',
            ],
            'missing_encryption': [
                r'encrypted\s*=\s*false',
                r'encryption\s*=\s*false',
                r'kms_key_id\s*=\s*["\']?["\']?',
            ],
            'insecure_storage': [
                r'bucket_public_access_block\s*=\s*false',
                r'block_public_acls\s*=\s*false',
                r'block_public_policy\s*=\s*false',
                r'ignore_public_acls\s*=\s*false',
                r'restrict_public_buckets\s*=\s*false',
            ],
            'insecure_networking': [
                r'internet_gateway_id\s*=\s*aws_internet_gateway\.',
                r'associate_public_ip_address\s*=\s*true',
            ],
            'insecure_database': [
                r'publicly_accessible\s*=\s*true',
                r'backup_retention_period\s*=\s*0',
                r'deletion_protection\s*=\s*false',
            ],
            'insecure_compute': [
                r'associate_public_ip_address\s*=\s*true',
                r'disable_api_termination\s*=\s*false',
                r'termination_protection\s*=\s*false',
            ]
        }
        
        # Resource types to check
        self.resource_types = {
            'aws_s3_bucket': 'S3 Bucket',
            'aws_db_instance': 'RDS Database',
            'aws_instance': 'EC2 Instance',
            'aws_security_group': 'Security Group',
            'aws_security_group_rule': 'Security Group Rule',
            'aws_ebs_volume': 'EBS Volume',
            'aws_efs_file_system': 'EFS File System',
            'aws_rds_cluster': 'RDS Cluster',
            'aws_elasticache_cluster': 'ElastiCache Cluster',
            'aws_redshift_cluster': 'Redshift Cluster',
        }
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="terraform_config_detector",
            version="1.0.0",
            description="Detects security vulnerabilities in Terraform configuration files",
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
                    "check_public_resources": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_hardcoded_secrets": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_security_groups": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_encryption": {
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
            self.check_public_resources = self.config.get('check_public_resources', True)
            self.check_hardcoded_secrets = self.config.get('check_hardcoded_secrets', True)
            self.check_security_groups = self.config.get('check_security_groups', True)
            self.check_encryption = self.config.get('check_encryption', True)
            
            self.log_info("Terraform Config Detector Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("Terraform Config Detector Plugin cleaned up")
    
    def get_supported_languages(self) -> List[str]:
        """Get list of supported programming languages."""
        return self.supported_languages.copy()
    
    def get_vulnerability_types(self) -> List[str]:
        """Get list of vulnerability types this plugin can detect."""
        return self.vulnerability_types.copy()
    
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        """
        Detect vulnerabilities in a Terraform configuration file.
        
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
        
        # Check for hardcoded secrets
        if self.check_hardcoded_secrets:
            vulnerabilities.extend(self._check_hardcoded_secrets(lines, file_path))
        
        # Check for public resources
        if self.check_public_resources:
            vulnerabilities.extend(self._check_public_resources(lines, file_path))
        
        # Check for insecure security groups
        if self.check_security_groups:
            vulnerabilities.extend(self._check_security_groups(lines, file_path))
        
        # Check for missing encryption
        if self.check_encryption:
            vulnerabilities.extend(self._check_encryption(lines, file_path))
        
        # Check for insecure storage configurations
        vulnerabilities.extend(self._check_insecure_storage(lines, file_path))
        
        # Check for insecure networking
        vulnerabilities.extend(self._check_insecure_networking(lines, file_path))
        
        # Check for insecure database configurations
        vulnerabilities.extend(self._check_insecure_database(lines, file_path))
        
        # Check for insecure compute configurations
        vulnerabilities.extend(self._check_insecure_compute(lines, file_path))
        
        return vulnerabilities
    
    def _check_hardcoded_secrets(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for hardcoded secrets."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['hardcoded_secrets']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_hardcoded_secret',
                        'severity': 'CRITICAL',
                        'title': 'Hardcoded Secret Detected',
                        'description': 'Hardcoded secret found in Terraform configuration, which poses serious security risk.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Use Terraform variables, environment variables, or external secret management.',
                        'rule_name': 'Terraform Hardcoded Secret',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.95,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_public_resources(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for public resources."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['public_resources']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_public_resource',
                        'severity': 'HIGH',
                        'title': 'Public Resource Detected',
                        'description': 'Resource is configured to be publicly accessible.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Review if public access is necessary and implement proper access controls.',
                        'rule_name': 'Terraform Public Resource',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.9,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_security_groups(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for insecure security groups."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['insecure_security_groups']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_insecure_security_group',
                        'severity': 'HIGH',
                        'title': 'Insecure Security Group Configuration',
                        'description': 'Security group allows overly permissive access.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Use specific CIDR blocks and port ranges instead of 0.0.0.0/0.',
                        'rule_name': 'Terraform Insecure Security Group',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.9,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_encryption(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for missing encryption."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['missing_encryption']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_missing_encryption',
                        'severity': 'MEDIUM',
                        'title': 'Missing Encryption Configuration',
                        'description': 'Resource is not configured with encryption.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Enable encryption for sensitive data storage.',
                        'rule_name': 'Terraform Missing Encryption',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.8,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_insecure_storage(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for insecure storage configurations."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['insecure_storage']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_insecure_storage',
                        'severity': 'HIGH',
                        'title': 'Insecure Storage Configuration',
                        'description': 'Storage resource has insecure public access configuration.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Enable public access blocking for storage resources.',
                        'rule_name': 'Terraform Insecure Storage',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.9,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_insecure_networking(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for insecure networking configurations."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['insecure_networking']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_insecure_networking',
                        'severity': 'MEDIUM',
                        'title': 'Insecure Networking Configuration',
                        'description': 'Networking configuration may expose resources to public access.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Review networking configuration and use private subnets when possible.',
                        'rule_name': 'Terraform Insecure Networking',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.8,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_insecure_database(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for insecure database configurations."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['insecure_database']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_insecure_database',
                        'severity': 'HIGH',
                        'title': 'Insecure Database Configuration',
                        'description': 'Database configuration has security issues.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Review database security settings and enable protection features.',
                        'rule_name': 'Terraform Insecure Database',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.9,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities
    
    def _check_insecure_compute(self, lines: List[str], file_path: str) -> List[Dict[str, Any]]:
        """Check for insecure compute configurations."""
        vulnerabilities = []
        
        for i, line in enumerate(lines):
            line_lower = line.lower().strip()
            
            for pattern in self.patterns['insecure_compute']:
                if re.search(pattern, line_lower):
                    vulnerabilities.append({
                        'type': 'terraform_insecure_compute',
                        'severity': 'MEDIUM',
                        'title': 'Insecure Compute Configuration',
                        'description': 'Compute resource has insecure configuration.',
                        'file_path': file_path,
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'code_snippet': line.strip(),
                        'recommendation': 'Review compute security settings and enable protection features.',
                        'rule_name': 'Terraform Insecure Compute',
                        'utility': 'terraform_config_detector',
                        'confidence': 0.8,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
                    break
        
        return vulnerabilities

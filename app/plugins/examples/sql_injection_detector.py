"""
Example vulnerability detector plugin for detecting SQL injection vulnerabilities.
"""

import re
from typing import List, Dict, Any
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import VulnerabilityDetectorPlugin


class SQLInjectionDetectorPlugin(VulnerabilityDetectorPlugin):
    """
    Plugin for detecting SQL injection vulnerabilities in code.
    
    This plugin looks for common SQL injection patterns in various programming languages.
    """
    
    def __init__(self):
        super().__init__()
        self.supported_languages = ['python', 'javascript', 'java', 'csharp', 'php']
        self.vulnerability_types = ['sql_injection', 'injection']
        
        # SQL injection patterns
        self.patterns = {
            'python': [
                r'cursor\.execute\s*\(\s*["\'].*%[sd]',
                r'cursor\.execute\s*\(\s*f["\'].*\{.*\}',
                r'cursor\.execute\s*\(\s*["\'].*\+.*\+',
                r'execute\s*\(\s*["\'].*%[sd]',
            ],
            'javascript': [
                r'query\s*\(\s*["\'].*\+.*\+',
                r'query\s*\(\s*`.*\$\{.*\}`',
                r'\.query\s*\(\s*["\'].*\+.*\+',
                r'\.query\s*\(\s*`.*\$\{.*\}`',
            ],
            'java': [
                r'Statement\.executeQuery\s*\(\s*["\'].*\+.*\+',
                r'PreparedStatement.*\s*\+.*\+',
                r'\.executeQuery\s*\(\s*["\'].*\+.*\+',
            ],
            'csharp': [
                r'Command\.ExecuteReader\s*\(\s*["\'].*\+.*\+',
                r'\.ExecuteReader\s*\(\s*["\'].*\+.*\+',
                r'string\.Format.*SELECT.*\{.*\}',
            ],
            'php': [
                r'mysql_query\s*\(\s*["\'].*\.\$.*\.',
                r'mysqli_query\s*\(\s*["\'].*\.\$.*\.',
                r'query\s*\(\s*["\'].*\.\$.*\.',
            ]
        }
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="sql_injection_detector",
            version="1.0.0",
            description="Detects SQL injection vulnerabilities in code",
            author="SAST Scanner Team",
            plugin_type=PluginType.VULNERABILITY_DETECTOR,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "severity_threshold": {
                        "type": "string",
                        "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                        "default": "HIGH"
                    },
                    "enable_pattern_matching": {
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
            self.severity_threshold = self.config.get('severity_threshold', 'HIGH')
            self.enable_pattern_matching = self.config.get('enable_pattern_matching', True)
            
            self.log_info("SQL Injection Detector Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("SQL Injection Detector Plugin cleaned up")
    
    def get_supported_languages(self) -> List[str]:
        """Get list of supported programming languages."""
        return self.supported_languages.copy()
    
    def get_vulnerability_types(self) -> List[str]:
        """Get list of vulnerability types this plugin can detect."""
        return self.vulnerability_types.copy()
    
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        """
        Detect SQL injection vulnerabilities in a file.
        
        Args:
            file_path: Path to the file being scanned
            file_content: Content of the file
            language: Programming language of the file
            
        Returns:
            List[Dict[str, Any]]: List of detected vulnerabilities
        """
        vulnerabilities = []
        
        if not self.enable_pattern_matching:
            return vulnerabilities
        
        if language not in self.patterns:
            return vulnerabilities
        
        lines = file_content.split('\n')
        
        for pattern in self.patterns[language]:
            try:
                regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                matches = regex.finditer(file_content)
                
                for match in matches:
                    # Find line number
                    line_num = file_content[:match.start()].count('\n') + 1
                    line_content = lines[line_num - 1] if line_num <= len(lines) else ""
                    
                    vulnerability = {
                        'type': 'sql_injection',
                        'severity': self.severity_threshold,
                        'title': 'Potential SQL Injection Vulnerability',
                        'description': 'Code appears to construct SQL queries using string concatenation or formatting, which may lead to SQL injection vulnerabilities.',
                        'file_path': file_path,
                        'line_number': line_num,
                        'line_content': line_content.strip(),
                        'code_snippet': match.group(0),
                        'recommendation': 'Use parameterized queries or prepared statements instead of string concatenation.',
                        'rule_name': 'SQL Injection Detection',
                        'utility': 'sql_injection_detector',
                        'confidence': 0.8,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    }
                    
                    vulnerabilities.append(vulnerability)
                    
            except Exception as e:
                self.log_error(f"Error processing pattern {pattern}: {str(e)}")
        
        return vulnerabilities

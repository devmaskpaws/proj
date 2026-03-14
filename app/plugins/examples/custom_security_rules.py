"""
Example custom rules plugin for adding custom security rules.
"""

from typing import List, Dict, Any
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import CustomRulesPlugin


class CustomSecurityRulesPlugin(CustomRulesPlugin):
    """
    Plugin for adding custom security rules.
    
    This plugin provides additional security rules that can be used during scanning.
    """
    
    def __init__(self):
        super().__init__()
        self.custom_rules = []
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="custom_security_rules",
            version="1.0.0",
            description="Provides custom security rules for enhanced scanning",
            author="SAST Scanner Team",
            plugin_type=PluginType.CUSTOM_RULES,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "enable_hardcoded_secrets": {
                        "type": "boolean",
                        "default": True
                    },
                    "enable_deprecated_functions": {
                        "type": "boolean",
                        "default": True
                    },
                    "enable_weak_crypto": {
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
            self._load_custom_rules()
            
            self.log_info("Custom Security Rules Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("Custom Security Rules Plugin cleaned up")
    
    def _load_custom_rules(self):
        """Load custom rules based on configuration."""
        self.custom_rules = []
        
        if self.config.get('enable_hardcoded_secrets', True):
            self.custom_rules.extend(self._get_hardcoded_secrets_rules())
        
        if self.config.get('enable_deprecated_functions', True):
            self.custom_rules.extend(self._get_deprecated_functions_rules())
        
        if self.config.get('enable_weak_crypto', True):
            self.custom_rules.extend(self._get_weak_crypto_rules())
    
    def _get_hardcoded_secrets_rules(self) -> List[Dict[str, Any]]:
        """Get rules for detecting hardcoded secrets."""
        return [
            {
                'id': 'hardcoded_password',
                'name': 'Hardcoded Password Detection',
                'description': 'Detects hardcoded passwords in code',
                'severity': 'HIGH',
                'pattern': r'(password|passwd|pwd)\s*=\s*["\'][^"\']+["\']',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Use environment variables or secure configuration management for sensitive data.'
            },
            {
                'id': 'hardcoded_api_key',
                'name': 'Hardcoded API Key Detection',
                'description': 'Detects hardcoded API keys in code',
                'severity': 'HIGH',
                'pattern': r'(api_key|apikey|access_key|secret_key)\s*=\s*["\'][^"\']+["\']',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Store API keys in environment variables or secure key management systems.'
            },
            {
                'id': 'hardcoded_token',
                'name': 'Hardcoded Token Detection',
                'description': 'Detects hardcoded tokens in code',
                'severity': 'HIGH',
                'pattern': r'(token|bearer|jwt)\s*=\s*["\'][^"\']+["\']',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Use secure token management and avoid hardcoding tokens in source code.'
            }
        ]
    
    def _get_deprecated_functions_rules(self) -> List[Dict[str, Any]]:
        """Get rules for detecting deprecated functions."""
        return [
            {
                'id': 'deprecated_md5',
                'name': 'Deprecated MD5 Usage',
                'description': 'Detects usage of deprecated MD5 hash function',
                'severity': 'MEDIUM',
                'pattern': r'(md5|MD5)\s*\(',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Use SHA-256 or stronger hash functions instead of MD5.'
            },
            {
                'id': 'deprecated_sha1',
                'name': 'Deprecated SHA-1 Usage',
                'description': 'Detects usage of deprecated SHA-1 hash function',
                'severity': 'MEDIUM',
                'pattern': r'(sha1|SHA1)\s*\(',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Use SHA-256 or stronger hash functions instead of SHA-1.'
            },
            {
                'id': 'deprecated_des',
                'name': 'Deprecated DES Encryption',
                'description': 'Detects usage of deprecated DES encryption',
                'severity': 'HIGH',
                'pattern': r'(DES|des)\s*\(',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Use AES or other modern encryption algorithms instead of DES.'
            }
        ]
    
    def _get_weak_crypto_rules(self) -> List[Dict[str, Any]]:
        """Get rules for detecting weak cryptographic practices."""
        return [
            {
                'id': 'weak_random',
                'name': 'Weak Random Number Generation',
                'description': 'Detects usage of weak random number generators',
                'severity': 'HIGH',
                'pattern': r'(Math\.random|random\.random)\s*\(',
                'languages': ['javascript', 'python'],
                'recommendation': 'Use cryptographically secure random number generators for security-sensitive operations.'
            },
            {
                'id': 'weak_ssl_tls',
                'name': 'Weak SSL/TLS Configuration',
                'description': 'Detects weak SSL/TLS configurations',
                'severity': 'HIGH',
                'pattern': r'(SSLv2|SSLv3|TLSv1\.0)\s*',
                'languages': ['python', 'javascript', 'java', 'csharp', 'php'],
                'recommendation': 'Use TLS 1.2 or higher for secure communications.'
            },
            {
                'id': 'insecure_cookie',
                'name': 'Insecure Cookie Configuration',
                'description': 'Detects insecure cookie configurations',
                'severity': 'MEDIUM',
                'pattern': r'(secure|httpOnly)\s*:\s*false',
                'languages': ['javascript', 'python', 'java', 'csharp', 'php'],
                'recommendation': 'Set secure and httpOnly flags for cookies containing sensitive data.'
            }
        ]
    
    def get_rules(self) -> List[Dict[str, Any]]:
        """Get custom rules defined by this plugin."""
        return self.custom_rules.copy()
    
    def validate_rule(self, rule: Dict[str, Any]) -> bool:
        """Validate a custom rule."""
        required_fields = ['id', 'name', 'description', 'severity', 'pattern', 'languages', 'recommendation']
        
        for field in required_fields:
            if field not in rule:
                return False
        
        # Validate severity
        valid_severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
        if rule['severity'] not in valid_severities:
            return False
        
        # Validate languages
        if not isinstance(rule['languages'], list) or len(rule['languages']) == 0:
            return False
        
        return True

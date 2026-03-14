"""
Plugin configuration file for SAST Scanner.

This file defines the configuration for all available plugins.
"""

PLUGIN_CONFIG = {
    "plugin_directories": [
        "plugins/examples",
        "plugins/custom",
        "plugins/third_party"
    ],
    
    "default_plugins": {
        "vulnerability_detectors": [
            "sql_injection_detector",
            "docker_config_detector",
            "kubernetes_config_detector",
            "terraform_config_detector"
        ],
        "custom_rules": [
            "custom_security_rules"
        ],
        "export_plugins": [
            "xml_export"
        ],
        "notification_plugins": [],
        "integration_plugins": []
    },
    
    "plugin_configurations": {
        "sql_injection_detector": {
            "severity_threshold": "HIGH",
            "enable_pattern_matching": True
        },
        
        "docker_config_detector": {
            "severity_threshold": "MEDIUM",
            "check_outdated_images": True,
            "check_root_user": True,
            "check_exposed_ports": True,
            "check_hardcoded_secrets": True
        },
        
        "kubernetes_config_detector": {
            "severity_threshold": "MEDIUM",
            "check_privileged_containers": True,
            "check_host_network": True,
            "check_resource_limits": True,
            "check_security_contexts": True
        },
        
        "terraform_config_detector": {
            "severity_threshold": "MEDIUM",
            "check_public_resources": True,
            "check_hardcoded_secrets": True,
            "check_security_groups": True,
            "check_encryption": True
        },
        
        "custom_security_rules": {
            "enable_hardcoded_secrets": True,
            "enable_deprecated_functions": True,
            "enable_weak_crypto": True
        },
        
        "xml_export": {
            "include_code_snippets": True,
            "include_metadata": True,
            "indent_output": True
        },
        
        "webhook_notification": {
            "webhook_url": "https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK",
            "headers": {
                "Content-Type": "application/json"
            },
            "timeout": 30,
            "retry_attempts": 3
        },
        
        "jira_integration": {
            "jira_url": "https://yourcompany.atlassian.net",
            "username": "your-email@company.com",
            "api_token": "your-api-token",
            "project_key": "SEC",
            "issue_type": "Bug",
            "priority_mapping": {
                "CRITICAL": "Highest",
                "HIGH": "High",
                "MEDIUM": "Medium",
                "LOW": "Low"
            },
            "auto_create_issues": False
        }
    },
    
    "plugin_loading": {
        "auto_load_defaults": True,
        "load_on_startup": True,
        "reload_on_change": False,
        "validate_dependencies": True
    },
    
    "plugin_security": {
        "sandbox_mode": True,
        "allowed_imports": [
            "requests",
            "json",
            "xml.etree.ElementTree",
            "re",
            "datetime"
        ],
        "restricted_functions": [
            "exec",
            "eval",
            "open",
            "file"
        ]
    }
}

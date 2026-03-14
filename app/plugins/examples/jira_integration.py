"""
Example integration plugin for integrating with JIRA issue tracking system.
"""

import requests
import json
from typing import Dict, Any, List
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import IntegrationPlugin


class JiraIntegrationPlugin(IntegrationPlugin):
    """
    Plugin for integrating with JIRA issue tracking system.
    
    This plugin can create JIRA issues for security vulnerabilities found during scans.
    """
    
    def __init__(self):
        super().__init__()
        self.jira_url = None
        self.username = None
        self.api_token = None
        self.project_key = None
        self.issue_type = None
        self.priority_mapping = {}
        self.connected = False
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="jira_integration",
            version="1.0.0",
            description="Integrates with JIRA for issue tracking",
            author="SAST Scanner Team",
            plugin_type=PluginType.INTEGRATION,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "jira_url": {
                        "type": "string",
                        "description": "JIRA instance URL (e.g., https://company.atlassian.net)"
                    },
                    "username": {
                        "type": "string",
                        "description": "JIRA username or email"
                    },
                    "api_token": {
                        "type": "string",
                        "description": "JIRA API token"
                    },
                    "project_key": {
                        "type": "string",
                        "description": "JIRA project key (e.g., SEC)"
                    },
                    "issue_type": {
                        "type": "string",
                        "default": "Bug",
                        "description": "JIRA issue type for security vulnerabilities"
                    },
                    "priority_mapping": {
                        "type": "object",
                        "default": {
                            "CRITICAL": "Highest",
                            "HIGH": "High",
                            "MEDIUM": "Medium",
                            "LOW": "Low"
                        },
                        "description": "Mapping of vulnerability severity to JIRA priority"
                    },
                    "auto_create_issues": {
                        "type": "boolean",
                        "default": False,
                        "description": "Automatically create JIRA issues for vulnerabilities"
                    }
                },
                "required": ["jira_url", "username", "api_token", "project_key"]
            }
        )
    
    def initialize(self, config: Dict[str, Any] = None) -> bool:
        """Initialize the plugin."""
        try:
            self.config = config or {}
            
            self.jira_url = self.config.get('jira_url')
            self.username = self.config.get('username')
            self.api_token = self.config.get('api_token')
            self.project_key = self.config.get('project_key')
            self.issue_type = self.config.get('issue_type', 'Bug')
            self.priority_mapping = self.config.get('priority_mapping', {
                'CRITICAL': 'Highest',
                'HIGH': 'High',
                'MEDIUM': 'Medium',
                'LOW': 'Low'
            })
            self.auto_create_issues = self.config.get('auto_create_issues', False)
            
            # Validate required fields
            if not all([self.jira_url, self.username, self.api_token, self.project_key]):
                self.log_error("Missing required JIRA configuration")
                return False
            
            # Test connection
            if not self.connect(self.config):
                self.log_error("Failed to connect to JIRA")
                return False
            
            self.log_info("JIRA Integration Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.disconnect()
        self.log_info("JIRA Integration Plugin cleaned up")
    
    def get_integration_type(self) -> str:
        """Get the type of integration this plugin provides."""
        return "jira_issue_tracking"
    
    def connect(self, config: Dict[str, Any]) -> bool:
        """
        Connect to JIRA.
        
        Args:
            config: Connection configuration
            
        Returns:
            bool: True if connection successful, False otherwise
        """
        try:
            # Test connection by getting project info
            url = f"{self.jira_url}/rest/api/3/project/{self.project_key}"
            auth = (self.username, self.api_token)
            
            response = requests.get(url, auth=auth, timeout=30)
            
            if response.status_code == 200:
                self.connected = True
                self.log_info(f"Connected to JIRA project: {self.project_key}")
                return True
            else:
                self.log_error(f"Failed to connect to JIRA: {response.status_code}")
                return False
                
        except Exception as e:
            self.log_error(f"JIRA connection failed: {str(e)}")
            return False
    
    def disconnect(self) -> None:
        """Disconnect from JIRA."""
        self.connected = False
        self.log_info("Disconnected from JIRA")
    
    def sync_data(self, data: Dict[str, Any]) -> bool:
        """
        Synchronize scan data with JIRA.
        
        Args:
            data: Scan data to synchronize
            
        Returns:
            bool: True if sync successful, False otherwise
        """
        try:
            if not self.connected:
                self.log_error("Not connected to JIRA")
                return False
            
            findings = data.get('findings', [])
            created_issues = []
            
            for finding in findings:
                if self.auto_create_issues or finding.get('severity') in ['CRITICAL', 'HIGH']:
                    issue_key = self.create_issue(finding)
                    if issue_key:
                        created_issues.append(issue_key)
            
            self.log_info(f"Created {len(created_issues)} JIRA issues")
            return True
            
        except Exception as e:
            self.log_error(f"Failed to sync data with JIRA: {str(e)}")
            return False
    
    def create_issue(self, finding: Dict[str, Any]) -> str:
        """
        Create a JIRA issue for a vulnerability finding.
        
        Args:
            finding: Vulnerability finding
            
        Returns:
            str: JIRA issue key or None if failed
        """
        try:
            if not self.connected:
                return None
            
            # Prepare issue data
            issue_data = {
                "fields": {
                    "project": {"key": self.project_key},
                    "summary": f"Security Vulnerability: {finding.get('title', 'Unknown')}",
                    "description": self._format_description(finding),
                    "issuetype": {"name": self.issue_type},
                    "priority": {"name": self.priority_mapping.get(finding.get('severity', 'LOW'), 'Low')},
                    "labels": ["security", "sast-scanner", finding.get('type', 'vulnerability')],
                    "components": [{"name": "Security"}]
                }
            }
            
            # Add custom fields if available
            if 'file_path' in finding:
                issue_data["fields"]["customfield_10001"] = finding['file_path']  # File path field
            
            if 'line_number' in finding:
                issue_data["fields"]["customfield_10002"] = finding['line_number']  # Line number field
            
            # Create issue
            url = f"{self.jira_url}/rest/api/3/issue"
            auth = (self.username, self.api_token)
            
            response = requests.post(
                url,
                json=issue_data,
                auth=auth,
                headers={"Content-Type": "application/json"},
                timeout=30
            )
            
            if response.status_code == 201:
                issue_key = response.json()['key']
                self.log_info(f"Created JIRA issue: {issue_key}")
                return issue_key
            else:
                self.log_error(f"Failed to create JIRA issue: {response.status_code}")
                return None
                
        except Exception as e:
            self.log_error(f"Error creating JIRA issue: {str(e)}")
            return None
    
    def _format_description(self, finding: Dict[str, Any]) -> str:
        """Format finding data for JIRA description."""
        description = f"""
*Security Vulnerability Detected*

*Type:* {finding.get('type', 'Unknown')}
*Severity:* {finding.get('severity', 'Unknown')}
*File:* {finding.get('file_path', 'Unknown')}
*Line:* {finding.get('line_number', 'Unknown')}

*Description:*
{finding.get('description', 'No description available')}

*Recommendation:*
{finding.get('recommendation', 'No recommendation available')}

*Code Snippet:*
{{code}}
{finding.get('code_snippet', 'No code snippet available')}
{{code}}

*Rule:* {finding.get('rule_name', 'Unknown')}
*Utility:* {finding.get('utility', 'Unknown')}

---
*Generated by SAST Scanner*
"""
        return description.strip()
    
    def get_issue_status(self, issue_key: str) -> Dict[str, Any]:
        """
        Get status of a JIRA issue.
        
        Args:
            issue_key: JIRA issue key
            
        Returns:
            Dict[str, Any]: Issue status information
        """
        try:
            if not self.connected:
                return {}
            
            url = f"{self.jira_url}/rest/api/3/issue/{issue_key}"
            auth = (self.username, self.api_token)
            
            response = requests.get(url, auth=auth, timeout=30)
            
            if response.status_code == 200:
                issue_data = response.json()
                return {
                    'key': issue_data['key'],
                    'status': issue_data['fields']['status']['name'],
                    'assignee': issue_data['fields'].get('assignee', {}).get('displayName'),
                    'created': issue_data['fields']['created'],
                    'updated': issue_data['fields']['updated']
                }
            else:
                return {}
                
        except Exception as e:
            self.log_error(f"Error getting JIRA issue status: {str(e)}")
            return {}
    
    def update_issue(self, issue_key: str, updates: Dict[str, Any]) -> bool:
        """
        Update a JIRA issue.
        
        Args:
            issue_key: JIRA issue key
            updates: Updates to apply
            
        Returns:
            bool: True if update successful, False otherwise
        """
        try:
            if not self.connected:
                return False
            
            url = f"{self.jira_url}/rest/api/3/issue/{issue_key}"
            auth = (self.username, self.api_token)
            
            update_data = {"fields": updates}
            
            response = requests.put(
                url,
                json=update_data,
                auth=auth,
                headers={"Content-Type": "application/json"},
                timeout=30
            )
            
            if response.status_code == 204:
                self.log_info(f"Updated JIRA issue: {issue_key}")
                return True
            else:
                self.log_error(f"Failed to update JIRA issue: {response.status_code}")
                return False
                
        except Exception as e:
            self.log_error(f"Error updating JIRA issue: {str(e)}")
            return False

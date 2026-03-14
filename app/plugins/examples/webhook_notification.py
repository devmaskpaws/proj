"""
Example notification plugin for sending notifications via webhook.
"""

import requests
import json
from typing import List, Dict, Any
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import NotificationPlugin


class WebhookNotificationPlugin(NotificationPlugin):
    """
    Plugin for sending notifications via webhook.
    
    This plugin can send scan results and alerts to external systems via HTTP webhooks.
    """
    
    def __init__(self):
        super().__init__()
        self.supported_channels = ['webhook', 'http', 'https']
        self.webhook_url = None
        self.headers = {}
        self.timeout = 30
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="webhook_notification",
            version="1.0.0",
            description="Sends notifications via HTTP webhook",
            author="SAST Scanner Team",
            plugin_type=PluginType.NOTIFICATION,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "webhook_url": {
                        "type": "string",
                        "description": "Webhook URL to send notifications to"
                    },
                    "headers": {
                        "type": "object",
                        "description": "Additional HTTP headers to include"
                    },
                    "timeout": {
                        "type": "integer",
                        "default": 30,
                        "description": "Request timeout in seconds"
                    },
                    "retry_attempts": {
                        "type": "integer",
                        "default": 3,
                        "description": "Number of retry attempts on failure"
                    }
                },
                "required": ["webhook_url"]
            }
        )
    
    def initialize(self, config: Dict[str, Any] = None) -> bool:
        """Initialize the plugin."""
        try:
            self.config = config or {}
            
            self.webhook_url = self.config.get('webhook_url')
            if not self.webhook_url:
                self.log_error("Webhook URL is required")
                return False
            
            self.headers = self.config.get('headers', {})
            self.timeout = self.config.get('timeout', 30)
            self.retry_attempts = self.config.get('retry_attempts', 3)
            
            # Test connection
            if not self.test_connection():
                self.log_error("Failed to connect to webhook URL")
                return False
            
            self.log_info("Webhook Notification Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("Webhook Notification Plugin cleaned up")
    
    def get_supported_channels(self) -> List[str]:
        """Get list of supported notification channels."""
        return self.supported_channels.copy()
    
    def test_connection(self) -> bool:
        """Test the webhook connection."""
        try:
            test_payload = {
                "test": True,
                "message": "Connection test from SAST Scanner",
                "timestamp": "2024-01-01T00:00:00Z"
            }
            
            response = requests.post(
                self.webhook_url,
                json=test_payload,
                headers=self.headers,
                timeout=self.timeout
            )
            
            return response.status_code in [200, 201, 202]
            
        except Exception as e:
            self.log_error(f"Webhook connection test failed: {str(e)}")
            return False
    
    def send_notification(self, message: str, recipients: List[str], options: Dict[str, Any] = None) -> bool:
        """
        Send a notification via webhook.
        
        Args:
            message: Notification message
            recipients: List of recipient identifiers (not used for webhook)
            options: Additional notification options
            
        Returns:
            bool: True if notification sent successfully, False otherwise
        """
        try:
            options = options or {}
            
            # Prepare payload
            payload = {
                "message": message,
                "recipients": recipients,
                "timestamp": options.get('timestamp'),
                "scan_id": options.get('scan_id'),
                "severity": options.get('severity'),
                "vulnerability_count": options.get('vulnerability_count'),
                "scan_results": options.get('scan_results'),
                "metadata": {
                    "plugin_name": self.metadata.name,
                    "plugin_version": self.metadata.version,
                    "notification_type": options.get('notification_type', 'scan_complete')
                }
            }
            
            # Remove None values
            payload = {k: v for k, v in payload.items() if v is not None}
            
            # Send webhook
            for attempt in range(self.retry_attempts):
                try:
                    response = requests.post(
                        self.webhook_url,
                        json=payload,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    if response.status_code in [200, 201, 202]:
                        self.log_info(f"Notification sent successfully (attempt {attempt + 1})")
                        return True
                    else:
                        self.log_warning(f"Webhook returned status {response.status_code} (attempt {attempt + 1})")
                        
                except requests.exceptions.RequestException as e:
                    self.log_warning(f"Webhook request failed (attempt {attempt + 1}): {str(e)}")
                    
                    if attempt == self.retry_attempts - 1:
                        self.log_error(f"All webhook attempts failed: {str(e)}")
                        return False
            
            return False
            
        except Exception as e:
            self.log_error(f"Failed to send webhook notification: {str(e)}")
            return False
    
    def send_scan_complete_notification(self, scan_results: Dict[str, Any]) -> bool:
        """
        Send notification when scan is complete.
        
        Args:
            scan_results: Complete scan results
            
        Returns:
            bool: True if notification sent successfully, False otherwise
        """
        try:
            findings = scan_results.get('findings', [])
            severity_counts = scan_results.get('statistics', {}).get('severity_counts', {})
            
            # Create summary message
            total_findings = len(findings)
            critical_count = severity_counts.get('CRITICAL', 0)
            high_count = severity_counts.get('HIGH', 0)
            
            if critical_count > 0:
                message = f"🚨 CRITICAL: Scan completed with {critical_count} critical vulnerabilities found!"
            elif high_count > 0:
                message = f"⚠️ HIGH: Scan completed with {high_count} high severity vulnerabilities found!"
            elif total_findings > 0:
                message = f"✅ Scan completed with {total_findings} vulnerabilities found."
            else:
                message = "✅ Scan completed - No vulnerabilities found!"
            
            # Prepare options
            options = {
                'scan_id': scan_results.get('scan_info', {}).get('scan_id'),
                'severity': 'CRITICAL' if critical_count > 0 else 'HIGH' if high_count > 0 else 'LOW',
                'vulnerability_count': total_findings,
                'scan_results': scan_results,
                'notification_type': 'scan_complete',
                'timestamp': scan_results.get('scan_info', {}).get('end_time')
            }
            
            return self.send_notification(message, [], options)
            
        except Exception as e:
            self.log_error(f"Failed to send scan complete notification: {str(e)}")
            return False
    
    def send_critical_vulnerability_alert(self, finding: Dict[str, Any]) -> bool:
        """
        Send alert for critical vulnerabilities.
        
        Args:
            finding: Critical vulnerability finding
            
        Returns:
            bool: True if alert sent successfully, False otherwise
        """
        try:
            message = f"🚨 CRITICAL VULNERABILITY DETECTED!\n\n"
            message += f"Type: {finding.get('type', 'Unknown')}\n"
            message += f"File: {finding.get('file_path', 'Unknown')}\n"
            message += f"Line: {finding.get('line_number', 'Unknown')}\n"
            message += f"Description: {finding.get('description', 'No description')}\n"
            message += f"Recommendation: {finding.get('recommendation', 'No recommendation')}"
            
            options = {
                'severity': 'CRITICAL',
                'vulnerability_count': 1,
                'scan_results': {'findings': [finding]},
                'notification_type': 'critical_alert',
                'timestamp': finding.get('timestamp')
            }
            
            return self.send_notification(message, [], options)
            
        except Exception as e:
            self.log_error(f"Failed to send critical vulnerability alert: {str(e)}")
            return False

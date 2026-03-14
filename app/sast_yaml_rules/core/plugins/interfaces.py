"""
Plugin interfaces for different types of plugins.
"""

from abc import abstractmethod
from typing import Dict, Any, List, Optional
from .base import BasePlugin, PluginType


class VulnerabilityDetectorPlugin(BasePlugin):
    """
    Interface for vulnerability detector plugins.
    
    These plugins can detect specific types of vulnerabilities in code.
    """
    
    def __init__(self):
        super().__init__()
        self.supported_languages: List[str] = []
        self.vulnerability_types: List[str] = []
    
    @abstractmethod
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        """
        Detect vulnerabilities in a file.
        
        Args:
            file_path: Path to the file being scanned
            file_content: Content of the file
            language: Programming language of the file
            
        Returns:
            List[Dict[str, Any]]: List of detected vulnerabilities
        """
        pass
    
    @abstractmethod
    def get_supported_languages(self) -> List[str]:
        """
        Get list of supported programming languages.
        
        Returns:
            List[str]: List of supported language codes
        """
        pass
    
    @abstractmethod
    def get_vulnerability_types(self) -> List[str]:
        """
        Get list of vulnerability types this plugin can detect.
        
        Returns:
            List[str]: List of vulnerability type identifiers
        """
        pass
    
    def can_scan_file(self, file_path: str, language: str) -> bool:
        """
        Check if this plugin can scan the given file.
        
        Args:
            file_path: Path to the file
            language: Programming language
            
        Returns:
            bool: True if plugin can scan this file
        """
        return language in self.get_supported_languages()


class CustomRulesPlugin(BasePlugin):
    """
    Interface for custom rules plugins.
    
    These plugins can add custom security rules and patterns.
    """
    
    @abstractmethod
    def get_rules(self) -> List[Dict[str, Any]]:
        """
        Get custom rules defined by this plugin.
        
        Returns:
            List[Dict[str, Any]]: List of custom rules
        """
        pass
    
    @abstractmethod
    def validate_rule(self, rule: Dict[str, Any]) -> bool:
        """
        Validate a custom rule.
        
        Args:
            rule: Rule definition to validate
            
        Returns:
            bool: True if rule is valid, False otherwise
        """
        pass


class ExportPlugin(BasePlugin):
    """
    Interface for export plugins.
    
    These plugins can export scan results in different formats.
    """
    
    @abstractmethod
    def export_results(self, scan_results: Dict[str, Any], output_path: str, options: Dict[str, Any] = None) -> bool:
        """
        Export scan results to a file.
        
        Args:
            scan_results: Scan results to export
            output_path: Path where to save the exported file
            options: Additional export options
            
        Returns:
            bool: True if export successful, False otherwise
        """
        pass
    
    @abstractmethod
    def get_supported_formats(self) -> List[str]:
        """
        Get list of supported export formats.
        
        Returns:
            List[str]: List of supported format identifiers
        """
        pass
    
    @abstractmethod
    def get_file_extension(self, format_name: str) -> str:
        """
        Get file extension for a given format.
        
        Args:
            format_name: Name of the format
            
        Returns:
            str: File extension (e.g., '.json', '.xml')
        """
        pass


class NotificationPlugin(BasePlugin):
    """
    Interface for notification plugins.
    
    These plugins can send notifications about scan results.
    """
    
    @abstractmethod
    def send_notification(self, message: str, recipients: List[str], options: Dict[str, Any] = None) -> bool:
        """
        Send a notification.
        
        Args:
            message: Notification message
            recipients: List of recipient identifiers
            options: Additional notification options
            
        Returns:
            bool: True if notification sent successfully, False otherwise
        """
        pass
    
    @abstractmethod
    def get_supported_channels(self) -> List[str]:
        """
        Get list of supported notification channels.
        
        Returns:
            List[str]: List of supported channel types
        """
        pass
    
    @abstractmethod
    def test_connection(self) -> bool:
        """
        Test the notification channel connection.
        
        Returns:
            bool: True if connection successful, False otherwise
        """
        pass


class IntegrationPlugin(BasePlugin):
    """
    Interface for integration plugins.
    
    These plugins can integrate with external systems and services.
    """
    
    @abstractmethod
    def connect(self, config: Dict[str, Any]) -> bool:
        """
        Connect to the external system.
        
        Args:
            config: Connection configuration
            
        Returns:
            bool: True if connection successful, False otherwise
        """
        pass
    
    @abstractmethod
    def disconnect(self) -> None:
        """
        Disconnect from the external system.
        """
        pass
    
    @abstractmethod
    def sync_data(self, data: Dict[str, Any]) -> bool:
        """
        Synchronize data with the external system.
        
        Args:
            data: Data to synchronize
            
        Returns:
            bool: True if sync successful, False otherwise
        """
        pass
    
    @abstractmethod
    def get_integration_type(self) -> str:
        """
        Get the type of integration this plugin provides.
        
        Returns:
            str: Integration type identifier
        """
        pass

"""
Plugin manager for managing plugin lifecycle and execution.
"""

from typing import Dict, List, Optional, Any, Type
from datetime import datetime

from .base import BasePlugin, PluginType, PluginStatus, PluginError
from .registry import PluginRegistry
from .loader import PluginLoader
from .interfaces import (
    VulnerabilityDetectorPlugin,
    CustomRulesPlugin,
    ExportPlugin,
    NotificationPlugin,
    IntegrationPlugin
)


class PluginManager:
    """
    Manager for plugin lifecycle and execution.
    
    This class manages the loading, initialization, execution, and cleanup of plugins.
    """
    
    def __init__(self):
        self.registry = PluginRegistry()
        self.loader = PluginLoader(self.registry)
        self.active_plugins: Dict[str, BasePlugin] = {}
        self.plugin_configs: Dict[str, Dict[str, Any]] = {}
        self.logger = None
    
    def set_logger(self, logger):
        """Set logger instance for the plugin manager."""
        self.logger = logger
        self.loader.registry = self.registry
    
    def add_plugin_directory(self, directory: str) -> None:
        """
        Add a directory to search for plugins.
        
        Args:
            directory: Directory path to add
        """
        self.loader.add_plugin_directory(directory)
    
    def load_plugin(self, plugin_name: str, config: Dict[str, Any] = None) -> bool:
        """
        Load and initialize a plugin.
        
        Args:
            plugin_name: Name of the plugin to load
            config: Plugin configuration
            
        Returns:
            bool: True if plugin loaded successfully, False otherwise
        """
        try:
            # Check if plugin is registered
            if not self.registry.is_plugin_registered(plugin_name):
                self._log_error(f"Plugin '{plugin_name}' is not registered")
                return False
            
            # Check if plugin is already active
            if plugin_name in self.active_plugins:
                self._log_warning(f"Plugin '{plugin_name}' is already active")
                return True
            
            # Get plugin class and metadata
            plugin_class = self.registry.get_plugin_class(plugin_name)
            metadata = self.registry.get_plugin_metadata(plugin_name)
            
            if not plugin_class or not metadata:
                self._log_error(f"Could not get plugin class or metadata for '{plugin_name}'")
                return False
            
            # Create plugin instance
            plugin_instance = plugin_class()
            plugin_instance.set_logger(self.logger)
            
            # Set configuration
            if config is None:
                config = self.plugin_configs.get(plugin_name, {})
            
            # Validate configuration
            if not plugin_instance.validate_config(config):
                self._log_error(f"Invalid configuration for plugin '{plugin_name}'")
                return False
            
            # Initialize plugin
            if not plugin_instance.initialize(config):
                self._log_error(f"Failed to initialize plugin '{plugin_name}'")
                return False
            
            # Store active plugin
            self.active_plugins[plugin_name] = plugin_instance
            self.plugin_configs[plugin_name] = config
            plugin_instance.status = PluginStatus.LOADED
            
            self._log_info(f"Plugin '{plugin_name}' loaded successfully")
            return True
            
        except Exception as e:
            self._log_error(f"Error loading plugin '{plugin_name}': {str(e)}")
            return False
    
    def unload_plugin(self, plugin_name: str) -> bool:
        """
        Unload a plugin.
        
        Args:
            plugin_name: Name of the plugin to unload
            
        Returns:
            bool: True if plugin unloaded successfully, False otherwise
        """
        try:
            if plugin_name not in self.active_plugins:
                self._log_warning(f"Plugin '{plugin_name}' is not active")
                return True
            
            plugin_instance = self.active_plugins[plugin_name]
            
            # Cleanup plugin
            plugin_instance.cleanup()
            plugin_instance.status = PluginStatus.UNLOADED
            
            # Remove from active plugins
            del self.active_plugins[plugin_name]
            
            self._log_info(f"Plugin '{plugin_name}' unloaded successfully")
            return True
            
        except Exception as e:
            self._log_error(f"Error unloading plugin '{plugin_name}': {str(e)}")
            return False
    
    def reload_plugin(self, plugin_name: str, config: Dict[str, Any] = None) -> bool:
        """
        Reload a plugin.
        
        Args:
            plugin_name: Name of the plugin to reload
            config: New plugin configuration
            
        Returns:
            bool: True if plugin reloaded successfully, False otherwise
        """
        # Unload first
        self.unload_plugin(plugin_name)
        
        # Load with new config
        return self.load_plugin(plugin_name, config)
    
    def get_active_plugin(self, plugin_name: str) -> Optional[BasePlugin]:
        """
        Get an active plugin instance.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            BasePlugin: Plugin instance or None if not active
        """
        return self.active_plugins.get(plugin_name)
    
    def get_vulnerability_detectors(self) -> List[VulnerabilityDetectorPlugin]:
        """
        Get all active vulnerability detector plugins.
        
        Returns:
            List[VulnerabilityDetectorPlugin]: List of active vulnerability detector plugins
        """
        detectors = []
        for plugin_name in self.registry.get_vulnerability_detectors():
            if plugin_name in self.active_plugins:
                plugin = self.active_plugins[plugin_name]
                if isinstance(plugin, VulnerabilityDetectorPlugin):
                    detectors.append(plugin)
        return detectors
    
    def get_custom_rules_plugins(self) -> List[CustomRulesPlugin]:
        """
        Get all active custom rules plugins.
        
        Returns:
            List[CustomRulesPlugin]: List of active custom rules plugins
        """
        plugins = []
        for plugin_name in self.registry.get_custom_rules_plugins():
            if plugin_name in self.active_plugins:
                plugin = self.active_plugins[plugin_name]
                if isinstance(plugin, CustomRulesPlugin):
                    plugins.append(plugin)
        return plugins
    
    def get_export_plugins(self) -> List[ExportPlugin]:
        """
        Get all active export plugins.
        
        Returns:
            List[ExportPlugin]: List of active export plugins
        """
        plugins = []
        for plugin_name in self.registry.get_export_plugins():
            if plugin_name in self.active_plugins:
                plugin = self.active_plugins[plugin_name]
                if isinstance(plugin, ExportPlugin):
                    plugins.append(plugin)
        return plugins
    
    def get_notification_plugins(self) -> List[NotificationPlugin]:
        """
        Get all active notification plugins.
        
        Returns:
            List[NotificationPlugin]: List of active notification plugins
        """
        plugins = []
        for plugin_name in self.registry.get_notification_plugins():
            if plugin_name in self.active_plugins:
                plugin = self.active_plugins[plugin_name]
                if isinstance(plugin, NotificationPlugin):
                    plugins.append(plugin)
        return plugins
    
    def get_integration_plugins(self) -> List[IntegrationPlugin]:
        """
        Get all active integration plugins.
        
        Returns:
            List[IntegrationPlugin]: List of active integration plugins
        """
        plugins = []
        for plugin_name in self.registry.get_integration_plugins():
            if plugin_name in self.active_plugins:
                plugin = self.active_plugins[plugin_name]
                if isinstance(plugin, IntegrationPlugin):
                    plugins.append(plugin)
        return plugins
    
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        """
        Run vulnerability detection using all active detector plugins.
        
        Args:
            file_path: Path to the file being scanned
            file_content: Content of the file
            language: Programming language of the file
            
        Returns:
            List[Dict[str, Any]]: List of detected vulnerabilities
        """
        vulnerabilities = []
        
        for detector in self.get_vulnerability_detectors():
            try:
                if detector.can_scan_file(file_path, language):
                    findings = detector.detect_vulnerabilities(file_path, file_content, language)
                    vulnerabilities.extend(findings)
            except Exception as e:
                self._log_error(f"Error in vulnerability detector {detector.metadata.name}: {str(e)}")
        
        return vulnerabilities
    
    def get_custom_rules(self) -> List[Dict[str, Any]]:
        """
        Get all custom rules from active plugins.
        
        Returns:
            List[Dict[str, Any]]: List of custom rules
        """
        rules = []
        
        for plugin in self.get_custom_rules_plugins():
            try:
                plugin_rules = plugin.get_rules()
                rules.extend(plugin_rules)
            except Exception as e:
                self._log_error(f"Error getting rules from {plugin.metadata.name}: {str(e)}")
        
        return rules
    
    def export_results(self, format_name: str, scan_results: Dict[str, Any], output_path: str, options: Dict[str, Any] = None) -> bool:
        """
        Export scan results using a specific export plugin.
        
        Args:
            format_name: Name of the export format
            scan_results: Scan results to export
            output_path: Path where to save the exported file
            options: Additional export options
            
        Returns:
            bool: True if export successful, False otherwise
        """
        for plugin in self.get_export_plugins():
            try:
                if format_name in plugin.get_supported_formats():
                    return plugin.export_results(scan_results, output_path, options)
            except Exception as e:
                self._log_error(f"Error exporting with {plugin.metadata.name}: {str(e)}")
        
        return False
    
    def send_notification(self, channel: str, message: str, recipients: List[str], options: Dict[str, Any] = None) -> bool:
        """
        Send notification using a specific notification plugin.
        
        Args:
            channel: Notification channel
            message: Notification message
            recipients: List of recipients
            options: Additional notification options
            
        Returns:
            bool: True if notification sent successfully, False otherwise
        """
        for plugin in self.get_notification_plugins():
            try:
                if channel in plugin.get_supported_channels():
                    return plugin.send_notification(message, recipients, options)
            except Exception as e:
                self._log_error(f"Error sending notification with {plugin.metadata.name}: {str(e)}")
        
        return False
    
    def get_plugin_status(self, plugin_name: str) -> Optional[PluginStatus]:
        """
        Get status of a plugin.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            PluginStatus: Plugin status or None if not found
        """
        if plugin_name in self.active_plugins:
            return self.active_plugins[plugin_name].status
        return None
    
    def get_all_plugin_status(self) -> Dict[str, PluginStatus]:
        """
        Get status of all plugins.
        
        Returns:
            Dict[str, PluginStatus]: Dictionary mapping plugin names to their status
        """
        status = {}
        
        # Active plugins
        for plugin_name, plugin in self.active_plugins.items():
            status[plugin_name] = plugin.status
        
        # Registered but not active plugins
        for plugin_name in self.registry.get_all_plugins():
            if plugin_name not in status:
                status[plugin_name] = PluginStatus.UNLOADED
        
        return status
    
    def shutdown(self) -> None:
        """
        Shutdown the plugin manager and cleanup all plugins.
        """
        for plugin_name in list(self.active_plugins.keys()):
            self.unload_plugin(plugin_name)
        
        self._log_info("Plugin manager shutdown complete")
    
    def _log_info(self, message: str):
        """Log info message."""
        if self.logger:
            self.logger.info(f"[PluginManager] {message}")
    
    def _log_error(self, message: str):
        """Log error message."""
        if self.logger:
            self.logger.error(f"[PluginManager] {message}")
    
    def _log_warning(self, message: str):
        """Log warning message."""
        if self.logger:
            self.logger.warning(f"[PluginManager] {message}")

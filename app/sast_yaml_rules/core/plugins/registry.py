"""
Plugin registry for managing available plugins.
"""

from typing import Dict, List, Optional, Type, Any
from .base import BasePlugin, PluginType, PluginMetadata, PluginStatus
from .interfaces import (
    VulnerabilityDetectorPlugin,
    CustomRulesPlugin,
    ExportPlugin,
    NotificationPlugin,
    IntegrationPlugin
)


class PluginRegistry:
    """
    Registry for managing available plugins.
    
    This class maintains a registry of all available plugins and provides
    methods to query and manage them.
    """
    
    def __init__(self):
        self._plugins: Dict[str, Type[BasePlugin]] = {}
        self._metadata: Dict[str, PluginMetadata] = {}
        self._plugin_types: Dict[PluginType, List[str]] = {
            plugin_type: [] for plugin_type in PluginType
        }
    
    def register_plugin(self, plugin_class: Type[BasePlugin], metadata: PluginMetadata) -> None:
        """
        Register a plugin class with its metadata.
        
        Args:
            plugin_class: Plugin class to register
            metadata: Plugin metadata
        """
        plugin_name = metadata.name
        
        if plugin_name in self._plugins:
            raise ValueError(f"Plugin '{plugin_name}' is already registered")
        
        self._plugins[plugin_name] = plugin_class
        self._metadata[plugin_name] = metadata
        self._plugin_types[metadata.plugin_type].append(plugin_name)
    
    def unregister_plugin(self, plugin_name: str) -> None:
        """
        Unregister a plugin.
        
        Args:
            plugin_name: Name of the plugin to unregister
        """
        if plugin_name not in self._plugins:
            return
        
        metadata = self._metadata[plugin_name]
        plugin_type = metadata.plugin_type
        
        del self._plugins[plugin_name]
        del self._metadata[plugin_name]
        self._plugin_types[plugin_type].remove(plugin_name)
    
    def get_plugin_class(self, plugin_name: str) -> Optional[Type[BasePlugin]]:
        """
        Get plugin class by name.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            Type[BasePlugin]: Plugin class or None if not found
        """
        return self._plugins.get(plugin_name)
    
    def get_plugin_metadata(self, plugin_name: str) -> Optional[PluginMetadata]:
        """
        Get plugin metadata by name.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            PluginMetadata: Plugin metadata or None if not found
        """
        return self._metadata.get(plugin_name)
    
    def get_plugins_by_type(self, plugin_type: PluginType) -> List[str]:
        """
        Get list of plugin names by type.
        
        Args:
            plugin_type: Type of plugins to get
            
        Returns:
            List[str]: List of plugin names
        """
        return self._plugin_types.get(plugin_type, []).copy()
    
    def get_all_plugins(self) -> List[str]:
        """
        Get list of all registered plugin names.
        
        Returns:
            List[str]: List of all plugin names
        """
        return list(self._plugins.keys())
    
    def get_vulnerability_detectors(self) -> List[str]:
        """
        Get list of vulnerability detector plugin names.
        
        Returns:
            List[str]: List of vulnerability detector plugin names
        """
        return self.get_plugins_by_type(PluginType.VULNERABILITY_DETECTOR)
    
    def get_custom_rules_plugins(self) -> List[str]:
        """
        Get list of custom rules plugin names.
        
        Returns:
            List[str]: List of custom rules plugin names
        """
        return self.get_plugins_by_type(PluginType.CUSTOM_RULES)
    
    def get_export_plugins(self) -> List[str]:
        """
        Get list of export plugin names.
        
        Returns:
            List[str]: List of export plugin names
        """
        return self.get_plugins_by_type(PluginType.EXPORT)
    
    def get_notification_plugins(self) -> List[str]:
        """
        Get list of notification plugin names.
        
        Returns:
            List[str]: List of notification plugin names
        """
        return self.get_plugins_by_type(PluginType.NOTIFICATION)
    
    def get_integration_plugins(self) -> List[str]:
        """
        Get list of integration plugin names.
        
        Returns:
            List[str]: List of integration plugin names
        """
        return self.get_plugins_by_type(PluginType.INTEGRATION)
    
    def is_plugin_registered(self, plugin_name: str) -> bool:
        """
        Check if a plugin is registered.
        
        Args:
            plugin_name: Name of the plugin to check
            
        Returns:
            bool: True if plugin is registered, False otherwise
        """
        return plugin_name in self._plugins
    
    def get_plugin_dependencies(self, plugin_name: str) -> List[str]:
        """
        Get dependencies for a plugin.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            List[str]: List of dependency plugin names
        """
        metadata = self._metadata.get(plugin_name)
        if metadata:
            return metadata.dependencies
        return []
    
    def validate_dependencies(self, plugin_name: str) -> bool:
        """
        Validate that all plugin dependencies are available.
        
        Args:
            plugin_name: Name of the plugin to validate
            
        Returns:
            bool: True if all dependencies are available, False otherwise
        """
        dependencies = self.get_plugin_dependencies(plugin_name)
        for dep in dependencies:
            if not self.is_plugin_registered(dep):
                return False
        return True
    
    def get_plugin_info(self, plugin_name: str) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive plugin information.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            Dict[str, Any]: Plugin information or None if not found
        """
        if plugin_name not in self._plugins:
            return None
        
        metadata = self._metadata[plugin_name]
        plugin_class = self._plugins[plugin_name]
        
        return {
            'name': metadata.name,
            'version': metadata.version,
            'description': metadata.description,
            'author': metadata.author,
            'type': metadata.plugin_type.value,
            'dependencies': metadata.dependencies,
            'config_schema': metadata.config_schema,
            'class': plugin_class.__name__,
            'module': plugin_class.__module__,
            'created_at': metadata.created_at.isoformat() if metadata.created_at else None,
            'updated_at': metadata.updated_at.isoformat() if metadata.updated_at else None
        }
    
    def get_registry_summary(self) -> Dict[str, Any]:
        """
        Get summary of the plugin registry.
        
        Returns:
            Dict[str, Any]: Registry summary
        """
        return {
            'total_plugins': len(self._plugins),
            'plugins_by_type': {
                plugin_type.value: len(plugins) 
                for plugin_type, plugins in self._plugin_types.items()
            },
            'all_plugins': self.get_all_plugins()
        }

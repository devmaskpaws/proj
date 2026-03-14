"""
Plugin loader for loading plugins from files and directories.
"""

import os
import sys
import importlib
import importlib.util
from typing import Dict, List, Optional, Type, Any
from pathlib import Path

from .base import BasePlugin, PluginMetadata, PluginType, PluginLoadError, PluginDependencyError
from .registry import PluginRegistry


class PluginLoader:
    """
    Loader for loading plugins from files and directories.
    
    This class handles the discovery and loading of plugins from various sources.
    """
    
    def __init__(self, registry: PluginRegistry):
        self.registry = registry
        self.loaded_modules: Dict[str, Any] = {}
        self.plugin_directories: List[str] = []
    
    def add_plugin_directory(self, directory: str) -> None:
        """
        Add a directory to search for plugins.
        
        Args:
            directory: Directory path to add
        """
        if os.path.exists(directory) and os.path.isdir(directory):
            self.plugin_directories.append(directory)
    
    def load_plugin_from_file(self, file_path: str) -> Optional[str]:
        """
        Load a plugin from a Python file.
        
        Args:
            file_path: Path to the plugin file
            
        Returns:
            str: Name of the loaded plugin or None if failed
        """
        try:
            # Load the module
            module_name = f"plugin_{os.path.basename(file_path).replace('.py', '')}"
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            
            if spec is None or spec.loader is None:
                raise PluginLoadError(f"Could not load plugin from {file_path}")
            
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
            
            # Find plugin class
            plugin_class = self._find_plugin_class(module)
            if plugin_class is None:
                raise PluginLoadError(f"No plugin class found in {file_path}")
            
            # Get metadata
            metadata = self._get_plugin_metadata(plugin_class)
            if metadata is None:
                raise PluginLoadError(f"No metadata found for plugin in {file_path}")
            
            # Validate dependencies
            if not self.registry.validate_dependencies(metadata.name):
                raise PluginDependencyError(f"Dependencies not met for plugin {metadata.name}")
            
            # Register plugin
            self.registry.register_plugin(plugin_class, metadata)
            self.loaded_modules[metadata.name] = module
            
            return metadata.name
            
        except Exception as e:
            raise PluginLoadError(f"Failed to load plugin from {file_path}: {str(e)}")
    
    def load_plugins_from_directory(self, directory: str) -> List[str]:
        """
        Load all plugins from a directory.
        
        Args:
            directory: Directory path to scan
            
        Returns:
            List[str]: List of loaded plugin names
        """
        loaded_plugins = []
        
        if not os.path.exists(directory) or not os.path.isdir(directory):
            return loaded_plugins
        
        for file_name in os.listdir(directory):
            if file_name.endswith('.py') and not file_name.startswith('__'):
                file_path = os.path.join(directory, file_path)
                try:
                    plugin_name = self.load_plugin_from_file(file_path)
                    if plugin_name:
                        loaded_plugins.append(plugin_name)
                except PluginLoadError as e:
                    print(f"Warning: Failed to load plugin {file_name}: {e}")
        
        return loaded_plugins
    
    def load_all_plugins(self) -> List[str]:
        """
        Load all plugins from registered directories.
        
        Returns:
            List[str]: List of loaded plugin names
        """
        loaded_plugins = []
        
        for directory in self.plugin_directories:
            plugins = self.load_plugins_from_directory(directory)
            loaded_plugins.extend(plugins)
        
        return loaded_plugins
    
    def reload_plugin(self, plugin_name: str) -> bool:
        """
        Reload a plugin.
        
        Args:
            plugin_name: Name of the plugin to reload
            
        Returns:
            bool: True if reload successful, False otherwise
        """
        if plugin_name not in self.loaded_modules:
            return False
        
        try:
            module = self.loaded_modules[plugin_name]
            importlib.reload(module)
            
            # Re-register plugin
            plugin_class = self._find_plugin_class(module)
            if plugin_class:
                metadata = self._get_plugin_metadata(plugin_class)
                if metadata:
                    self.registry.unregister_plugin(plugin_name)
                    self.registry.register_plugin(plugin_class, metadata)
                    return True
            
            return False
            
        except Exception:
            return False
    
    def unload_plugin(self, plugin_name: str) -> bool:
        """
        Unload a plugin.
        
        Args:
            plugin_name: Name of the plugin to unload
            
        Returns:
            bool: True if unload successful, False otherwise
        """
        if plugin_name not in self.loaded_modules:
            return False
        
        try:
            # Unregister from registry
            self.registry.unregister_plugin(plugin_name)
            
            # Remove from loaded modules
            del self.loaded_modules[plugin_name]
            
            return True
            
        except Exception:
            return False
    
    def _find_plugin_class(self, module: Any) -> Optional[Type[BasePlugin]]:
        """
        Find plugin class in a module.
        
        Args:
            module: Module to search
            
        Returns:
            Type[BasePlugin]: Plugin class or None if not found
        """
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if (isinstance(attr, type) and 
                issubclass(attr, BasePlugin) and 
                attr != BasePlugin):
                return attr
        
        return None
    
    def _get_plugin_metadata(self, plugin_class: Type[BasePlugin]) -> Optional[PluginMetadata]:
        """
        Get metadata from a plugin class.
        
        Args:
            plugin_class: Plugin class
            
        Returns:
            PluginMetadata: Plugin metadata or None if not found
        """
        try:
            # Create temporary instance to get metadata
            temp_instance = plugin_class()
            metadata = temp_instance.get_metadata()
            return metadata
        except Exception:
            return None
    
    def get_plugin_file_path(self, plugin_name: str) -> Optional[str]:
        """
        Get file path for a loaded plugin.
        
        Args:
            plugin_name: Name of the plugin
            
        Returns:
            str: File path or None if not found
        """
        if plugin_name not in self.loaded_modules:
            return None
        
        module = self.loaded_modules[plugin_name]
        if hasattr(module, '__file__'):
            return module.__file__
        
        return None
    
    def scan_for_plugins(self, directory: str) -> List[Dict[str, Any]]:
        """
        Scan directory for potential plugins without loading them.
        
        Args:
            directory: Directory to scan
            
        Returns:
            List[Dict[str, Any]]: List of plugin information
        """
        plugins_info = []
        
        if not os.path.exists(directory) or not os.path.isdir(directory):
            return plugins_info
        
        for file_name in os.listdir(directory):
            if file_name.endswith('.py') and not file_name.startswith('__'):
                file_path = os.path.join(directory, file_name)
                try:
                    # Try to load metadata without executing the plugin
                    spec = importlib.util.spec_from_file_location(f"temp_{file_name}", file_path)
                    if spec and spec.loader:
                        module = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(module)
                        
                        plugin_class = self._find_plugin_class(module)
                        if plugin_class:
                            metadata = self._get_plugin_metadata(plugin_class)
                            if metadata:
                                plugins_info.append({
                                    'name': metadata.name,
                                    'version': metadata.version,
                                    'description': metadata.description,
                                    'author': metadata.author,
                                    'type': metadata.plugin_type.value,
                                    'file_path': file_path,
                                    'dependencies': metadata.dependencies
                                })
                except Exception:
                    # Skip files that can't be loaded
                    continue
        
        return plugins_info

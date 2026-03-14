"""
Base plugin classes and enums for the SAST Scanner plugin system.
"""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from datetime import datetime


class PluginType(Enum):
    """Types of plugins supported by the system."""
    VULNERABILITY_DETECTOR = "vulnerability_detector"
    CUSTOM_RULES = "custom_rules"
    EXPORT = "export"
    NOTIFICATION = "notification"
    INTEGRATION = "integration"


class PluginStatus(Enum):
    """Status of a plugin."""
    LOADED = "loaded"
    ERROR = "error"
    DISABLED = "disabled"
    UNLOADED = "unloaded"


@dataclass
class PluginMetadata:
    """Metadata for a plugin."""
    name: str
    version: str
    description: str
    author: str
    plugin_type: PluginType
    dependencies: List[str]
    config_schema: Optional[Dict[str, Any]] = None
    created_at: datetime = None
    updated_at: datetime = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now()
        if self.updated_at is None:
            self.updated_at = datetime.now()


class BasePlugin(ABC):
    """
    Base class for all SAST Scanner plugins.
    
    All plugins must inherit from this class and implement the required methods.
    """
    
    def __init__(self):
        self.metadata: Optional[PluginMetadata] = None
        self.status: PluginStatus = PluginStatus.UNLOADED
        self.config: Dict[str, Any] = {}
        self.logger = None
        
    @abstractmethod
    def get_metadata(self) -> PluginMetadata:
        """
        Return plugin metadata.
        
        Returns:
            PluginMetadata: Plugin metadata including name, version, description, etc.
        """
        pass
    
    @abstractmethod
    def initialize(self, config: Dict[str, Any] = None) -> bool:
        """
        Initialize the plugin with configuration.
        
        Args:
            config: Plugin configuration dictionary
            
        Returns:
            bool: True if initialization successful, False otherwise
        """
        pass
    
    @abstractmethod
    def cleanup(self) -> None:
        """
        Clean up plugin resources.
        Called when plugin is unloaded or system shuts down.
        """
        pass
    
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """
        Validate plugin configuration.
        
        Args:
            config: Configuration to validate
            
        Returns:
            bool: True if configuration is valid, False otherwise
        """
        if not self.metadata or not self.metadata.config_schema:
            return True
            
        # Basic validation - can be extended by plugins
        required_fields = self.metadata.config_schema.get('required', [])
        for field in required_fields:
            if field not in config:
                return False
                
        return True
    
    def get_config_schema(self) -> Dict[str, Any]:
        """
        Get configuration schema for this plugin.
        
        Returns:
            Dict[str, Any]: JSON schema for plugin configuration
        """
        if self.metadata and self.metadata.config_schema:
            return self.metadata.config_schema
        return {}
    
    def set_logger(self, logger):
        """Set logger instance for the plugin."""
        self.logger = logger
    
    def log_info(self, message: str):
        """Log info message."""
        if self.logger:
            self.logger.info(f"[{self.metadata.name}] {message}")
    
    def log_error(self, message: str):
        """Log error message."""
        if self.logger:
            self.logger.error(f"[{self.metadata.name}] {message}")
    
    def log_warning(self, message: str):
        """Log warning message."""
        if self.logger:
            self.logger.warning(f"[{self.metadata.name}] {message}")
    
    def log_debug(self, message: str):
        """Log debug message."""
        if self.logger:
            self.logger.debug(f"[{self.metadata.name}] {message}")


class PluginError(Exception):
    """Base exception for plugin-related errors."""
    pass


class PluginLoadError(PluginError):
    """Exception raised when plugin fails to load."""
    pass


class PluginConfigError(PluginError):
    """Exception raised when plugin configuration is invalid."""
    pass


class PluginDependencyError(PluginError):
    """Exception raised when plugin dependencies are not met."""
    pass

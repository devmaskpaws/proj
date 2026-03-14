"""
SAST Scanner Plugin System

This module provides a plugin architecture for extending SAST Scanner functionality.
Plugins can add new vulnerability detectors, custom rules, export formats, and more.
"""

from .base import BasePlugin, PluginType, PluginStatus
from .manager import PluginManager
from .registry import PluginRegistry
from .loader import PluginLoader
from .interfaces import (
    VulnerabilityDetectorPlugin,
    CustomRulesPlugin,
    ExportPlugin,
    NotificationPlugin,
    IntegrationPlugin
)

__all__ = [
    'BasePlugin',
    'PluginType', 
    'PluginStatus',
    'PluginManager',
    'PluginRegistry',
    'PluginLoader',
    'VulnerabilityDetectorPlugin',
    'CustomRulesPlugin',
    'ExportPlugin',
    'NotificationPlugin',
    'IntegrationPlugin'
]

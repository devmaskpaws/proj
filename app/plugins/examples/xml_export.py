"""
Example export plugin for exporting scan results to XML format.
"""

import xml.etree.ElementTree as ET
from typing import List, Dict, Any
from datetime import datetime
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import ExportPlugin


class XMLExportPlugin(ExportPlugin):
    """
    Plugin for exporting scan results to XML format.
    
    This plugin exports scan results in a structured XML format suitable for
    integration with other security tools and systems.
    """
    
    def __init__(self):
        super().__init__()
        self.supported_formats = ['xml']
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="xml_export",
            version="1.0.0",
            description="Exports scan results to XML format",
            author="SAST Scanner Team",
            plugin_type=PluginType.EXPORT,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "include_code_snippets": {
                        "type": "boolean",
                        "default": True
                    },
                    "include_metadata": {
                        "type": "boolean",
                        "default": True
                    },
                    "indent_output": {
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
            self.include_code_snippets = self.config.get('include_code_snippets', True)
            self.include_metadata = self.config.get('include_metadata', True)
            self.indent_output = self.config.get('indent_output', True)
            
            self.log_info("XML Export Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("XML Export Plugin cleaned up")
    
    def get_supported_formats(self) -> List[str]:
        """Get list of supported export formats."""
        return self.supported_formats.copy()
    
    def get_file_extension(self, format_name: str) -> str:
        """Get file extension for a given format."""
        if format_name == 'xml':
            return '.xml'
        return ''
    
    def export_results(self, scan_results: Dict[str, Any], output_path: str, options: Dict[str, Any] = None) -> bool:
        """
        Export scan results to XML file.
        
        Args:
            scan_results: Scan results to export
            output_path: Path where to save the exported file
            options: Additional export options
            
        Returns:
            bool: True if export successful, False otherwise
        """
        try:
            # Create root element
            root = ET.Element('sast_scan_results')
            
            # Add scan metadata
            if self.include_metadata:
                self._add_scan_metadata(root, scan_results)
            
            # Add findings
            findings_element = ET.SubElement(root, 'findings')
            findings = scan_results.get('findings', [])
            
            for finding in findings:
                self._add_finding_element(findings_element, finding)
            
            # Add statistics
            if 'statistics' in scan_results:
                self._add_statistics(root, scan_results['statistics'])
            
            # Create tree and write to file
            tree = ET.ElementTree(root)
            
            if self.indent_output:
                self._indent_xml(root)
            
            tree.write(output_path, encoding='utf-8', xml_declaration=True)
            
            self.log_info(f"Scan results exported to {output_path}")
            return True
            
        except Exception as e:
            self.log_error(f"Failed to export results to XML: {str(e)}")
            return False
    
    def _add_scan_metadata(self, root: ET.Element, scan_results: Dict[str, Any]):
        """Add scan metadata to XML."""
        metadata_element = ET.SubElement(root, 'scan_metadata')
        
        # Basic scan info
        scan_info = scan_results.get('scan_info', {})
        ET.SubElement(metadata_element, 'scan_id').text = str(scan_info.get('scan_id', ''))
        ET.SubElement(metadata_element, 'scan_type').text = scan_info.get('scan_type', '')
        ET.SubElement(metadata_element, 'scan_status').text = scan_info.get('status', '')
        ET.SubElement(metadata_element, 'start_time').text = scan_info.get('start_time', '')
        ET.SubElement(metadata_element, 'end_time').text = scan_info.get('end_time', '')
        ET.SubElement(metadata_element, 'duration').text = str(scan_info.get('duration', 0))
        
        # Target info
        target_info = scan_results.get('target_info', {})
        target_element = ET.SubElement(metadata_element, 'target')
        ET.SubElement(target_element, 'path').text = target_info.get('path', '')
        ET.SubElement(target_element, 'files_scanned').text = str(target_info.get('files_scanned', 0))
        ET.SubElement(target_element, 'languages').text = ', '.join(target_info.get('languages', []))
        
        # Scanner info
        scanner_info = scan_results.get('scanner_info', {})
        scanner_element = ET.SubElement(metadata_element, 'scanner')
        ET.SubElement(scanner_element, 'version').text = scanner_info.get('version', '')
        ET.SubElement(scanner_element, 'rules_count').text = str(scanner_info.get('rules_count', 0))
        ET.SubElement(scanner_element, 'plugins_count').text = str(scanner_info.get('plugins_count', 0))
    
    def _add_finding_element(self, parent: ET.Element, finding: Dict[str, Any]):
        """Add a finding element to XML."""
        finding_element = ET.SubElement(parent, 'finding')
        
        # Basic finding info
        ET.SubElement(finding_element, 'id').text = str(finding.get('id', ''))
        ET.SubElement(finding_element, 'type').text = finding.get('type', '')
        ET.SubElement(finding_element, 'severity').text = finding.get('severity', '')
        ET.SubElement(finding_element, 'title').text = finding.get('title', '')
        ET.SubElement(finding_element, 'description').text = finding.get('description', '')
        ET.SubElement(finding_element, 'recommendation').text = finding.get('recommendation', '')
        
        # Location info
        location_element = ET.SubElement(finding_element, 'location')
        ET.SubElement(location_element, 'file_path').text = finding.get('file_path', '')
        ET.SubElement(location_element, 'line_number').text = str(finding.get('line_number', 0))
        ET.SubElement(location_element, 'column_number').text = str(finding.get('column_number', 0))
        
        # Code info
        if self.include_code_snippets:
            code_element = ET.SubElement(finding_element, 'code')
            ET.SubElement(code_element, 'line_content').text = finding.get('line_content', '')
            ET.SubElement(code_element, 'code_snippet').text = finding.get('code_snippet', '')
        
        # Rule info
        rule_element = ET.SubElement(finding_element, 'rule')
        ET.SubElement(rule_element, 'name').text = finding.get('rule_name', '')
        ET.SubElement(rule_element, 'utility').text = finding.get('utility', '')
        
        # Plugin info
        if 'plugin_name' in finding:
            plugin_element = ET.SubElement(finding_element, 'plugin')
            ET.SubElement(plugin_element, 'name').text = finding.get('plugin_name', '')
            ET.SubElement(plugin_element, 'version').text = finding.get('plugin_version', '')
        
        # Additional metadata
        if 'confidence' in finding:
            ET.SubElement(finding_element, 'confidence').text = str(finding.get('confidence', 0))
        
        if 'tags' in finding:
            tags_element = ET.SubElement(finding_element, 'tags')
            for tag in finding.get('tags', []):
                ET.SubElement(tags_element, 'tag').text = tag
    
    def _add_statistics(self, root: ET.Element, statistics: Dict[str, Any]):
        """Add statistics to XML."""
        stats_element = ET.SubElement(root, 'statistics')
        
        # Severity counts
        severity_counts = statistics.get('severity_counts', {})
        severity_element = ET.SubElement(stats_element, 'severity_counts')
        for severity, count in severity_counts.items():
            ET.SubElement(severity_element, severity.lower()).text = str(count)
        
        # Language counts
        language_counts = statistics.get('language_counts', {})
        language_element = ET.SubElement(stats_element, 'language_counts')
        for language, count in language_counts.items():
            lang_elem = ET.SubElement(language_element, 'language')
            ET.SubElement(lang_elem, 'name').text = language
            ET.SubElement(lang_elem, 'count').text = str(count)
        
        # Vulnerability type counts
        vuln_type_counts = statistics.get('vulnerability_type_counts', {})
        vuln_type_element = ET.SubElement(stats_element, 'vulnerability_type_counts')
        for vuln_type, count in vuln_type_counts.items():
            vuln_elem = ET.SubElement(vuln_type_element, 'vulnerability_type')
            ET.SubElement(vuln_elem, 'type').text = vuln_type
            ET.SubElement(vuln_elem, 'count').text = str(count)
    
    def _indent_xml(self, elem: ET.Element, level: int = 0):
        """Add indentation to XML elements for better readability."""
        indent = "\n" + level * "  "
        if len(elem):
            if not elem.text or not elem.text.strip():
                elem.text = indent + "  "
            if not elem.tail or not elem.tail.strip():
                elem.tail = indent
            for child in elem:
                self._indent_xml(child, level + 1)
            if not child.tail or not child.tail.strip():
                child.tail = indent
        else:
            if level and (not elem.tail or not elem.tail.strip()):
                elem.tail = indent

"""
Kubernetes configuration file scanner for detecting security vulnerabilities in K8s manifests.
"""

import re
import yaml
from typing import List, Dict, Any
from sast_yaml_rules.core.plugins.base import BasePlugin, PluginMetadata, PluginType
from sast_yaml_rules.core.plugins.interfaces import VulnerabilityDetectorPlugin


class KubernetesConfigDetectorPlugin(VulnerabilityDetectorPlugin):
    """
    Plugin for detecting security vulnerabilities in Kubernetes configuration files.
    
    This plugin analyzes Kubernetes manifests for common security issues like:
    - Privileged containers
    - Missing security contexts
    - Insecure network policies
    - Resource limits
    - Service account permissions
    """
    
    def __init__(self):
        super().__init__()
        self.supported_languages = ['yaml', 'yml', 'kubernetes', 'k8s']
        self.vulnerability_types = ['kubernetes_security', 'k8s_security', 'container_security']
        
        # Kubernetes security patterns
        self.patterns = {
            'privileged_containers': [
                r'privileged:\s*true',
                r'allowPrivilegeEscalation:\s*true',
            ],
            'host_network': [
                r'hostNetwork:\s*true',
                r'hostPID:\s*true',
                r'hostIPC:\s*true',
            ],
            'dangerous_capabilities': [
                r'capabilities:\s*$',
                r'add:\s*\[.*ALL.*\]',
                r'add:\s*\[.*SYS_ADMIN.*\]',
                r'add:\s*\[.*NET_ADMIN.*\]',
            ],
            'host_path_volumes': [
                r'hostPath:\s*$',
                r'path:\s*["\']?/["\']?',
                r'path:\s*["\']?/etc["\']?',
                r'path:\s*["\']?/var["\']?',
                r'path:\s*["\']?/proc["\']?',
            ],
            'insecure_secrets': [
                r'type:\s*Opaque',
                r'data:\s*$',
            ],
            'missing_resource_limits': [
                r'resources:\s*$',
                r'limits:\s*$',
                r'requests:\s*$',
            ],
            'insecure_service_accounts': [
                r'automountServiceAccountToken:\s*true',
                r'serviceAccountName:\s*["\']?default["\']?',
            ],
            'insecure_network_policies': [
                r'ingress:\s*$',
                r'egress:\s*$',
                r'from:\s*\[\]',
                r'to:\s*\[\]',
            ],
            'insecure_pod_security': [
                r'runAsUser:\s*0',
                r'runAsGroup:\s*0',
                r'fsGroup:\s*0',
            ]
        }
    
    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata."""
        return PluginMetadata(
            name="kubernetes_config_detector",
            version="1.0.0",
            description="Detects security vulnerabilities in Kubernetes configuration files",
            author="SAST Scanner Team",
            plugin_type=PluginType.VULNERABILITY_DETECTOR,
            dependencies=[],
            config_schema={
                "type": "object",
                "properties": {
                    "severity_threshold": {
                        "type": "string",
                        "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                        "default": "MEDIUM"
                    },
                    "check_privileged_containers": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_host_network": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_resource_limits": {
                        "type": "boolean",
                        "default": True
                    },
                    "check_security_contexts": {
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
            self.severity_threshold = self.config.get('severity_threshold', 'MEDIUM')
            self.check_privileged_containers = self.config.get('check_privileged_containers', True)
            self.check_host_network = self.config.get('check_host_network', True)
            self.check_resource_limits = self.config.get('check_resource_limits', True)
            self.check_security_contexts = self.config.get('check_security_contexts', True)
            
            self.log_info("Kubernetes Config Detector Plugin initialized")
            return True
        except Exception as e:
            self.log_error(f"Failed to initialize plugin: {str(e)}")
            return False
    
    def cleanup(self) -> None:
        """Clean up plugin resources."""
        self.log_info("Kubernetes Config Detector Plugin cleaned up")
    
    def get_supported_languages(self) -> List[str]:
        """Get list of supported programming languages."""
        return self.supported_languages.copy()
    
    def get_vulnerability_types(self) -> List[str]:
        """Get list of vulnerability types this plugin can detect."""
        return self.vulnerability_types.copy()
    
    def detect_vulnerabilities(self, file_path: str, file_content: str, language: str) -> List[Dict[str, Any]]:
        """
        Detect vulnerabilities in a Kubernetes configuration file.
        
        Args:
            file_path: Path to the file being scanned
            file_content: Content of the file
            language: Programming language of the file
            
        Returns:
            List[Dict[str, Any]]: List of detected vulnerabilities
        """
        vulnerabilities = []
        
        if language not in self.supported_languages:
            return vulnerabilities
        
        try:
            # Parse YAML content
            documents = list(yaml.safe_load_all(file_content))
            
            for doc_idx, doc in enumerate(documents):
                if not doc or not isinstance(doc, dict):
                    continue
                
                doc_vulnerabilities = self._analyze_k8s_document(doc, file_path, doc_idx)
                vulnerabilities.extend(doc_vulnerabilities)
        
        except yaml.YAMLError as e:
            self.log_error(f"Failed to parse YAML file {file_path}: {str(e)}")
            return vulnerabilities
        
        return vulnerabilities
    
    def _analyze_k8s_document(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze a single Kubernetes document."""
        vulnerabilities = []
        
        kind = doc.get('kind', '').lower()
        
        if kind == 'pod':
            vulnerabilities.extend(self._analyze_pod(doc, file_path, doc_idx))
        elif kind == 'deployment':
            vulnerabilities.extend(self._analyze_deployment(doc, file_path, doc_idx))
        elif kind == 'service':
            vulnerabilities.extend(self._analyze_service(doc, file_path, doc_idx))
        elif kind == 'serviceaccount':
            vulnerabilities.extend(self._analyze_service_account(doc, file_path, doc_idx))
        elif kind == 'networkpolicy':
            vulnerabilities.extend(self._analyze_network_policy(doc, file_path, doc_idx))
        elif kind == 'secret':
            vulnerabilities.extend(self._analyze_secret(doc, file_path, doc_idx))
        elif kind == 'configmap':
            vulnerabilities.extend(self._analyze_configmap(doc, file_path, doc_idx))
        
        return vulnerabilities
    
    def _analyze_pod(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze Pod configuration."""
        vulnerabilities = []
        
        spec = doc.get('spec', {})
        containers = spec.get('containers', [])
        
        for container_idx, container in enumerate(containers):
            container_name = container.get('name', f'container-{container_idx}')
            
            # Check security context
            security_context = container.get('securityContext', {})
            vulnerabilities.extend(self._check_container_security_context(
                security_context, file_path, doc_idx, container_name
            ))
            
            # Check resource limits
            resources = container.get('resources', {})
            vulnerabilities.extend(self._check_resource_limits(
                resources, file_path, doc_idx, container_name
            ))
        
        # Check pod security context
        pod_security_context = spec.get('securityContext', {})
        vulnerabilities.extend(self._check_pod_security_context(
            pod_security_context, file_path, doc_idx
        ))
        
        # Check host network
        if self.check_host_network:
            vulnerabilities.extend(self._check_host_network(spec, file_path, doc_idx))
        
        return vulnerabilities
    
    def _analyze_deployment(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze Deployment configuration."""
        vulnerabilities = []
        
        spec = doc.get('spec', {})
        template = spec.get('template', {})
        template_spec = template.get('spec', {})
        
        containers = template_spec.get('containers', [])
        
        for container_idx, container in enumerate(containers):
            container_name = container.get('name', f'container-{container_idx}')
            
            # Check security context
            security_context = container.get('securityContext', {})
            vulnerabilities.extend(self._check_container_security_context(
                security_context, file_path, doc_idx, container_name
            ))
            
            # Check resource limits
            resources = container.get('resources', {})
            vulnerabilities.extend(self._check_resource_limits(
                resources, file_path, doc_idx, container_name
            ))
        
        # Check pod security context
        pod_security_context = template_spec.get('securityContext', {})
        vulnerabilities.extend(self._check_pod_security_context(
            pod_security_context, file_path, doc_idx
        ))
        
        # Check host network
        if self.check_host_network:
            vulnerabilities.extend(self._check_host_network(template_spec, file_path, doc_idx))
        
        return vulnerabilities
    
    def _analyze_service(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze Service configuration."""
        vulnerabilities = []
        
        spec = doc.get('spec', {})
        service_type = spec.get('type', 'ClusterIP')
        
        # Check for LoadBalancer or NodePort services
        if service_type in ['LoadBalancer', 'NodePort']:
            vulnerabilities.append({
                'type': 'k8s_external_service',
                'severity': 'MEDIUM',
                'title': 'External Service Exposure',
                'description': f'Service is exposed externally via {service_type}, which increases attack surface.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': f'type: {service_type}',
                'code_snippet': f'type: {service_type}',
                'recommendation': 'Consider using ClusterIP and ingress controller for external access.',
                'rule_name': 'K8s External Service',
                'utility': 'kubernetes_config_detector',
                'confidence': 0.8,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities
    
    def _analyze_service_account(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze ServiceAccount configuration."""
        vulnerabilities = []
        
        automount_token = doc.get('automountServiceAccountToken')
        
        if automount_token is True:
            vulnerabilities.append({
                'type': 'k8s_automount_token',
                'severity': 'MEDIUM',
                'title': 'Service Account Token Auto-mounting',
                'description': 'Service account token is automatically mounted, which may not be necessary.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': 'automountServiceAccountToken: true',
                'code_snippet': 'automountServiceAccountToken: true',
                'recommendation': 'Set automountServiceAccountToken to false if not needed.',
                'rule_name': 'K8s Auto-mount Token',
                'utility': 'kubernetes_config_detector',
                'confidence': 0.7,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities
    
    def _analyze_network_policy(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze NetworkPolicy configuration."""
        vulnerabilities = []
        
        spec = doc.get('spec', {})
        
        # Check for overly permissive ingress
        ingress = spec.get('ingress', [])
        if not ingress:
            vulnerabilities.append({
                'type': 'k8s_permissive_network_policy',
                'severity': 'HIGH',
                'title': 'Permissive Network Policy',
                'description': 'Network policy allows all ingress traffic by default.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': 'ingress: []',
                'code_snippet': 'ingress: []',
                'recommendation': 'Define specific ingress rules to restrict network access.',
                'rule_name': 'K8s Permissive Network Policy',
                'utility': 'kubernetes_config_detector',
                'confidence': 0.9,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities
    
    def _analyze_secret(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze Secret configuration."""
        vulnerabilities = []
        
        secret_type = doc.get('type', 'Opaque')
        
        if secret_type == 'Opaque':
            vulnerabilities.append({
                'type': 'k8s_opaque_secret',
                'severity': 'LOW',
                'title': 'Opaque Secret Type',
                'description': 'Using Opaque secret type, consider using specific secret types for better security.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': 'type: Opaque',
                'code_snippet': 'type: Opaque',
                'recommendation': 'Use specific secret types (tls, docker-registry, etc.) when possible.',
                'rule_name': 'K8s Opaque Secret',
                'utility': 'kubernetes_config_detector',
                'confidence': 0.6,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities
    
    def _analyze_configmap(self, doc: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Analyze ConfigMap configuration."""
        vulnerabilities = []
        
        data = doc.get('data', {})
        
        # Check for sensitive data in ConfigMap
        sensitive_keys = ['password', 'secret', 'key', 'token', 'credential']
        for key, value in data.items():
            if any(sensitive in key.lower() for sensitive in sensitive_keys):
                vulnerabilities.append({
                    'type': 'k8s_sensitive_configmap',
                    'severity': 'HIGH',
                    'title': 'Sensitive Data in ConfigMap',
                    'description': f'ConfigMap contains potentially sensitive data: {key}',
                    'file_path': file_path,
                    'line_number': doc_idx + 1,
                    'line_content': f'{key}: {value[:50]}...',
                    'code_snippet': f'{key}: {value[:50]}...',
                    'recommendation': 'Use Secret instead of ConfigMap for sensitive data.',
                    'rule_name': 'K8s Sensitive ConfigMap',
                    'utility': 'kubernetes_config_detector',
                    'confidence': 0.8,
                    'plugin_name': self.metadata.name,
                    'plugin_version': self.metadata.version
                })
        
        return vulnerabilities
    
    def _check_container_security_context(self, security_context: Dict[str, Any], file_path: str, doc_idx: int, container_name: str) -> List[Dict[str, Any]]:
        """Check container security context."""
        vulnerabilities = []
        
        if self.check_privileged_containers:
            privileged = security_context.get('privileged')
            if privileged is True:
                vulnerabilities.append({
                    'type': 'k8s_privileged_container',
                    'severity': 'CRITICAL',
                    'title': 'Privileged Container',
                    'description': f'Container {container_name} is running in privileged mode.',
                    'file_path': file_path,
                    'line_number': doc_idx + 1,
                    'line_content': 'privileged: true',
                    'code_snippet': 'privileged: true',
                    'recommendation': 'Avoid privileged mode, use specific capabilities if needed.',
                    'rule_name': 'K8s Privileged Container',
                    'utility': 'kubernetes_config_detector',
                    'confidence': 1.0,
                    'plugin_name': self.metadata.name,
                    'plugin_version': self.metadata.version
                })
            
            allow_privilege_escalation = security_context.get('allowPrivilegeEscalation')
            if allow_privilege_escalation is True:
                vulnerabilities.append({
                    'type': 'k8s_privilege_escalation',
                    'severity': 'HIGH',
                    'title': 'Privilege Escalation Allowed',
                    'description': f'Container {container_name} allows privilege escalation.',
                    'file_path': file_path,
                    'line_number': doc_idx + 1,
                    'line_content': 'allowPrivilegeEscalation: true',
                    'code_snippet': 'allowPrivilegeEscalation: true',
                    'recommendation': 'Set allowPrivilegeEscalation to false.',
                    'rule_name': 'K8s Privilege Escalation',
                    'utility': 'kubernetes_config_detector',
                    'confidence': 0.9,
                    'plugin_name': self.metadata.name,
                    'plugin_version': self.metadata.version
                })
        
        # Check capabilities
        capabilities = security_context.get('capabilities', {})
        add_capabilities = capabilities.get('add', [])
        if 'ALL' in add_capabilities:
            vulnerabilities.append({
                'type': 'k8s_all_capabilities',
                'severity': 'CRITICAL',
                'title': 'All Capabilities Added',
                'description': f'Container {container_name} has all capabilities added.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': 'add: [ALL]',
                'code_snippet': 'add: [ALL]',
                'recommendation': 'Use specific capabilities instead of ALL.',
                'rule_name': 'K8s All Capabilities',
                'utility': 'kubernetes_config_detector',
                'confidence': 1.0,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities
    
    def _check_pod_security_context(self, security_context: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Check pod security context."""
        vulnerabilities = []
        
        if self.check_security_contexts:
            run_as_user = security_context.get('runAsUser')
            if run_as_user == 0:
                vulnerabilities.append({
                    'type': 'k8s_root_user',
                    'severity': 'HIGH',
                    'title': 'Pod Running as Root',
                    'description': 'Pod is configured to run as root user.',
                    'file_path': file_path,
                    'line_number': doc_idx + 1,
                    'line_content': 'runAsUser: 0',
                    'code_snippet': 'runAsUser: 0',
                    'recommendation': 'Use non-root user for pod security.',
                    'rule_name': 'K8s Root User',
                    'utility': 'kubernetes_config_detector',
                    'confidence': 0.9,
                    'plugin_name': self.metadata.name,
                    'plugin_version': self.metadata.version
                })
        
        return vulnerabilities
    
    def _check_resource_limits(self, resources: Dict[str, Any], file_path: str, doc_idx: int, container_name: str) -> List[Dict[str, Any]]:
        """Check resource limits."""
        vulnerabilities = []
        
        if self.check_resource_limits:
            if not resources:
                vulnerabilities.append({
                    'type': 'k8s_no_resource_limits',
                    'severity': 'MEDIUM',
                    'title': 'No Resource Limits',
                    'description': f'Container {container_name} has no resource limits defined.',
                    'file_path': file_path,
                    'line_number': doc_idx + 1,
                    'line_content': 'resources: {}',
                    'code_snippet': 'resources: {}',
                    'recommendation': 'Define resource limits and requests for containers.',
                    'rule_name': 'K8s No Resource Limits',
                    'utility': 'kubernetes_config_detector',
                    'confidence': 0.8,
                    'plugin_name': self.metadata.name,
                    'plugin_version': self.metadata.version
                })
            else:
                limits = resources.get('limits', {})
                if not limits:
                    vulnerabilities.append({
                        'type': 'k8s_no_resource_limits',
                        'severity': 'MEDIUM',
                        'title': 'No Resource Limits',
                        'description': f'Container {container_name} has no resource limits defined.',
                        'file_path': file_path,
                        'line_number': doc_idx + 1,
                        'line_content': 'limits: {}',
                        'code_snippet': 'limits: {}',
                        'recommendation': 'Define resource limits for containers.',
                        'rule_name': 'K8s No Resource Limits',
                        'utility': 'kubernetes_config_detector',
                        'confidence': 0.8,
                        'plugin_name': self.metadata.name,
                        'plugin_version': self.metadata.version
                    })
        
        return vulnerabilities
    
    def _check_host_network(self, spec: Dict[str, Any], file_path: str, doc_idx: int) -> List[Dict[str, Any]]:
        """Check host network configuration."""
        vulnerabilities = []
        
        host_network = spec.get('hostNetwork')
        if host_network is True:
            vulnerabilities.append({
                'type': 'k8s_host_network',
                'severity': 'HIGH',
                'title': 'Host Network Enabled',
                'description': 'Pod is using host network, which shares network stack with host.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': 'hostNetwork: true',
                'code_snippet': 'hostNetwork: true',
                'recommendation': 'Avoid using host network unless absolutely necessary.',
                'rule_name': 'K8s Host Network',
                'utility': 'kubernetes_config_detector',
                'confidence': 0.9,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        host_pid = spec.get('hostPID')
        if host_pid is True:
            vulnerabilities.append({
                'type': 'k8s_host_pid',
                'severity': 'HIGH',
                'title': 'Host PID Enabled',
                'description': 'Pod is using host PID namespace.',
                'file_path': file_path,
                'line_number': doc_idx + 1,
                'line_content': 'hostPID: true',
                'code_snippet': 'hostPID: true',
                'recommendation': 'Avoid using host PID namespace.',
                'rule_name': 'K8s Host PID',
                'utility': 'kubernetes_config_detector',
                'confidence': 0.9,
                'plugin_name': self.metadata.name,
                'plugin_version': self.metadata.version
            })
        
        return vulnerabilities

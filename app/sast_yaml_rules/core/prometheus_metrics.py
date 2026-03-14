"""
Prometheus metrics integration for SAST Scanner.
Provides Prometheus-compatible metrics endpoint and custom metrics collection.
"""

import time
import threading
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from dataclasses import dataclass
from collections import defaultdict, Counter
import json

try:
    from prometheus_client import (
        Counter, Histogram, Gauge, Summary, Info, 
        CollectorRegistry, generate_latest, CONTENT_TYPE_LATEST,
        start_http_server
    )
    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False
    # Mock classes for when prometheus_client is not available
    class Counter:
        def __init__(self, *args, **kwargs): pass
        def inc(self, *args, **kwargs): pass
        def labels(self, *args, **kwargs): return self
    class Histogram:
        def __init__(self, *args, **kwargs): pass
        def observe(self, *args, **kwargs): pass
        def labels(self, *args, **kwargs): return self
    class Gauge:
        def __init__(self, *args, **kwargs): pass
        def set(self, *args, **kwargs): pass
        def inc(self, *args, **kwargs): pass
        def dec(self, *args, **kwargs): pass
        def labels(self, *args, **kwargs): return self
    class Summary:
        def __init__(self, *args, **kwargs): pass
        def observe(self, *args, **kwargs): pass
        def labels(self, *args, **kwargs): return self
    class Info:
        def __init__(self, *args, **kwargs): pass
        def info(self, *args, **kwargs): pass
    class CollectorRegistry:
        def __init__(self): pass
    def generate_latest(registry=None): return b""
    CONTENT_TYPE_LATEST = "text/plain"
    def start_http_server(port): pass

from .logging import get_logger, LogLevel, EventType


@dataclass
class MetricConfig:
    """Configuration for a Prometheus metric."""
    name: str
    description: str
    metric_type: str  # 'counter', 'gauge', 'histogram', 'summary', 'info'
    labels: Optional[List[str]] = None
    buckets: Optional[List[float]] = None  # For histogram
    quantiles: Optional[List[float]] = None  # For summary


class PrometheusMetrics:
    """Prometheus metrics collector for SAST Scanner."""
    
    def __init__(self, registry: Optional[CollectorRegistry] = None):
        self.registry = registry or CollectorRegistry()
        self.logger = get_logger()
        self.metrics: Dict[str, Any] = {}
        self._lock = threading.Lock()
        
        # Initialize core metrics
        self._init_core_metrics()
        
        # Start metrics collection thread
        self._running = True
        self._collection_thread = threading.Thread(target=self._collect_system_metrics, daemon=True)
        self._collection_thread.start()
    
    def _init_core_metrics(self):
        """Initialize core Prometheus metrics."""
        
        # Application info
        self.metrics['app_info'] = Info('sast_scanner_info', 'SAST Scanner application information')
        self.metrics['app_info'].info({
            'version': '1.0.0',
            'build_date': datetime.now(timezone.utc).isoformat(),
            'python_version': '3.11'
        })
        
        # Scan metrics
        self.metrics['scans_total'] = Counter(
            'sast_scans_total',
            'Total number of scans performed',
            ['status', 'user_role']
        )
        
        self.metrics['scan_duration'] = Histogram(
            'sast_scan_duration_seconds',
            'Duration of scans in seconds',
            ['status', 'scan_type'],
            buckets=[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, float('inf')]
        )
        
        self.metrics['scan_files_processed'] = Histogram(
            'sast_scan_files_processed',
            'Number of files processed per scan',
            ['scan_type'],
            buckets=[1, 5, 10, 25, 50, 100, 250, 500, 1000, float('inf')]
        )
        
        self.metrics['scan_findings_total'] = Counter(
            'sast_scan_findings_total',
            'Total number of security findings',
            ['severity', 'rule_type']
        )
        
        # User activity metrics
        self.metrics['user_logins_total'] = Counter(
            'sast_user_logins_total',
            'Total number of user logins',
            ['status']
        )
        
        self.metrics['active_users'] = Gauge(
            'sast_active_users',
            'Number of currently active users'
        )
        
        # API metrics
        self.metrics['api_requests_total'] = Counter(
            'sast_api_requests_total',
            'Total number of API requests',
            ['method', 'endpoint', 'status_code']
        )
        
        self.metrics['api_request_duration'] = Histogram(
            'sast_api_request_duration_seconds',
            'Duration of API requests in seconds',
            ['method', 'endpoint'],
            buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, float('inf')]
        )
        
        # System metrics
        self.metrics['system_cpu_usage'] = Gauge(
            'sast_system_cpu_usage_percent',
            'System CPU usage percentage'
        )
        
        self.metrics['system_memory_usage'] = Gauge(
            'sast_system_memory_usage_percent',
            'System memory usage percentage'
        )
        
        self.metrics['system_memory_available'] = Gauge(
            'sast_system_memory_available_bytes',
            'Available system memory in bytes'
        )
        
        self.metrics['system_disk_usage'] = Gauge(
            'sast_system_disk_usage_percent',
            'System disk usage percentage'
        )
        
        self.metrics['system_disk_free'] = Gauge(
            'sast_system_disk_free_bytes',
            'Free disk space in bytes'
        )
        
        # Process metrics
        self.metrics['process_cpu_usage'] = Gauge(
            'sast_process_cpu_usage_percent',
            'Process CPU usage percentage'
        )
        
        self.metrics['process_memory_usage'] = Gauge(
            'sast_process_memory_usage_bytes',
            'Process memory usage in bytes'
        )
        
        self.metrics['process_threads'] = Gauge(
            'sast_process_threads',
            'Number of process threads'
        )
        
        # Real-time scanner metrics
        self.metrics['realtime_files_watched'] = Gauge(
            'sast_realtime_files_watched',
            'Number of files being watched by real-time scanner'
        )
        
        self.metrics['realtime_file_changes_total'] = Counter(
            'sast_realtime_file_changes_total',
            'Total number of file changes detected',
            ['change_type']
        )
        
        self.metrics['realtime_scans_triggered'] = Counter(
            'sast_realtime_scans_triggered_total',
            'Total number of scans triggered by file changes'
        )
        
        # Webhook metrics
        self.metrics['webhook_requests_total'] = Counter(
            'sast_webhook_requests_total',
            'Total number of webhook requests sent',
            ['webhook_id', 'status']
        )
        
        self.metrics['webhook_request_duration'] = Histogram(
            'sast_webhook_request_duration_seconds',
            'Duration of webhook requests in seconds',
            ['webhook_id'],
            buckets=[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, float('inf')]
        )
        
        # Error metrics
        self.metrics['errors_total'] = Counter(
            'sast_errors_total',
            'Total number of errors',
            ['error_type', 'severity']
        )
        
        # Performance metrics
        self.metrics['ai_requests_total'] = Counter(
            'sast_ai_requests_total',
            'Total number of AI requests',
            ['model', 'status']
        )
        
        self.metrics['ai_request_duration'] = Histogram(
            'sast_ai_request_duration_seconds',
            'Duration of AI requests in seconds',
            ['model'],
            buckets=[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, float('inf')]
        )
        
        # Cache metrics
        self.metrics['cache_hits_total'] = Counter(
            'sast_cache_hits_total',
            'Total number of cache hits',
            ['cache_type']
        )
        
        self.metrics['cache_misses_total'] = Counter(
            'sast_cache_misses_total',
            'Total number of cache misses',
            ['cache_type']
        )
        
        self.metrics['cache_size'] = Gauge(
            'sast_cache_size_items',
            'Number of items in cache',
            ['cache_type']
        )
    
    def _collect_system_metrics(self):
        """Background thread to collect system metrics."""
        import psutil
        
        while self._running:
            try:
                # System metrics
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                disk = psutil.disk_usage('/')
                process = psutil.Process()
                
                # Update system metrics
                self.metrics['system_cpu_usage'].set(cpu_percent)
                self.metrics['system_memory_usage'].set(memory.percent)
                self.metrics['system_memory_available'].set(memory.available)
                self.metrics['system_disk_usage'].set((disk.used / disk.total) * 100)
                self.metrics['system_disk_free'].set(disk.free)
                
                # Process metrics
                self.metrics['process_cpu_usage'].set(process.cpu_percent())
                self.metrics['process_memory_usage'].set(process.memory_info().rss)
                self.metrics['process_threads'].set(process.num_threads())
                
                time.sleep(10)  # Collect every 10 seconds
                
            except Exception as e:
                self.logger.log_event(
                    LogLevel.ERROR,
                    EventType.SYSTEM_ERROR,
                    f"Error collecting system metrics: {str(e)}",
                    error_code="PROMETHEUS_METRICS_ERROR"
                )
                time.sleep(30)  # Wait longer on error
    
    def record_scan_start(self, scan_id: str, user_role: str, scan_type: str = "manual"):
        """Record scan start event."""
        with self._lock:
            self.metrics['scans_total'].labels(status='started', user_role=user_role).inc()
    
    def record_scan_complete(self, scan_id: str, duration: float, files_processed: int, 
                           findings_count: int, user_role: str, scan_type: str = "manual"):
        """Record scan completion event."""
        with self._lock:
            self.metrics['scans_total'].labels(status='completed', user_role=user_role).inc()
            self.metrics['scan_duration'].labels(status='completed', scan_type=scan_type).observe(duration)
            self.metrics['scan_files_processed'].labels(scan_type=scan_type).observe(files_processed)
    
    def record_scan_error(self, scan_id: str, user_role: str, scan_type: str = "manual"):
        """Record scan error event."""
        with self._lock:
            self.metrics['scans_total'].labels(status='failed', user_role=user_role).inc()
    
    def record_finding(self, severity: str, rule_type: str):
        """Record security finding."""
        with self._lock:
            self.metrics['scan_findings_total'].labels(severity=severity, rule_type=rule_type).inc()
    
    def record_user_login(self, status: str):
        """Record user login event."""
        with self._lock:
            self.metrics['user_logins_total'].labels(status=status).inc()
    
    def set_active_users(self, count: int):
        """Set active users count."""
        with self._lock:
            self.metrics['active_users'].set(count)
    
    def record_api_request(self, method: str, endpoint: str, status_code: int, duration: float):
        """Record API request."""
        with self._lock:
            self.metrics['api_requests_total'].labels(
                method=method, 
                endpoint=endpoint, 
                status_code=str(status_code)
            ).inc()
            self.metrics['api_request_duration'].labels(
                method=method, 
                endpoint=endpoint
            ).observe(duration)
    
    def record_realtime_file_change(self, change_type: str):
        """Record real-time file change."""
        with self._lock:
            self.metrics['realtime_file_changes_total'].labels(change_type=change_type).inc()
    
    def record_realtime_scan_triggered(self):
        """Record real-time scan triggered."""
        with self._lock:
            self.metrics['realtime_scans_triggered'].inc()
    
    def set_realtime_files_watched(self, count: int):
        """Set number of files being watched."""
        with self._lock:
            self.metrics['realtime_files_watched'].set(count)
    
    def record_webhook_request(self, webhook_id: str, status: str, duration: float):
        """Record webhook request."""
        with self._lock:
            self.metrics['webhook_requests_total'].labels(
                webhook_id=webhook_id, 
                status=status
            ).inc()
            self.metrics['webhook_request_duration'].labels(
                webhook_id=webhook_id
            ).observe(duration)
    
    def record_error(self, error_type: str, severity: str):
        """Record error event."""
        with self._lock:
            self.metrics['errors_total'].labels(error_type=error_type, severity=severity).inc()
    
    def record_ai_request(self, model: str, status: str, duration: float):
        """Record AI request."""
        with self._lock:
            self.metrics['ai_requests_total'].labels(model=model, status=status).inc()
            self.metrics['ai_request_duration'].labels(model=model).observe(duration)
    
    def record_cache_hit(self, cache_type: str):
        """Record cache hit."""
        with self._lock:
            self.metrics['cache_hits_total'].labels(cache_type=cache_type).inc()
    
    def record_cache_miss(self, cache_type: str):
        """Record cache miss."""
        with self._lock:
            self.metrics['cache_misses_total'].labels(cache_type=cache_type).inc()
    
    def set_cache_size(self, cache_type: str, size: int):
        """Set cache size."""
        with self._lock:
            self.metrics['cache_size'].labels(cache_type=cache_type).set(size)
    
    def get_metrics(self) -> bytes:
        """Get Prometheus metrics in text format."""
        return generate_latest(self.registry)
    
    def get_metrics_json(self) -> Dict[str, Any]:
        """Get metrics in JSON format for API."""
        metrics_data = {}
        
        with self._lock:
            for name, metric in self.metrics.items():
                try:
                    # This is a simplified JSON representation
                    # In a real implementation, you'd parse the Prometheus text format
                    metrics_data[name] = {
                        'name': name,
                        'type': type(metric).__name__,
                        'description': getattr(metric, '_name', ''),
                    }
                except Exception as e:
                    self.logger.log_event(
                        LogLevel.ERROR,
                        EventType.SYSTEM_ERROR,
                        f"Error getting metric {name}: {str(e)}",
                        error_code="METRIC_EXPORT_ERROR"
                    )
        
        return metrics_data
    
    def start_metrics_server(self, port: int = 9090):
        """Start Prometheus metrics server."""
        if not PROMETHEUS_AVAILABLE:
            self.logger.log_event(
                LogLevel.WARNING,
                EventType.SYSTEM_ERROR,
                "Prometheus client not available, metrics server not started",
                error_code="PROMETHEUS_UNAVAILABLE"
            )
            return False
        
        try:
            start_http_server(port, registry=self.registry)
            self.logger.log_event(
                LogLevel.INFO,
                EventType.SYSTEM_STARTUP,
                f"Prometheus metrics server started on port {port}",
                metadata={'port': port}
            )
            return True
        except Exception as e:
            self.logger.log_event(
                LogLevel.ERROR,
                EventType.SYSTEM_ERROR,
                f"Failed to start metrics server: {str(e)}",
                error_code="METRICS_SERVER_ERROR"
            )
            return False
    
    def stop(self):
        """Stop the metrics collector."""
        self._running = False
        if self._collection_thread.is_alive():
            self._collection_thread.join(timeout=5)


# Global instance
prometheus_metrics = PrometheusMetrics()


def get_prometheus_metrics() -> PrometheusMetrics:
    """Get the global Prometheus metrics instance."""
    return prometheus_metrics

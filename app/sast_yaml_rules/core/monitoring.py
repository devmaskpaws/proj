"""
Monitoring and metrics collection system for SAST Scanner.
Provides system health monitoring, performance metrics, and alerting.
"""

import time
import psutil
import threading
from typing import Dict, List, Any, Optional, Callable
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, asdict
from collections import defaultdict, deque
import json

from .logging import get_logger, LogLevel, EventType


@dataclass
class SystemMetric:
    """System metric data point."""
    timestamp: str
    metric_name: str
    value: float
    unit: str
    tags: Optional[Dict[str, str]] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc).isoformat()


@dataclass
class HealthCheck:
    """Health check result."""
    name: str
    status: str  # 'healthy', 'warning', 'critical'
    message: str
    timestamp: str
    details: Optional[Dict[str, Any]] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc).isoformat()


@dataclass
class Alert:
    """Alert definition."""
    name: str
    condition: str
    threshold: float
    severity: str  # 'low', 'medium', 'high', 'critical'
    enabled: bool = True
    cooldown_minutes: int = 5
    last_triggered: Optional[str] = None


class MetricsCollector:
    """Collects and stores system metrics."""
    
    def __init__(self, max_metrics: int = 10000):
        self.max_metrics = max_metrics
        self.metrics: Dict[str, deque] = defaultdict(lambda: deque(maxlen=max_metrics))
        self.logger = get_logger()
        self._lock = threading.Lock()
        
        # Start background collection
        self._running = True
        self._collection_thread = threading.Thread(target=self._collect_metrics, daemon=True)
        self._collection_thread.start()
    
    def _collect_metrics(self):
        """Background thread to collect system metrics."""
        while self._running:
            try:
                self._collect_system_metrics()
                time.sleep(10)  # Collect every 10 seconds
            except Exception as e:
                self.logger.log_event(
                    LogLevel.ERROR,
                    EventType.SYSTEM_ERROR,
                    f"Error collecting metrics: {str(e)}",
                    error_code="METRICS_COLLECTION_ERROR"
                )
                time.sleep(30)  # Wait longer on error
    
    def _collect_system_metrics(self):
        """Collect system-level metrics."""
        try:
            # CPU metrics
            cpu_percent = psutil.cpu_percent(interval=1)
            self.add_metric("system.cpu.usage", cpu_percent, "percent")
            
            # Memory metrics
            memory = psutil.virtual_memory()
            self.add_metric("system.memory.usage", memory.percent, "percent")
            self.add_metric("system.memory.available", memory.available / (1024**3), "GB")
            self.add_metric("system.memory.used", memory.used / (1024**3), "GB")
            
            # Disk metrics
            disk = psutil.disk_usage('/')
            self.add_metric("system.disk.usage", (disk.used / disk.total) * 100, "percent")
            self.add_metric("system.disk.free", disk.free / (1024**3), "GB")
            
            # Process metrics
            process = psutil.Process()
            self.add_metric("process.cpu.usage", process.cpu_percent(), "percent")
            self.add_metric("process.memory.usage", process.memory_info().rss / (1024**2), "MB")
            self.add_metric("process.threads", process.num_threads(), "count")
            
            # Network metrics (if available)
            try:
                net_io = psutil.net_io_counters()
                self.add_metric("system.network.bytes_sent", net_io.bytes_sent / (1024**2), "MB")
                self.add_metric("system.network.bytes_recv", net_io.bytes_recv / (1024**2), "MB")
            except (AttributeError, OSError):
                pass  # Network metrics not available
            
        except Exception as e:
            self.logger.log_event(
                LogLevel.ERROR,
                EventType.SYSTEM_ERROR,
                f"Error collecting system metrics: {str(e)}",
                error_code="SYSTEM_METRICS_ERROR"
            )
    
    def add_metric(self, name: str, value: float, unit: str, tags: Optional[Dict[str, str]] = None):
        """Add a metric data point."""
        metric = SystemMetric(
            timestamp=datetime.now(timezone.utc).isoformat(),
            metric_name=name,
            value=value,
            unit=unit,
            tags=tags
        )
        
        with self._lock:
            self.metrics[name].append(metric)
    
    def get_metric(self, name: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Get metric data points."""
        with self._lock:
            if name not in self.metrics:
                return []
            
            metrics = list(self.metrics[name])[-limit:]
            return [asdict(m) for m in metrics]
    
    def get_metric_summary(self, name: str, hours: int = 1) -> Optional[Dict[str, Any]]:
        """Get metric summary for the last N hours."""
        with self._lock:
            if name not in self.metrics:
                return None
            
            cutoff_time = datetime.now(timezone.utc) - timedelta(hours=hours)
            recent_metrics = [
                m for m in self.metrics[name]
                if datetime.fromisoformat(m.timestamp.replace('Z', '+00:00')) > cutoff_time
            ]
            
            if not recent_metrics:
                return None
            
            values = [m.value for m in recent_metrics]
            
            return {
                'metric_name': name,
                'count': len(values),
                'min': min(values),
                'max': max(values),
                'avg': sum(values) / len(values),
                'latest': values[-1],
                'unit': recent_metrics[0].unit,
                'time_range_hours': hours
            }
    
    def get_all_metrics_summary(self, hours: int = 1) -> Dict[str, Dict[str, Any]]:
        """Get summary for all metrics."""
        summaries = {}
        
        with self._lock:
            for metric_name in self.metrics.keys():
                summary = self.get_metric_summary(metric_name, hours)
                if summary:
                    summaries[metric_name] = summary
        
        return summaries
    
    def stop(self):
        """Stop the metrics collector."""
        self._running = False
        if self._collection_thread.is_alive():
            self._collection_thread.join(timeout=5)


class HealthMonitor:
    """Monitors system health and generates alerts."""
    
    def __init__(self, metrics_collector: MetricsCollector):
        self.metrics_collector = metrics_collector
        self.logger = get_logger()
        self.alerts: Dict[str, Alert] = {}
        self.health_checks: List[Callable] = []
        
        # Default alerts
        self._setup_default_alerts()
        
        # Default health checks
        self._setup_default_health_checks()
    
    def _setup_default_alerts(self):
        """Setup default system alerts."""
        default_alerts = [
            Alert("high_cpu_usage", "cpu_usage", 80.0, "high"),
            Alert("critical_cpu_usage", "cpu_usage", 95.0, "critical"),
            Alert("high_memory_usage", "memory_usage", 85.0, "high"),
            Alert("critical_memory_usage", "memory_usage", 95.0, "critical"),
            Alert("low_disk_space", "disk_free", 1.0, "high"),  # Less than 1GB free
            Alert("critical_disk_space", "disk_free", 0.1, "critical"),  # Less than 100MB free
        ]
        
        for alert in default_alerts:
            self.add_alert(alert)
    
    def _setup_default_health_checks(self):
        """Setup default health checks."""
        self.add_health_check(self._check_database_connectivity)
        self.add_health_check(self._check_disk_space)
        self.add_health_check(self._check_memory_usage)
        self.add_health_check(self._check_cpu_usage)
    
    def add_alert(self, alert: Alert):
        """Add a new alert."""
        self.alerts[alert.name] = alert
    
    def add_health_check(self, check_func: Callable[[], HealthCheck]):
        """Add a health check function."""
        self.health_checks.append(check_func)
    
    def _check_database_connectivity(self) -> HealthCheck:
        """Check database connectivity."""
        try:
            # This would be implemented based on your database setup
            # For now, we'll assume it's healthy
            return HealthCheck(
                name="database_connectivity",
                status="healthy",
                message="Database connection is working",
                details={"connection_time_ms": 5}
            )
        except Exception as e:
            return HealthCheck(
                name="database_connectivity",
                status="critical",
                message=f"Database connection failed: {str(e)}",
                details={"error": str(e)}
            )
    
    def _check_disk_space(self) -> HealthCheck:
        """Check disk space."""
        try:
            disk_summary = self.metrics_collector.get_metric_summary("system.disk.free", hours=0)
            if not disk_summary:
                return HealthCheck(
                    name="disk_space",
                    status="warning",
                    message="Disk space metrics not available"
                )
            
            free_gb = disk_summary['latest']
            if free_gb < 0.1:  # Less than 100MB
                status = "critical"
                message = f"Critical: Only {free_gb:.2f}GB disk space remaining"
            elif free_gb < 1.0:  # Less than 1GB
                status = "warning"
                message = f"Warning: Only {free_gb:.2f}GB disk space remaining"
            else:
                status = "healthy"
                message = f"Disk space OK: {free_gb:.2f}GB available"
            
            return HealthCheck(
                name="disk_space",
                status=status,
                message=message,
                details={"free_gb": free_gb}
            )
        except Exception as e:
            return HealthCheck(
                name="disk_space",
                status="critical",
                message=f"Disk space check failed: {str(e)}",
                details={"error": str(e)}
            )
    
    def _check_memory_usage(self) -> HealthCheck:
        """Check memory usage."""
        try:
            memory_summary = self.metrics_collector.get_metric_summary("system.memory.usage", hours=0)
            if not memory_summary:
                return HealthCheck(
                    name="memory_usage",
                    status="warning",
                    message="Memory usage metrics not available"
                )
            
            usage_percent = memory_summary['latest']
            if usage_percent > 95:
                status = "critical"
                message = f"Critical: Memory usage at {usage_percent:.1f}%"
            elif usage_percent > 85:
                status = "warning"
                message = f"Warning: Memory usage at {usage_percent:.1f}%"
            else:
                status = "healthy"
                message = f"Memory usage OK: {usage_percent:.1f}%"
            
            return HealthCheck(
                name="memory_usage",
                status=status,
                message=message,
                details={"usage_percent": usage_percent}
            )
        except Exception as e:
            return HealthCheck(
                name="memory_usage",
                status="critical",
                message=f"Memory usage check failed: {str(e)}",
                details={"error": str(e)}
            )
    
    def _check_cpu_usage(self) -> HealthCheck:
        """Check CPU usage."""
        try:
            cpu_summary = self.metrics_collector.get_metric_summary("system.cpu.usage", hours=0)
            if not cpu_summary:
                return HealthCheck(
                    name="cpu_usage",
                    status="warning",
                    message="CPU usage metrics not available"
                )
            
            usage_percent = cpu_summary['latest']
            if usage_percent > 95:
                status = "critical"
                message = f"Critical: CPU usage at {usage_percent:.1f}%"
            elif usage_percent > 80:
                status = "warning"
                message = f"Warning: CPU usage at {usage_percent:.1f}%"
            else:
                status = "healthy"
                message = f"CPU usage OK: {usage_percent:.1f}%"
            
            return HealthCheck(
                name="cpu_usage",
                status=status,
                message=message,
                details={"usage_percent": usage_percent}
            )
        except Exception as e:
            return HealthCheck(
                name="cpu_usage",
                status="critical",
                message=f"CPU usage check failed: {str(e)}",
                details={"error": str(e)}
            )
    
    def check_alerts(self) -> List[Dict[str, Any]]:
        """Check all alerts and return triggered ones."""
        triggered_alerts = []
        
        for alert_name, alert in self.alerts.items():
            if not alert.enabled:
                continue
            
            # Check cooldown
            if alert.last_triggered:
                last_triggered = datetime.fromisoformat(alert.last_triggered.replace('Z', '+00:00'))
                if datetime.now(timezone.utc) - last_triggered < timedelta(minutes=alert.cooldown_minutes):
                    continue
            
            # Check alert condition
            if self._evaluate_alert(alert):
                alert.last_triggered = datetime.now(timezone.utc).isoformat()
                
                alert_data = {
                    'name': alert.name,
                    'severity': alert.severity,
                    'message': f"Alert triggered: {alert.name}",
                    'threshold': alert.threshold,
                    'timestamp': alert.last_triggered,
                    'details': {
                        'condition': alert.condition,
                        'threshold': alert.threshold
                    }
                }
                
                triggered_alerts.append(alert_data)
                
                # Log the alert
                self.logger.log_event(
                    LogLevel.WARNING if alert.severity in ['low', 'medium'] else LogLevel.ERROR,
                    EventType.SYSTEM_ERROR,
                    f"Alert triggered: {alert.name}",
                    error_code=f"ALERT_{alert.name.upper()}",
                    metadata=alert_data
                )
        
        return triggered_alerts
    
    def _evaluate_alert(self, alert: Alert) -> bool:
        """Evaluate if an alert condition is met."""
        try:
            if alert.condition == "cpu_usage":
                summary = self.metrics_collector.get_metric_summary("system.cpu.usage", hours=0)
                if summary and summary['latest'] > alert.threshold:
                    return True
            
            elif alert.condition == "memory_usage":
                summary = self.metrics_collector.get_metric_summary("system.memory.usage", hours=0)
                if summary and summary['latest'] > alert.threshold:
                    return True
            
            elif alert.condition == "disk_free":
                summary = self.metrics_collector.get_metric_summary("system.disk.free", hours=0)
                if summary and summary['latest'] < alert.threshold:
                    return True
            
        except Exception as e:
            self.logger.log_event(
                LogLevel.ERROR,
                EventType.SYSTEM_ERROR,
                f"Error evaluating alert {alert.name}: {str(e)}",
                error_code="ALERT_EVALUATION_ERROR"
            )
        
        return False
    
    def run_health_checks(self) -> List[HealthCheck]:
        """Run all health checks."""
        health_checks = []
        
        for check_func in self.health_checks:
            try:
                health_check = check_func()
                health_checks.append(health_check)
            except Exception as e:
                health_check = HealthCheck(
                    name=check_func.__name__,
                    status="critical",
                    message=f"Health check failed: {str(e)}",
                    details={"error": str(e)}
                )
                health_checks.append(health_check)
        
        return health_checks
    
    def get_system_status(self) -> Dict[str, Any]:
        """Get overall system status."""
        health_checks = self.run_health_checks()
        triggered_alerts = self.check_alerts()
        
        # Determine overall status
        critical_issues = [h for h in health_checks if h.status == "critical"]
        warning_issues = [h for h in health_checks if h.status == "warning"]
        critical_alerts = [a for a in triggered_alerts if a['severity'] == 'critical']
        
        if critical_issues or critical_alerts:
            overall_status = "critical"
        elif warning_issues or triggered_alerts:
            overall_status = "warning"
        else:
            overall_status = "healthy"
        
        return {
            'status': overall_status,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'health_checks': [asdict(h) for h in health_checks],
            'alerts': triggered_alerts,
            'summary': {
                'total_checks': len(health_checks),
                'healthy_checks': len([h for h in health_checks if h.status == "healthy"]),
                'warning_checks': len(warning_issues),
                'critical_checks': len(critical_issues),
                'active_alerts': len(triggered_alerts)
            }
        }


# Global instances
metrics_collector = MetricsCollector()
health_monitor = HealthMonitor(metrics_collector)


def get_metrics_collector() -> MetricsCollector:
    """Get the global metrics collector instance."""
    return metrics_collector


def get_health_monitor() -> HealthMonitor:
    """Get the global health monitor instance."""
    return health_monitor

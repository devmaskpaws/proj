"""
Structured logging and error handling system for SAST Scanner.
Provides centralized logging, error tracking, and monitoring capabilities.
"""

import os
import json
import logging
import traceback
import time
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Union
from dataclasses import dataclass, asdict
from enum import Enum
import threading
from pathlib import Path
import uuid


class LogLevel(Enum):
    """Log levels for structured logging."""
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class EventType(Enum):
    """Event types for monitoring."""
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    SCAN_FAILED = "scan_failed"
    FILE_PROCESSED = "file_processed"
    VULNERABILITY_FOUND = "vulnerability_found"
    USER_LOGIN = "user_login"
    USER_LOGOUT = "user_logout"
    API_REQUEST = "api_request"
    API_ERROR = "api_error"
    SYSTEM_ERROR = "system_error"
    SYSTEM_STARTUP = "system_startup"
    PERFORMANCE_METRIC = "performance_metric"


@dataclass
class LogEntry:
    """Structured log entry."""
    timestamp: str
    level: str
    event_type: str
    message: str
    user_id: Optional[str] = None
    scan_id: Optional[str] = None
    file_path: Optional[str] = None
    duration_ms: Optional[float] = None
    error_code: Optional[str] = None
    error_details: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None
    request_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc).isoformat()


@dataclass
class PerformanceMetric:
    """Performance metric entry."""
    timestamp: str
    metric_name: str
    value: float
    unit: str
    tags: Optional[Dict[str, str]] = None
    scan_id: Optional[str] = None
    user_id: Optional[str] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc).isoformat()


class StructuredLogger:
    """Structured logger with JSON output and file rotation."""
    
    def __init__(self, log_dir: str = "logs", max_file_size: int = 10 * 1024 * 1024, 
                 backup_count: int = 5, enable_console: bool = True):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        self.max_file_size = max_file_size
        self.backup_count = backup_count
        self.enable_console = enable_console
        self._lock = threading.Lock()
        
        # Setup loggers
        self._setup_loggers()
        
        # Performance metrics storage
        self.metrics: List[PerformanceMetric] = []
        self._metrics_lock = threading.Lock()
        
        # Error tracking
        self.error_counts: Dict[str, int] = {}
        self._error_lock = threading.Lock()
    
    def _setup_loggers(self):
        """Setup structured loggers."""
        # Main application logger
        self.app_logger = logging.getLogger('sast_app')
        self.app_logger.setLevel(logging.DEBUG)
        
        # Security events logger
        self.security_logger = logging.getLogger('sast_security')
        self.security_logger.setLevel(logging.INFO)
        
        # Performance logger
        self.performance_logger = logging.getLogger('sast_performance')
        self.performance_logger.setLevel(logging.INFO)
        
        # API requests logger
        self.api_logger = logging.getLogger('sast_api')
        self.api_logger.setLevel(logging.INFO)
        
        # Setup handlers for each logger
        for logger_name, logger in [
            ('app', self.app_logger),
            ('security', self.security_logger),
            ('performance', self.performance_logger),
            ('api', self.api_logger)
        ]:
            self._setup_file_handler(logger, logger_name)
            if self.enable_console:
                self._setup_console_handler(logger)
    
    def _setup_file_handler(self, logger: logging.Logger, logger_name: str):
        """Setup rotating file handler."""
        from logging.handlers import RotatingFileHandler
        
        log_file = self.log_dir / f"{logger_name}.log"
        handler = RotatingFileHandler(
            log_file,
            maxBytes=self.max_file_size,
            backupCount=self.backup_count,
            encoding='utf-8'
        )
        
        # Custom formatter for JSON logs
        formatter = logging.Formatter('%(message)s')
        handler.setFormatter(formatter)
        
        logger.addHandler(handler)
    
    def _setup_console_handler(self, logger: logging.Logger):
        """Setup console handler for development."""
        console_handler = logging.StreamHandler()
        console_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)
    
    def _log_entry(self, logger: logging.Logger, entry: LogEntry):
        """Log a structured entry."""
        with self._lock:
            # Convert to JSON
            log_data = asdict(entry)
            log_json = json.dumps(log_data, ensure_ascii=False)
            
            # Log to appropriate level
            level_method = getattr(logger, entry.level.lower())
            level_method(log_json)
            
            # Track errors
            if entry.level in ['ERROR', 'CRITICAL']:
                with self._error_lock:
                    error_key = f"{entry.event_type}:{entry.error_code or 'unknown'}"
                    self.error_counts[error_key] = self.error_counts.get(error_key, 0) + 1
    
    def log_event(self, level: LogLevel, event_type: EventType, message: str, 
                  user_id: Optional[str] = None, scan_id: Optional[str] = None,
                  file_path: Optional[str] = None, duration_ms: Optional[float] = None,
                  error_code: Optional[str] = None, error_details: Optional[Dict[str, Any]] = None,
                  metadata: Optional[Dict[str, Any]] = None, request_id: Optional[str] = None,
                  ip_address: Optional[str] = None, user_agent: Optional[str] = None):
        """Log a structured event."""
        
        entry = LogEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            level=level.value,
            event_type=event_type.value,
            message=message,
            user_id=user_id,
            scan_id=scan_id,
            file_path=file_path,
            duration_ms=duration_ms,
            error_code=error_code,
            error_details=error_details,
            metadata=metadata,
            request_id=request_id,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        # Choose appropriate logger based on event type
        if event_type in [EventType.USER_LOGIN, EventType.USER_LOGOUT, EventType.VULNERABILITY_FOUND]:
            self._log_entry(self.security_logger, entry)
        elif event_type == EventType.PERFORMANCE_METRIC:
            self._log_entry(self.performance_logger, entry)
        elif event_type in [EventType.API_REQUEST, EventType.API_ERROR]:
            self._log_entry(self.api_logger, entry)
        else:
            self._log_entry(self.app_logger, entry)
    
    def log_scan_start(self, scan_id: str, user_id: str, target_path: str, 
                       metadata: Optional[Dict[str, Any]] = None):
        """Log scan start event."""
        self.log_event(
            LogLevel.INFO,
            EventType.SCAN_STARTED,
            f"Scan started: {scan_id}",
            user_id=user_id,
            scan_id=scan_id,
            metadata={
                'target_path': target_path,
                **(metadata or {})
            }
        )
    
    def log_scan_complete(self, scan_id: str, user_id: str, duration_ms: float,
                          findings_count: int, metadata: Optional[Dict[str, Any]] = None):
        """Log scan completion event."""
        self.log_event(
            LogLevel.INFO,
            EventType.SCAN_COMPLETED,
            f"Scan completed: {scan_id}",
            user_id=user_id,
            scan_id=scan_id,
            duration_ms=duration_ms,
            metadata={
                'findings_count': findings_count,
                **(metadata or {})
            }
        )
    
    def log_scan_error(self, scan_id: str, user_id: str, error: Exception,
                       metadata: Optional[Dict[str, Any]] = None):
        """Log scan error event."""
        error_code = getattr(error, 'error_code', 'SCAN_ERROR')
        self.log_event(
            LogLevel.ERROR,
            EventType.SCAN_FAILED,
            f"Scan failed: {scan_id} - {str(error)}",
            user_id=user_id,
            scan_id=scan_id,
            error_code=error_code,
            error_details={
                'exception_type': type(error).__name__,
                'traceback': traceback.format_exc(),
                **(metadata or {})
            }
        )
    
    def log_file_processed(self, scan_id: str, file_path: str, duration_ms: float,
                           findings_count: int, metadata: Optional[Dict[str, Any]] = None):
        """Log file processing event."""
        self.log_event(
            LogLevel.DEBUG,
            EventType.FILE_PROCESSED,
            f"File processed: {file_path}",
            scan_id=scan_id,
            file_path=file_path,
            duration_ms=duration_ms,
            metadata={
                'findings_count': findings_count,
                **(metadata or {})
            }
        )
    
    def log_vulnerability(self, scan_id: str, vulnerability: Dict[str, Any],
                          metadata: Optional[Dict[str, Any]] = None):
        """Log vulnerability found event."""
        self.log_event(
            LogLevel.WARNING,
            EventType.VULNERABILITY_FOUND,
            f"Vulnerability found: {vulnerability.get('rule_name', 'Unknown')}",
            scan_id=scan_id,
            file_path=vulnerability.get('file_path'),
            metadata={
                'severity': vulnerability.get('severity'),
                'rule_name': vulnerability.get('rule_name'),
                'line_number': vulnerability.get('line_number'),
                **(metadata or {})
            }
        )
    
    def log_api_request(self, method: str, path: str, user_id: Optional[str] = None,
                        duration_ms: Optional[float] = None, status_code: Optional[int] = None,
                        request_id: Optional[str] = None, ip_address: Optional[str] = None,
                        user_agent: Optional[str] = None, metadata: Optional[Dict[str, Any]] = None):
        """Log API request event."""
        self.log_event(
            LogLevel.INFO,
            EventType.API_REQUEST,
            f"{method} {path}",
            user_id=user_id,
            duration_ms=duration_ms,
            request_id=request_id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={
                'method': method,
                'path': path,
                'status_code': status_code,
                **(metadata or {})
            }
        )
    
    def log_api_error(self, method: str, path: str, error: Exception,
                      user_id: Optional[str] = None, request_id: Optional[str] = None,
                      ip_address: Optional[str] = None, user_agent: Optional[str] = None,
                      metadata: Optional[Dict[str, Any]] = None):
        """Log API error event."""
        error_code = getattr(error, 'error_code', 'API_ERROR')
        self.log_event(
            LogLevel.ERROR,
            EventType.API_ERROR,
            f"API error: {method} {path} - {str(error)}",
            user_id=user_id,
            error_code=error_code,
            error_details={
                'exception_type': type(error).__name__,
                'traceback': traceback.format_exc(),
                **(metadata or {})
            },
            request_id=request_id,
            ip_address=ip_address,
            user_agent=user_agent
        )
    
    def log_performance_metric(self, metric_name: str, value: float, unit: str,
                               tags: Optional[Dict[str, str]] = None, scan_id: Optional[str] = None,
                               user_id: Optional[str] = None):
        """Log performance metric."""
        metric = PerformanceMetric(
            timestamp=datetime.now(timezone.utc).isoformat(),
            metric_name=metric_name,
            value=value,
            unit=unit,
            tags=tags,
            scan_id=scan_id,
            user_id=user_id
        )
        
        with self._metrics_lock:
            self.metrics.append(metric)
            # Keep only last 1000 metrics to prevent memory issues
            if len(self.metrics) > 1000:
                self.metrics = self.metrics[-1000:]
        
        self.log_event(
            LogLevel.INFO,
            EventType.PERFORMANCE_METRIC,
            f"Performance metric: {metric_name}={value}{unit}",
            user_id=user_id,
            scan_id=scan_id,
            metadata={
                'metric_name': metric_name,
                'value': value,
                'unit': unit,
                'tags': tags
            }
        )
    
    def get_error_stats(self) -> Dict[str, Any]:
        """Get error statistics."""
        with self._error_lock:
            total_errors = sum(self.error_counts.values())
            return {
                'total_errors': total_errors,
                'error_counts': self.error_counts.copy(),
                'top_errors': sorted(
                    self.error_counts.items(),
                    key=lambda x: x[1],
                    reverse=True
                )[:10]
            }
    
    def get_performance_metrics(self, metric_name: Optional[str] = None,
                                limit: int = 100) -> List[Dict[str, Any]]:
        """Get performance metrics."""
        with self._metrics_lock:
            metrics = self.metrics.copy()
        
        if metric_name:
            metrics = [m for m in metrics if m.metric_name == metric_name]
        
        # Return most recent metrics
        metrics = metrics[-limit:]
        return [asdict(m) for m in metrics]
    
    def get_log_stats(self) -> Dict[str, Any]:
        """Get log file statistics."""
        stats = {}
        
        for log_file in self.log_dir.glob("*.log"):
            try:
                stat = log_file.stat()
                stats[log_file.name] = {
                    'size_bytes': stat.st_size,
                    'size_mb': round(stat.st_size / (1024 * 1024), 2),
                    'modified': datetime.fromtimestamp(stat.st_mtime).isoformat()
                }
            except OSError:
                continue
        
        return stats


class ErrorHandler:
    """Centralized error handling with context and recovery."""
    
    def __init__(self, logger: StructuredLogger):
        self.logger = logger
        self.error_contexts: Dict[str, Dict[str, Any]] = {}
        self._context_lock = threading.Lock()
    
    def set_context(self, context_id: str, context: Dict[str, Any]):
        """Set error context for tracking."""
        with self._context_lock:
            self.error_contexts[context_id] = context
    
    def clear_context(self, context_id: str):
        """Clear error context."""
        with self._context_lock:
            self.error_contexts.pop(context_id, None)
    
    def get_context(self, context_id: str) -> Dict[str, Any]:
        """Get error context."""
        with self._context_lock:
            return self.error_contexts.get(context_id, {})
    
    def handle_error(self, error: Exception, context_id: Optional[str] = None,
                     user_id: Optional[str] = None, scan_id: Optional[str] = None,
                     error_code: Optional[str] = None, metadata: Optional[Dict[str, Any]] = None):
        """Handle error with context and logging."""
        
        # Get context if provided
        context = {}
        if context_id:
            context = self.get_context(context_id)
        
        # Determine error code
        if not error_code:
            error_code = getattr(error, 'error_code', type(error).__name__.upper())
        
        # Log the error
        self.logger.log_event(
            LogLevel.ERROR,
            EventType.SYSTEM_ERROR,
            f"Error occurred: {str(error)}",
            user_id=user_id,
            scan_id=scan_id,
            error_code=error_code,
            error_details={
                'exception_type': type(error).__name__,
                'traceback': traceback.format_exc(),
                'context': context,
                **(metadata or {})
            }
        )
        
        # Return error response
        return {
            'error': True,
            'error_code': error_code,
            'message': str(error),
            'context': context,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }


# Global logger instance
logger = StructuredLogger()
error_handler = ErrorHandler(logger)


def get_logger() -> StructuredLogger:
    """Get the global logger instance."""
    return logger


def get_error_handler() -> ErrorHandler:
    """Get the global error handler instance."""
    return error_handler

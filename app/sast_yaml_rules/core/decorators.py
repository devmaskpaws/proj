"""
Decorators and middleware for automatic logging and error handling.
"""

import time
import functools
import traceback
from typing import Callable, Any, Optional, Dict
from datetime import datetime, timezone
import uuid

from .logging import get_logger, get_error_handler, LogLevel, EventType


def log_execution_time(func_name: Optional[str] = None, 
                      log_level: LogLevel = LogLevel.DEBUG,
                      include_args: bool = False,
                      include_result: bool = False):
    """
    Decorator to log function execution time and performance metrics.
    
    Args:
        func_name: Custom name for the function in logs
        log_level: Log level for the performance metric
        include_args: Whether to include function arguments in logs
        include_result: Whether to include function result in logs
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            logger = get_logger()
            start_time = time.time()
            function_name = func_name or func.__name__
            
            # Log function start
            logger.log_event(
                LogLevel.DEBUG,
                EventType.PERFORMANCE_METRIC,
                f"Function started: {function_name}",
                metadata={
                    'function': function_name,
                    'args_count': len(args),
                    'kwargs_count': len(kwargs),
                    'args': args if include_args else None,
                    'kwargs': kwargs if include_args else None
                }
            )
            
            try:
                result = func(*args, **kwargs)
                duration_ms = (time.time() - start_time) * 1000
                
                # Log function completion
                logger.log_event(
                    log_level,
                    EventType.PERFORMANCE_METRIC,
                    f"Function completed: {function_name}",
                    duration_ms=duration_ms,
                    metadata={
                        'function': function_name,
                        'duration_ms': duration_ms,
                        'result': result if include_result else None
                    }
                )
                
                # Log performance metric
                logger.log_performance_metric(
                    f"function.{function_name}.duration",
                    duration_ms,
                    "ms",
                    tags={'function': function_name}
                )
                
                return result
                
            except Exception as e:
                duration_ms = (time.time() - start_time) * 1000
                
                # Log function error
                logger.log_event(
                    LogLevel.ERROR,
                    EventType.SYSTEM_ERROR,
                    f"Function failed: {function_name}",
                    duration_ms=duration_ms,
                    error_code=f"FUNCTION_ERROR_{function_name.upper()}",
                    error_details={
                        'function': function_name,
                        'exception_type': type(e).__name__,
                        'traceback': traceback.format_exc(),
                        'args': args if include_args else None,
                        'kwargs': kwargs if include_args else None
                    }
                )
                
                raise
        
        return wrapper
    return decorator


def log_api_request(include_body: bool = False, 
                   include_response: bool = False,
                   log_level: LogLevel = LogLevel.INFO):
    """
    Decorator for FastAPI endpoints to automatically log API requests.
    
    Args:
        include_body: Whether to include request body in logs
        include_response: Whether to include response body in logs
        log_level: Log level for the API request
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            logger = get_logger()
            start_time = time.time()
            request_id = str(uuid.uuid4())
            
            # Extract request information
            request = None
            user_id = None
            for arg in args:
                if hasattr(arg, 'method') and hasattr(arg, 'url'):
                    request = arg
                    break
            
            # Extract user_id from kwargs or request
            if 'token' in kwargs:
                # This is likely a FastAPI endpoint with token parameter
                pass  # We'll log this separately
            
            # Log API request start
            if request:
                logger.log_api_request(
                    method=getattr(request, 'method', 'UNKNOWN'),
                    path=getattr(request, 'url', {}).get('path', 'UNKNOWN'),
                    user_id=user_id,
                    request_id=request_id,
                    ip_address=getattr(request, 'client', {}).get('host', None),
                    user_agent=request.headers.get('user-agent'),
                    metadata={
                        'request_id': request_id,
                        'body': str(request.body) if include_body and hasattr(request, 'body') else None
                    }
                )
            
            try:
                result = await func(*args, **kwargs)
                duration_ms = (time.time() - start_time) * 1000
                
                # Log API request completion
                if request:
                    logger.log_api_request(
                        method=getattr(request, 'method', 'UNKNOWN'),
                        path=getattr(request, 'url', {}).get('path', 'UNKNOWN'),
                        user_id=user_id,
                        duration_ms=duration_ms,
                        status_code=200,  # Assuming success
                        request_id=request_id,
                        ip_address=getattr(request, 'client', {}).get('host', None),
                        user_agent=request.headers.get('user-agent'),
                        metadata={
                            'request_id': request_id,
                            'response': result if include_response else None
                        }
                    )
                
                return result
                
            except Exception as e:
                duration_ms = (time.time() - start_time) * 1000
                
                # Log API error
                if request:
                    logger.log_api_error(
                        method=getattr(request, 'method', 'UNKNOWN'),
                        path=getattr(request, 'url', {}).get('path', 'UNKNOWN'),
                        error=e,
                        user_id=user_id,
                        request_id=request_id,
                        ip_address=getattr(request, 'client', {}).get('host', None),
                        user_agent=request.headers.get('user-agent')
                    )
                
                raise
        
        return wrapper
    return decorator


def handle_errors(error_code: Optional[str] = None,
                 return_error_response: bool = True,
                 log_error: bool = True):
    """
    Decorator to handle errors gracefully with logging and optional error response.
    
    Args:
        error_code: Custom error code for this function
        return_error_response: Whether to return a structured error response
        log_error: Whether to log the error
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            error_handler = get_error_handler()
            logger = get_logger()
            
            try:
                return func(*args, **kwargs)
                
            except Exception as e:
                if log_error:
                    error_response = error_handler.handle_error(
                        error=e,
                        error_code=error_code,
                        metadata={
                            'function': func.__name__,
                            'args_count': len(args),
                            'kwargs_count': len(kwargs)
                        }
                    )
                
                if return_error_response:
                    return {
                        'error': True,
                        'error_code': error_code or f"FUNCTION_ERROR_{func.__name__.upper()}",
                        'message': str(e),
                        'timestamp': datetime.now(timezone.utc).isoformat()
                    }
                else:
                    raise
        
        return wrapper
    return decorator


def log_scan_activity(scan_id_param: str = 'scan_id',
                     user_id_param: str = 'user_id'):
    """
    Decorator to automatically log scan-related activities.
    
    Args:
        scan_id_param: Parameter name for scan_id
        user_id_param: Parameter name for user_id
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            logger = get_logger()
            scan_id = kwargs.get(scan_id_param)
            user_id = kwargs.get(user_id_param)
            
            # Log function start
            logger.log_event(
                LogLevel.INFO,
                EventType.SCAN_STARTED,
                f"Scan activity started: {func.__name__}",
                user_id=user_id,
                scan_id=scan_id,
                metadata={
                    'function': func.__name__,
                    'activity_type': 'scan_activity'
                }
            )
            
            try:
                result = func(*args, **kwargs)
                
                # Log function completion
                logger.log_event(
                    LogLevel.INFO,
                    EventType.SCAN_COMPLETED,
                    f"Scan activity completed: {func.__name__}",
                    user_id=user_id,
                    scan_id=scan_id,
                    metadata={
                        'function': func.__name__,
                        'activity_type': 'scan_activity',
                        'success': True
                    }
                )
                
                return result
                
            except Exception as e:
                # Log function error
                logger.log_scan_error(
                    scan_id=scan_id or 'unknown',
                    user_id=user_id or 'unknown',
                    error=e,
                    metadata={
                        'function': func.__name__,
                        'activity_type': 'scan_activity'
                    }
                )
                
                raise
        
        return wrapper
    return decorator


def log_user_activity(activity_type: str,
                     user_id_param: str = 'user_id'):
    """
    Decorator to automatically log user activities.
    
    Args:
        activity_type: Type of user activity
        user_id_param: Parameter name for user_id
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            logger = get_logger()
            user_id = kwargs.get(user_id_param)
            
            # Log activity start
            logger.log_event(
                LogLevel.INFO,
                EventType.USER_LOGIN if activity_type == 'login' else EventType.API_REQUEST,
                f"User activity: {activity_type}",
                user_id=user_id,
                metadata={
                    'function': func.__name__,
                    'activity_type': activity_type
                }
            )
            
            try:
                result = func(*args, **kwargs)
                
                # Log activity completion
                logger.log_event(
                    LogLevel.INFO,
                    EventType.USER_LOGOUT if activity_type == 'logout' else EventType.API_REQUEST,
                    f"User activity completed: {activity_type}",
                    user_id=user_id,
                    metadata={
                        'function': func.__name__,
                        'activity_type': activity_type,
                        'success': True
                    }
                )
                
                return result
                
            except Exception as e:
                # Log activity error
                logger.log_event(
                    LogLevel.ERROR,
                    EventType.API_ERROR,
                    f"User activity failed: {activity_type}",
                    user_id=user_id,
                    error_code=f"USER_ACTIVITY_ERROR_{activity_type.upper()}",
                    error_details={
                        'function': func.__name__,
                        'activity_type': activity_type,
                        'exception_type': type(e).__name__,
                        'traceback': traceback.format_exc()
                    }
                )
                
                raise
        
        return wrapper
    return decorator


class PerformanceTimer:
    """Context manager for timing operations."""
    
    def __init__(self, operation_name: str, log_metric: bool = True):
        self.operation_name = operation_name
        self.log_metric = log_metric
        self.logger = get_logger()
        self.start_time = None
        self.duration_ms = None
    
    def __enter__(self):
        self.start_time = time.time()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.start_time:
            self.duration_ms = (time.time() - self.start_time) * 1000
            
            if self.log_metric:
                self.logger.log_performance_metric(
                    f"operation.{self.operation_name}.duration",
                    self.duration_ms,
                    "ms",
                    tags={'operation': self.operation_name}
                )
    
    def get_duration_ms(self) -> Optional[float]:
        """Get the duration in milliseconds."""
        return self.duration_ms


def create_request_context(request_id: Optional[str] = None) -> Dict[str, Any]:
    """Create a request context for error tracking."""
    if not request_id:
        request_id = str(uuid.uuid4())
    
    return {
        'request_id': request_id,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }

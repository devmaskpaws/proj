"""
Real-time file monitoring and webhook system for SAST Scanner.
Provides file watcher functionality and webhook notifications.
"""

import os
import time
import json
import hashlib
import threading
from typing import Dict, List, Callable, Optional, Set
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileModifiedEvent, FileCreatedEvent, FileMovedEvent
import requests
from dataclasses import dataclass, asdict
from sast_yaml_rules.time_utils import utc_now_naive_iso


@dataclass
class FileChangeEvent:
    """Represents a file change event."""
    event_type: str  # 'created', 'modified', 'moved', 'deleted'
    file_path: str
    old_path: Optional[str] = None
    timestamp: str = None
    file_hash: Optional[str] = None
    file_size: Optional[int] = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = utc_now_naive_iso()


@dataclass
class WebhookConfig:
    """Configuration for webhook notifications."""
    url: str
    secret: Optional[str] = None
    events: List[str] = None  # ['file_changed', 'scan_completed', 'vulnerability_found']
    headers: Dict[str, str] = None
    timeout: int = 30
    retry_count: int = 3
    enabled: bool = True
    
    def __post_init__(self):
        if self.events is None:
            self.events = ['file_changed', 'scan_completed', 'vulnerability_found']
        if self.headers is None:
            self.headers = {'Content-Type': 'application/json'}


class FileWatcher(FileSystemEventHandler):
    """File system event handler for real-time monitoring."""
    
    def __init__(self, callback: Callable[[FileChangeEvent], None], 
                 watch_extensions: Set[str] = None,
                 ignore_patterns: Set[str] = None):
        self.callback = callback
        self.watch_extensions = watch_extensions or {
            '.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.php', 
            '.rb', '.cs', '.cpp', '.c', '.h', '.hpp', '.xml', '.json', 
            '.yaml', '.yml', '.sql', '.sh', '.bash', '.ps1', '.bat'
        }
        self.ignore_patterns = ignore_patterns or {
            '__pycache__', '.git', '.svn', 'node_modules', '.vscode', 
            '.idea', 'venv', 'env', '.env', 'dist', 'build', 'target'
        }
        self._file_hashes = {}  # Track file hashes to detect actual changes
        
    def _should_ignore(self, file_path: str) -> bool:
        """Check if file should be ignored."""
        path = Path(file_path)
        
        # Check if any part of the path matches ignore patterns
        for part in path.parts:
            if part in self.ignore_patterns:
                return True
        
        # Check file extension
        if path.suffix.lower() not in self.watch_extensions:
            return True
            
        return False
    
    def _get_file_hash(self, file_path: str) -> Optional[str]:
        """Get MD5 hash of file content."""
        try:
            if not os.path.isfile(file_path):
                return None
            with open(file_path, 'rb') as f:
                return hashlib.md5(f.read()).hexdigest()
        except (OSError, IOError):
            return None
    
    def _create_event(self, event_type: str, file_path: str, old_path: str = None) -> FileChangeEvent:
        """Create a file change event."""
        # For created/modified events, wait a bit to ensure file is fully written
        if event_type in ('created', 'modified'):
            time.sleep(0.1)  # Small delay to allow file write to complete
        
        file_hash = self._get_file_hash(file_path)
        file_size = None
        try:
            if os.path.isfile(file_path):
                file_size = os.path.getsize(file_path)
                # If size is 0, retry once more after a short delay (file might still be writing)
                if file_size == 0 and event_type in ('created', 'modified'):
                    time.sleep(0.2)
                    if os.path.isfile(file_path):
                        file_size = os.path.getsize(file_path)
        except OSError:
            pass
            
        return FileChangeEvent(
            event_type=event_type,
            file_path=file_path,
            old_path=old_path,
            file_hash=file_hash,
            file_size=file_size
        )
    
    def on_modified(self, event):
        """Handle file modification events."""
        if event.is_directory:
            return
            
        if self._should_ignore(event.src_path):
            return
        
        # Check if file actually changed (hash comparison)
        current_hash = self._get_file_hash(event.src_path)
        if current_hash and current_hash == self._file_hashes.get(event.src_path):
            return  # No actual change
            
        self._file_hashes[event.src_path] = current_hash
        file_event = self._create_event('modified', event.src_path)
        self.callback(file_event)
    
    def on_created(self, event):
        """Handle file creation events."""
        if event.is_directory:
            return
            
        if self._should_ignore(event.src_path):
            return
            
        self._file_hashes[event.src_path] = self._get_file_hash(event.src_path)
        file_event = self._create_event('created', event.src_path)
        self.callback(file_event)
    
    def on_moved(self, event):
        """Handle file move/rename events."""
        if event.is_directory:
            return
            
        if self._should_ignore(event.src_path) or self._should_ignore(event.dest_path):
            return
            
        # Remove old hash, add new hash
        if event.src_path in self._file_hashes:
            del self._file_hashes[event.src_path]
        self._file_hashes[event.dest_path] = self._get_file_hash(event.dest_path)
        
        file_event = self._create_event('moved', event.dest_path, event.src_path)
        self.callback(file_event)
    
    def on_deleted(self, event):
        """Handle file deletion events."""
        if event.is_directory:
            return
            
        if self._should_ignore(event.src_path):
            return
            
        # Remove from hash tracking
        if event.src_path in self._file_hashes:
            del self._file_hashes[event.src_path]
            
        file_event = self._create_event('deleted', event.src_path)
        self.callback(file_event)


class WebhookManager:
    """Manages webhook notifications."""
    
    def __init__(self):
        self.webhooks: List[WebhookConfig] = []
        self._lock = threading.Lock()
    
    def add_webhook(self, webhook: WebhookConfig) -> str:
        """Add a new webhook configuration."""
        with self._lock:
            webhook_id = hashlib.md5(f"{webhook.url}{webhook.secret}{time.time()}".encode()).hexdigest()[:16]
            webhook_dict = asdict(webhook)
            webhook_dict['id'] = webhook_id
            self.webhooks.append(webhook_dict)
            return webhook_id
    
    def remove_webhook(self, webhook_id: str) -> bool:
        """Remove a webhook by ID."""
        with self._lock:
            for i, webhook in enumerate(self.webhooks):
                if webhook.get('id') == webhook_id:
                    del self.webhooks[i]
                    return True
            return False
    
    def get_webhooks(self) -> List[Dict]:
        """Get all webhook configurations."""
        with self._lock:
            return self.webhooks.copy()
    
    def send_webhook(self, event_type: str, data: Dict, webhook_id: str = None) -> List[Dict]:
        """Send webhook notification."""
        results = []
        
        with self._lock:
            webhooks_to_send = []
            if webhook_id:
                # Send to specific webhook
                for webhook in self.webhooks:
                    if webhook.get('id') == webhook_id and event_type in webhook.get('events', []):
                        webhooks_to_send.append(webhook)
            else:
                # Send to all webhooks that subscribe to this event type
                for webhook in self.webhooks:
                    if webhook.get('enabled', True) and event_type in webhook.get('events', []):
                        webhooks_to_send.append(webhook)
        
        for webhook in webhooks_to_send:
            result = self._send_single_webhook(webhook, event_type, data)
            results.append(result)
        
        return results
    
    def _send_single_webhook(self, webhook: Dict, event_type: str, data: Dict) -> Dict:
        """Send webhook to a single endpoint."""
        url = webhook['url']
        headers = webhook.get('headers', {}).copy()
        timeout = webhook.get('timeout', 30)
        retry_count = webhook.get('retry_count', 3)
        
        # Add signature if secret is provided
        if webhook.get('secret'):
            import hmac
            import hashlib
            payload = json.dumps(data, sort_keys=True)
            signature = hmac.new(
                webhook['secret'].encode(),
                payload.encode(),
                hashlib.sha256
            ).hexdigest()
            headers['X-Signature'] = f'sha256={signature}'
        
        # Prepare payload
        payload = {
            'event_type': event_type,
            'timestamp': utc_now_naive_iso(),
            'data': data
        }
        
        # Retry logic
        last_error = None
        for attempt in range(retry_count + 1):
            try:
                response = requests.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=timeout
                )
                response.raise_for_status()
                
                return {
                    'webhook_id': webhook.get('id'),
                    'url': url,
                    'success': True,
                    'status_code': response.status_code,
                    'attempt': attempt + 1
                }
                
            except Exception as e:
                last_error = e
                if attempt < retry_count:
                    time.sleep(2 ** attempt)  # Exponential backoff
        
        return {
            'webhook_id': webhook.get('id'),
            'url': url,
            'success': False,
            'error': str(last_error),
            'attempts': retry_count + 1
        }


class RealTimeScanner:
    """Main class for real-time scanning functionality."""
    
    def __init__(self, scan_callback: Callable[[str, List[str]], str] = None):
        self.scan_callback = scan_callback
        self.observer = None
        self.webhook_manager = WebhookManager()
        self.watched_paths: Set[str] = set()
        self.file_change_queue = []
        self.scan_queue = []
        self._lock = threading.Lock()
        self._running = False
        self._scan_thread = None
        
    def start_monitoring(self, paths: List[str]) -> bool:
        """Start monitoring file system changes."""
        if self._running:
            print(f"[REALTIME_SCANNER] Already running, cannot start again")
            return False
        
        try:
            if not paths:
                print(f"[REALTIME_SCANNER] No paths provided")
                return False
            
            self.observer = Observer()
            file_handler = FileWatcher(self._on_file_change)
            
            valid_paths = []
            for path in paths:
                if not path:
                    continue
                if os.path.exists(path):
                    try:
                        abs_path = os.path.abspath(path)
                        self.observer.schedule(file_handler, abs_path, recursive=True)
                        self.watched_paths.add(abs_path)
                        valid_paths.append(abs_path)
                        print(f"[REALTIME_SCANNER] Added path to monitoring: {abs_path}")
                    except Exception as e:
                        print(f"[REALTIME_SCANNER] Error scheduling path {path}: {e}")
                else:
                    print(f"[REALTIME_SCANNER] Path does not exist, skipping: {path}")
            
            if not valid_paths:
                print(f"[REALTIME_SCANNER] No valid paths to monitor")
                return False
            
            self.observer.start()
            self._running = True
            print(f"[REALTIME_SCANNER] Observer started, monitoring {len(valid_paths)} paths")
            
            # Start scan processing thread
            self._scan_thread = threading.Thread(target=self._process_scan_queue, daemon=True)
            self._scan_thread.start()
            
            # Initial scan: scan all existing files in monitored paths
            self._scan_existing_files(valid_paths)
            
            return True
            
        except Exception as e:
            import traceback
            print(f"[REALTIME_SCANNER] Error starting file monitoring: {e}")
            traceback.print_exc()
            return False
    
    def _scan_existing_files(self, paths: List[str]) -> None:
        """Scan all existing files in monitored paths on startup."""
        if not self.scan_callback:
            print("[REALTIME_SCANNER] No scan_callback available, skipping initial scan")
            return
        
        print(f"[REALTIME_SCANNER] Starting initial scan of existing files in {len(paths)} paths")
        
        # Collect all supported files
        existing_files = []
        ignore_patterns = self._get_ignore_patterns()
        
        for path in paths:
            print(f"[REALTIME_SCANNER] Processing path: {path} (isfile: {os.path.isfile(path)}, isdir: {os.path.isdir(path)})")
            
            if os.path.isfile(path):
                # Single file - check if it should be scanned
                if self._should_scan_file(path):
                    existing_files.append(path)
                    print(f"[REALTIME_SCANNER] Added file to scan queue: {path}")
                else:
                    print(f"[REALTIME_SCANNER] File skipped (not supported): {path}")
            elif os.path.isdir(path):
                # Directory - walk and find all supported files
                for root, dirs, files in os.walk(path):
                    # Skip ignored directories
                    dirs[:] = [d for d in dirs if d not in ignore_patterns]
                    
                    for file in files:
                        file_path = os.path.join(root, file)
                        if self._should_scan_file(file_path):
                            existing_files.append(file_path)
                            print(f"[REALTIME_SCANNER] Added file to scan queue: {file_path}")
                        else:
                            print(f"[REALTIME_SCANNER] File skipped (not supported): {file_path}")
            else:
                print(f"[REALTIME_SCANNER] Path does not exist: {path}")
        
        if existing_files:
            print(f"[REALTIME_SCANNER] Found {len(existing_files)} existing files to scan initially")
            print(f"[REALTIME_SCANNER] Files list: {existing_files}")
            # Group by directory
            dir_files = {}
            for file_path in existing_files:
                dir_path = os.path.dirname(file_path)
                if dir_path not in dir_files:
                    dir_files[dir_path] = []
                dir_files[dir_path].append(file_path)
            
            # Queue all files for scanning
            for dir_path, files in dir_files.items():
                print(f"[REALTIME_SCANNER] Queueing {len(files)} files from directory {dir_path}")
                for f in files:
                    print(f"[REALTIME_SCANNER]   - Queueing: {f}")
                print(f"[REALTIME_SCANNER] Queuing initial scan for {len(files)} files in {dir_path}")
                for file_path in files:
                    self._queue_file_for_scan(file_path)
                    print(f"[REALTIME_SCANNER] Queued file: {file_path}")
        else:
            print(f"[REALTIME_SCANNER] No existing files found to scan initially")
    
    def _get_ignore_patterns(self) -> Set[str]:
        """Get ignore patterns."""
        # Use standard ignore patterns (same as FileWatcher)
        return {'__pycache__', '.git', '.svn', 'node_modules', '.vscode', '.idea', 'venv', 'env', '.env', 'dist', 'build', 'target', '.DS_Store'}
    
    def stop_monitoring(self):
        """Stop monitoring file system changes."""
        if not self._running:
            return
        
        self._running = False
        
        if self.observer:
            self.observer.stop()
            self.observer.join()
        
        if self._scan_thread:
            self._scan_thread.join(timeout=5)
        
        self.watched_paths.clear()
    
    def add_webhook(self, webhook_config: WebhookConfig) -> str:
        """Add a webhook for notifications."""
        return self.webhook_manager.add_webhook(webhook_config)
    
    def remove_webhook(self, webhook_id: str) -> bool:
        """Remove a webhook."""
        return self.webhook_manager.remove_webhook(webhook_id)
    
    def get_webhooks(self) -> List[Dict]:
        """Get all webhook configurations."""
        return self.webhook_manager.get_webhooks()
    
    def _on_file_change(self, event: FileChangeEvent):
        """Handle file change events."""
        print(f"[REALTIME_SCANNER] File change event: {event.event_type} - {event.file_path} (size: {event.file_size} bytes)")
        
        with self._lock:
            self.file_change_queue.append(event)
        
        # Send webhook notification
        webhook_data = {
            'file_path': event.file_path,
            'event_type': event.event_type,
            'old_path': event.old_path,
            'file_hash': event.file_hash,
            'file_size': event.file_size,
            'watched_paths': list(self.watched_paths)
        }
        
        self.webhook_manager.send_webhook('file_changed', webhook_data)
        
        # Queue for scanning if it's a supported file
        if self._should_scan_file(event.file_path):
            print(f"[REALTIME_SCANNER] Queuing file for scan: {event.file_path}")
            self._queue_file_for_scan(event.file_path)
        else:
            print(f"[REALTIME_SCANNER] File not queued for scan (unsupported or not a file): {event.file_path}")
    
    def _should_scan_file(self, file_path: str) -> bool:
        """Determine if file should be scanned."""
        if not os.path.isfile(file_path):
            print(f"[REALTIME_SCANNER] _should_scan_file: {file_path} is not a file")
            return False
        
        # Import supported extensions from engine to ensure consistency
        try:
            from sast_yaml_rules.core.engine import _SUPPORTED_EXTENSIONS
            supported_extensions = _SUPPORTED_EXTENSIONS
        except ImportError:
            # Fallback to hardcoded list if import fails
            supported_extensions = {
                '.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.php',
                '.rb', '.cs', '.cpp', '.c', '.h', '.hpp', '.xml', '.json',
                '.yaml', '.yml', '.sql', '.sh', '.bash', '.ps1', '.bat'
            }
        
        file_ext = Path(file_path).suffix.lower()
        should_scan = file_ext in supported_extensions
        
        if not should_scan:
            print(f"[REALTIME_SCANNER] _should_scan_file: {file_path} skipped (extension: {file_ext} not in {supported_extensions})")
        else:
            print(f"[REALTIME_SCANNER] _should_scan_file: {file_path} will be scanned (extension: {file_ext})")
        
        return should_scan
    
    def _queue_file_for_scan(self, file_path: str):
        """Queue a file for scanning."""
        with self._lock:
            if file_path not in self.scan_queue:
                self.scan_queue.append(file_path)
                print(f"[REALTIME_SCANNER] Added to scan queue (queue size: {len(self.scan_queue)}): {file_path}")
            else:
                print(f"[REALTIME_SCANNER] File already in queue: {file_path}")
    
    def _process_scan_queue(self):
        """Process the scan queue in background."""
        while self._running:
            files_to_scan = []
            
            with self._lock:
                # Only take up to 50 files at a time to avoid overwhelming the system
                # This ensures that files are processed in batches, but all files will eventually be processed
                if self.scan_queue:
                    batch_size = min(50, len(self.scan_queue))
                    files_to_scan = self.scan_queue[:batch_size]
                    self.scan_queue = self.scan_queue[batch_size:]
                    print(f"[REALTIME_SCANNER] Processing batch: {len(files_to_scan)} files (remaining in queue: {len(self.scan_queue)})")
                    for f in files_to_scan:
                        print(f"[REALTIME_SCANNER]   - {f}")
            
            if files_to_scan:
                if self.scan_callback:
                    try:
                        # Process each file individually for incremental scanning
                        # Group files by directory to create one scan per directory batch
                        dir_files = {}
                        for file_path in files_to_scan:
                            dir_path = os.path.dirname(file_path)
                            if dir_path not in dir_files:
                                dir_files[dir_path] = []
                            dir_files[dir_path].append(file_path)
                        
                        # Create one scan per directory and scan files incrementally
                        for dir_path, files in dir_files.items():
                            print(f"[REALTIME_SCANNER] Processing scan queue: scanning {len(files)} files from directory {dir_path}")
                            for f in files:
                                print(f"[REALTIME_SCANNER]   - Will scan: {f}")
                            # Pass list of files to callback for incremental scanning
                            scan_id = self.scan_callback(dir_path, files)
                            print(f"[REALTIME_SCANNER] Scan callback returned scan_id: {scan_id}")
                            
                            # Send webhook notification
                            webhook_data = {
                                'scan_id': scan_id,
                                'directory': dir_path,
                                'files': files,
                                'trigger': 'file_watcher'
                            }
                            self.webhook_manager.send_webhook('scan_started', webhook_data)
                            
                    except Exception as e:
                        print(f"[REALTIME_SCANNER] Error processing scan queue: {e}")
                        import traceback
                        traceback.print_exc()
                else:
                    print(f"[REALTIME_SCANNER] WARNING: scan_callback is None, files not scanned!")
            elif self._running:
                # Only sleep if we're still running and have no files to process
                time.sleep(1)  # Check every second
    
    def get_status(self) -> Dict:
        """Get current status of real-time scanner."""
        with self._lock:
            return {
                'running': self._running,
                'watched_paths': list(self.watched_paths),
                'pending_changes': len(self.file_change_queue),
                'pending_scans': len(self.scan_queue),
                'webhooks': len(self.webhook_manager.get_webhooks())
            }
    
    def get_recent_changes(self, limit: int = 100) -> List[Dict]:
        """Get recent file changes."""
        with self._lock:
            recent_changes = self.file_change_queue[-limit:] if self.file_change_queue else []
            return [asdict(event) for event in recent_changes]

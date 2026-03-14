from __future__ import annotations

import sqlite3
import json
import hashlib
import logging
import secrets
import threading
from typing import Any, Dict, List, Optional
import uuid
from datetime import timedelta
from sast_yaml_rules.time_utils import utc_now, utc_now_naive_iso

try:
	import bcrypt as _bcrypt
	_BCRYPT_AVAILABLE = True
except ImportError:
	_BCRYPT_AVAILABLE = False

logger = logging.getLogger(__name__)

# Cleanup expired sessions every N verify_session calls
_SESSION_CLEANUP_INTERVAL = 100
_session_verify_counter = 0
_session_counter_lock = threading.Lock()


class UserDB:
	"""Database interface for user management."""
	
	def __init__(self, db_path: str = "data/users.db"):
		self.db_path = db_path
		self._init_db()
	
	def _init_db(self) -> None:
		"""Initialize database schema."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS users (
				id TEXT PRIMARY KEY,
				username TEXT UNIQUE NOT NULL,
				email TEXT UNIQUE NOT NULL,
				password_hash TEXT NOT NULL,
				role TEXT DEFAULT 'developer' CHECK (role IN ('admin', 'developer', 'viewer')),
				is_active BOOLEAN DEFAULT 1,
				last_login TEXT,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)
		""")
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS sessions (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				token TEXT UNIQUE NOT NULL,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				FOREIGN KEY (user_id) REFERENCES users(id)
			)
		""")
		
		# Create custom rules table
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS custom_rules (
				id TEXT PRIMARY KEY,
				user_id TEXT,
				name TEXT NOT NULL,
				description TEXT,
				language TEXT,
				pattern TEXT NOT NULL,
				severity TEXT DEFAULT 'MEDIUM',
				enabled BOOLEAN DEFAULT 1,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				FOREIGN KEY (user_id) REFERENCES users(id)
			)
		""")
		
		# Create whitelist table
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS whitelist (
				id TEXT PRIMARY KEY,
				user_id TEXT,
				rule_id TEXT,
				file_pattern TEXT,
				line_pattern TEXT,
				reason TEXT,
				created_at TEXT NOT NULL,
				FOREIGN KEY (user_id) REFERENCES users(id)
			)
		""")
		
		# Create blacklist table
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS blacklist (
				id TEXT PRIMARY KEY,
				user_id TEXT,
				file_pattern TEXT,
				directory_pattern TEXT,
				reason TEXT,
				created_at TEXT NOT NULL,
				FOREIGN KEY (user_id) REFERENCES users(id)
			)
		""")
		
		# Migration: Add new columns to existing users table
		try:
			cursor.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'developer'")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE users ADD COLUMN is_active BOOLEAN DEFAULT 1")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE users ADD COLUMN last_login TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE users ADD COLUMN updated_at TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		# Update existing users with default values
		cursor.execute("UPDATE users SET role = 'developer' WHERE role IS NULL")
		cursor.execute("UPDATE users SET is_active = 1 WHERE is_active IS NULL")
		cursor.execute("UPDATE users SET updated_at = created_at WHERE updated_at IS NULL")
		
		conn.commit()
		conn.close()
	
	def get_all_users(self) -> List[Dict[str, Any]]:
		"""Get all users (admin only)."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		
		try:
			cursor.execute("""
				SELECT id, username, email, role, is_active, last_login, created_at, updated_at 
				FROM users ORDER BY created_at DESC
			""")
			rows = cursor.fetchall()
			
			return [{
				"id": row[0], 
				"username": row[1], 
				"email": row[2], 
				"role": row[3],
				"is_active": bool(row[4]),
				"last_login": row[5],
				"created_at": row[6],
				"updated_at": row[7]
			} for row in rows]
		finally:
			conn.close()
	
	def update_user_role(self, user_id: str, role: str, admin_user_id: str) -> bool:
		"""Update user role (admin only)."""
		# Check if admin_user_id is admin
		admin_user = self.get_user(admin_user_id)
		if not admin_user or admin_user.get("role") != "admin":
			return False
		
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		
		try:
			cursor.execute("""
				UPDATE users 
				SET role = ?, updated_at = ? 
				WHERE id = ?
			""", (utc_now_naive_iso(), user_id))
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def toggle_user_status(self, user_id: str, admin_user_id: str) -> bool:
		"""Toggle user active status (admin only)."""
		# Check if admin_user_id is admin
		admin_user = self.get_user(admin_user_id)
		if not admin_user or admin_user.get("role") != "admin":
			return False
		
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		
		try:
			cursor.execute("""
				UPDATE users 
				SET is_active = NOT is_active, updated_at = ? 
				WHERE id = ?
			""", (utc_now_naive_iso(), user_id))
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def delete_user(self, user_id: str, admin_user_id: str) -> bool:
		"""Delete user (admin only)."""
		# Check if admin_user_id is admin
		admin_user = self.get_user(admin_user_id)
		if not admin_user or admin_user.get("role") != "admin":
			return False
		
		# Prevent admin from deleting themselves
		if user_id == admin_user_id:
			return False
		
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		
		try:
			# Delete user sessions first
			cursor.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
			# Delete user
			cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def hash_password(self, password: str) -> str:
		"""Hash password using bcrypt (with SHA-256 fallback if bcrypt is unavailable)."""
		if _BCRYPT_AVAILABLE:
			return _bcrypt.hashpw(password.encode(), _bcrypt.gensalt()).decode()
		# Fallback: SHA-256 (no salt — legacy only, bcrypt strongly preferred)
		return hashlib.sha256(password.encode()).hexdigest()

	def _verify_password(self, password: str, stored_hash: str) -> bool:
		"""Verify password against stored hash. Handles both bcrypt and legacy SHA-256."""
		if stored_hash.startswith("$2b$") or stored_hash.startswith("$2a$"):
			# bcrypt hash
			if not _BCRYPT_AVAILABLE:
				logger.error("Stored hash is bcrypt but bcrypt package is not installed")
				return False
			return _bcrypt.checkpw(password.encode(), stored_hash.encode())
		# Legacy SHA-256 (no salt) — constant-time compare
		return secrets.compare_digest(
			hashlib.sha256(password.encode()).hexdigest(),
			stored_hash
		)
	
	def create_user(self, username: str, email: str, password: str, role: str = 'developer') -> str:
		"""Create new user and return user ID."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		conn.execute("PRAGMA busy_timeout = 30000")
		cursor = conn.cursor()
		
		try:
			user_id = secrets.token_hex(16)
			password_hash = self.hash_password(password)
			created_at = utc_now_naive_iso()
			updated_at = created_at
			
			cursor.execute("""
				INSERT INTO users (id, username, email, password_hash, role, is_active, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, 1, ?, ?)
			""", (user_id, username, email, password_hash, role, created_at, updated_at))
			
			conn.commit()
			return user_id
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def verify_user(self, username: str, password: str) -> Optional[str]:
		"""Verify user credentials and return user ID.

		Automatically migrates legacy SHA-256 hashes to bcrypt on successful login.
		"""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		conn.execute("PRAGMA busy_timeout = 30000")
		cursor = conn.cursor()

		try:
			cursor.execute("SELECT id, password_hash, is_active FROM users WHERE username = ?", (username,))
			row = cursor.fetchone()

			if row:
				user_id, stored_hash, is_active = row
				if is_active and self._verify_password(password, stored_hash):
					now = utc_now_naive_iso()
					# Migrate legacy SHA-256 hash to bcrypt on first successful login
					if _BCRYPT_AVAILABLE and not (stored_hash.startswith("$2b$") or stored_hash.startswith("$2a$")):
						new_hash = self.hash_password(password)
						cursor.execute(
							"UPDATE users SET password_hash = ?, last_login = ?, updated_at = ? WHERE id = ?",
							(new_hash, now, now, user_id),
						)
						logger.info("Migrated password hash for user %s from SHA-256 to bcrypt", username)
					else:
						cursor.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, user_id))
					conn.commit()
					return user_id
			return None
		finally:
			conn.close()

	def authenticate(self, username: str, password: str) -> Optional[Dict[str, Any]]:
		"""Authenticate and return the full user object on success."""
		user_id = self.verify_user(username, password)
		if not user_id:
			return None
		return self.get_user(user_id)
	
	def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
		"""Get user by ID."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		
		try:
			cursor.execute("""
				SELECT id, username, email, role, is_active, last_login, created_at, updated_at 
				FROM users WHERE id = ?
			""", (user_id,))
			row = cursor.fetchone()
			
			if row:
				return {
					"id": row[0], 
					"username": row[1], 
					"email": row[2], 
					"role": row[3],
					"is_active": bool(row[4]),
					"last_login": row[5],
					"created_at": row[6],
					"updated_at": row[7]
				}
			return None
		finally:
			conn.close()
	
	def create_session(self, user_id: str) -> str:
		"""Create session token for user."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		conn.execute("PRAGMA busy_timeout = 30000")
		cursor = conn.cursor()
		
		try:
			session_id = secrets.token_hex(16)
			token = secrets.token_urlsafe(32)
			created_at = utc_now_naive_iso()
			expires_at = (utc_now().replace(tzinfo=None) + timedelta(days=7)).isoformat()
			
			cursor.execute("""
				INSERT INTO sessions (id, user_id, token, created_at, expires_at)
				VALUES (?, ?, ?, ?, ?)
			""", (session_id, user_id, token, created_at, expires_at))
			
			conn.commit()
			return token
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def cleanup_expired_sessions(self) -> int:
		"""Remove expired sessions from database. Returns number of deleted rows."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		try:
			cursor.execute("DELETE FROM sessions WHERE expires_at <= ?", (utc_now_naive_iso(),))
			conn.commit()
			deleted = cursor.rowcount
			if deleted:
				logger.info("Cleaned up %d expired sessions", deleted)
			return deleted
		except Exception as e:
			logger.warning("Error during session cleanup: %s", e)
			return 0
		finally:
			conn.close()

	def verify_session(self, token: str) -> Optional[str]:
		"""Verify session token and return user ID.

		Periodically cleans up expired sessions (every _SESSION_CLEANUP_INTERVAL calls).
		"""
		global _session_verify_counter
		with _session_counter_lock:
			_session_verify_counter += 1
			should_cleanup = (_session_verify_counter % _SESSION_CLEANUP_INTERVAL == 0)

		if should_cleanup:
			try:
				self.cleanup_expired_sessions()
			except Exception:
				pass

		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()

		try:
			cursor.execute("""
				SELECT user_id FROM sessions WHERE token = ? AND expires_at > ?
			""", (token, utc_now_naive_iso()))
			row = cursor.fetchone()

			if row:
				return row[0]
			return None
		finally:
			conn.close()

	def refresh_session(self, token: str) -> Optional[str]:
		"""Extend an existing, non-expired session by 7 days. Returns new expiry ISO string, or None."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		conn.execute("PRAGMA busy_timeout = 30000")
		cursor = conn.cursor()
		try:
			cursor.execute(
				"SELECT id FROM sessions WHERE token = ? AND expires_at > ?",
				(token, utc_now_naive_iso()),
			)
			row = cursor.fetchone()
			if not row:
				return None
			new_expiry = (utc_now().replace(tzinfo=None) + timedelta(days=7)).isoformat()
			cursor.execute(
				"UPDATE sessions SET expires_at = ? WHERE token = ?",
				(new_expiry, token),
			)
			conn.commit()
			return new_expiry
		except Exception as e:
			logger.warning("Error refreshing session: %s", e)
			return None
		finally:
			conn.close()


class ScanDB:
	"""Database interface for storing scan results."""
	
	def __init__(self, db_path: str = "data/scans.db"):
		self.db_path = db_path
		self._init_db()
	
	def _init_db(self) -> None:
		"""Initialize database schema."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS scans (
				id TEXT PRIMARY KEY,
				user_id TEXT,
				timestamp TEXT,
				path TEXT,
				rules_count INTEGER,
				findings_count INTEGER,
				report_data TEXT,
				status TEXT DEFAULT 'queued',
				progress INTEGER DEFAULT 0,
				total_rules INTEGER DEFAULT 0,
				checked_rules INTEGER DEFAULT 0,
				start_time TEXT,
				end_time TEXT,
				duration_seconds REAL,
				files_scanned INTEGER DEFAULT 0,
				lines_scanned INTEGER DEFAULT 0,
				ai_enabled BOOLEAN DEFAULT 0,
				ai_model TEXT,
				ai_requests_count INTEGER DEFAULT 0,
				ai_response_time_avg REAL,
				cache_hits INTEGER DEFAULT 0,
				cache_misses INTEGER DEFAULT 0,
				FOREIGN KEY (user_id) REFERENCES users(id)
			)
		""")
		
		# Migrate existing tables if columns are missing
		try:
			cursor.execute("SELECT status FROM scans LIMIT 1")
		except sqlite3.OperationalError:
			# Add missing columns
			try:
				cursor.execute("ALTER TABLE scans ADD COLUMN status TEXT DEFAULT 'completed'")
			except:
				pass
			try:
				cursor.execute("ALTER TABLE scans ADD COLUMN progress INTEGER DEFAULT 100")
			except:
				pass
			try:
				cursor.execute("ALTER TABLE scans ADD COLUMN total_rules INTEGER DEFAULT 0")
			except:
				pass
			try:
				cursor.execute("ALTER TABLE scans ADD COLUMN checked_rules INTEGER DEFAULT 0")
			except:
				pass
		
		# Add new statistics columns
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN start_time TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN end_time TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN duration_seconds REAL")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN files_scanned INTEGER DEFAULT 0")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN lines_scanned INTEGER DEFAULT 0")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN ai_enabled BOOLEAN DEFAULT 0")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN ai_model TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN ai_requests_count INTEGER DEFAULT 0")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN ai_response_time_avg REAL")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN cache_hits INTEGER DEFAULT 0")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN cache_misses INTEGER DEFAULT 0")
		except sqlite3.OperationalError:
			pass  # Column already exists
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS findings (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				scan_id TEXT,
				file TEXT,
				line INTEGER,
				rule_id TEXT,
				vulnerability_type TEXT,
				cwe_id TEXT,
				severity TEXT,
				code_snippet TEXT,
				description TEXT,
				recommendation TEXT,
				FOREIGN KEY (scan_id) REFERENCES scans(id)
			)
		""")
		
		# Add description and recommendation columns if they don't exist (migration)
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN description TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN recommendation TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN vulnerability_type TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN cwe_id TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists
		
		# Add new fields for enhanced vulnerability analysis
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN attack_vector TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists

		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN impact TEXT")
		except sqlite3.OperationalError:
			pass  # Column already exists

		# False-positive support
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN is_false_positive BOOLEAN DEFAULT 0")
		except sqlite3.OperationalError:
			pass

		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN fp_reason TEXT")
		except sqlite3.OperationalError:
			pass

		# Exploitability score
		try:
			cursor.execute("ALTER TABLE findings ADD COLUMN exploitability_score REAL")
		except sqlite3.OperationalError:
			pass

		# Baseline scan support
		try:
			cursor.execute("ALTER TABLE scans ADD COLUMN is_baseline BOOLEAN DEFAULT 0")
		except sqlite3.OperationalError:
			pass

		conn.commit()
		conn.close()
	
	def save_scan(self, scan_id: str, report: Dict[str, Any], user_id: Optional[str] = None, 
				  stats: Optional[Dict[str, Any]] = None) -> None:
		"""Save scan report to database."""
		conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
		conn.execute("PRAGMA busy_timeout = 30000")
		cursor = conn.cursor()
		
		try:
			timestamp = report.get("timestamp", utc_now_naive_iso())
			path = report.get("path", "")
			findings = report.get("findings", [])
			
			# Extract statistics
			stats = stats or {}
			start_time = stats.get("start_time")
			end_time = stats.get("end_time")
			duration_seconds = stats.get("duration_seconds")
			files_scanned = stats.get("files_scanned", 0)
			lines_scanned = stats.get("lines_scanned", 0)
			ai_enabled = stats.get("ai_enabled", False)
			ai_model = stats.get("ai_model")
			ai_requests_count = stats.get("ai_requests_count", 0)
			ai_response_time_avg = stats.get("ai_response_time_avg")
			cache_hits = stats.get("cache_hits", 0)
			cache_misses = stats.get("cache_misses", 0)
			
			# Check if scan already exists
			cursor.execute("SELECT id FROM scans WHERE id = ?", (scan_id,))
			exists = cursor.fetchone()
			
			if exists:
				# Update existing scan
				cursor.execute("""
					UPDATE scans 
					SET timestamp = ?, path = ?, rules_count = ?, findings_count = ?, report_data = ?, 
						status = 'completed', progress = 100, start_time = ?, end_time = ?, duration_seconds = ?,
						files_scanned = ?, lines_scanned = ?, ai_enabled = ?, ai_model = ?, 
						ai_requests_count = ?, ai_response_time_avg = ?, cache_hits = ?, cache_misses = ?
					WHERE id = ?
				""", (timestamp, path, 0, len(findings), json.dumps(report), 
					  start_time, end_time, duration_seconds, files_scanned, lines_scanned,
					  ai_enabled, ai_model, ai_requests_count, ai_response_time_avg, 
					  cache_hits, cache_misses, scan_id))
			else:
				# Insert new scan
				cursor.execute("""
					INSERT INTO scans (id, user_id, timestamp, path, rules_count, findings_count, report_data, 
									  status, progress, start_time, end_time, duration_seconds, files_scanned, 
									  lines_scanned, ai_enabled, ai_model, ai_requests_count, ai_response_time_avg, 
									  cache_hits, cache_misses)
					VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', 100, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				""", (scan_id, user_id, timestamp, path, 0, len(findings), json.dumps(report),
					  start_time, end_time, duration_seconds, files_scanned, lines_scanned,
					  ai_enabled, ai_model, ai_requests_count, ai_response_time_avg, 
					  cache_hits, cache_misses))
			
			# Delete old findings
			cursor.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
			
			# Insert new findings
			findings_inserted = 0
			for finding in findings:
				cursor.execute("""
					INSERT INTO findings (scan_id, file, line, rule_id, vulnerability_type, cwe_id, severity, code_snippet, description, recommendation, attack_vector, impact, exploitability_score)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				""", (
					scan_id,
					finding.get("file") or finding.get("file_path", ""),
					finding.get("line") or finding.get("line_number", 1),
					finding.get("rule_id") or finding.get("rule_name", ""),
					finding.get("vulnerability_type", ""),
					finding.get("cwe_id"),
					finding.get("severity", "LOW"),
					finding.get("code_snippet", "")[:500],  # Limit snippet length
					finding.get("description", ""),
					finding.get("recommendation", ""),
					finding.get("attack_vector", ""),
					finding.get("impact", ""),
					finding.get("exploitability_score")
				))
				findings_inserted += 1
			
			if findings_inserted == 0 and len(findings) > 0:
				import logging
				logging.warning(f"[save_scan] No findings were inserted! Findings count: {len(findings)}, first finding: {findings[0] if findings else None}")
			else:
				import logging
				logging.info(f"[save_scan] Inserted {findings_inserted} findings for scan {scan_id}")
			
			conn.commit()
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
		"""Get scan by ID."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT id, user_id, timestamp, path, findings_count, status, progress, total_rules, checked_rules,
			   start_time, end_time, duration_seconds, files_scanned, lines_scanned,
			   ai_enabled, ai_model, ai_requests_count, ai_response_time_avg,
			   cache_hits, cache_misses
			FROM scans WHERE id = ?
		""", (scan_id,))
		row = cursor.fetchone()
		conn.close()
		
		if row:
			findings = self.get_findings(scan_id)
			scan_data = {
				"id": row[0],
				"user_id": row[1],
				"timestamp": row[2],
				"path": row[3],
				"findings_count": row[4],
				"status": row[5],
				"progress": row[6],
				"total_rules": row[7],
				"checked_rules": row[8],
				"start_time": row[9],
				"end_time": row[10],
				"duration_seconds": row[11],
				"files_scanned": row[12],
				"lines_scanned": row[13],
				"ai_enabled": row[14],
				"ai_model": row[15],
				"ai_requests_count": row[16],
				"ai_response_time_avg": row[17],
				"cache_hits": row[18],
				"cache_misses": row[19],
				"findings": findings
			}
			import logging
			logging.info(f"[get_scan] Returning scan {scan_id} with {len(findings)} findings from DB")
			return scan_data
		return None
	
	def list_scans(self, limit: int = 100, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
		"""List recent scans."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		
		if user_id:
			# Include both user's scans and real-time scans (user_id IS NULL)
			cursor.execute("""
				SELECT id, timestamp, path, findings_count, status, progress, user_id
				FROM scans
				WHERE user_id = ? OR user_id IS NULL
				ORDER BY timestamp DESC
				LIMIT ?
			""", (user_id, limit))
		else:
			cursor.execute("""
				SELECT id, timestamp, path, findings_count, status, progress, user_id
				FROM scans
				ORDER BY timestamp DESC
				LIMIT ?
			""", (limit,))
		
		rows = cursor.fetchall()
		conn.close()
		
		return [
			{
				"id": row[0],
				"timestamp": row[1],
				"path": row[2],
				"findings_count": row[3],
				"status": row[4] if len(row) > 4 else "completed",
				"progress": row[5] if len(row) > 5 else 100,
				"user_id": row[6] if len(row) > 6 else None
			}
			for row in rows
		]
	
	def create_scan_entry(self, scan_id: str, user_id: Optional[str], path: str, total_rules: int) -> None:
		"""Create scan entry in database with queued status."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			cursor.execute("""
				INSERT INTO scans (id, user_id, timestamp, path, rules_count, findings_count, report_data, status, progress, total_rules, checked_rules)
				VALUES (?, ?, ?, ?, 0, 0, '{}', 'queued', 0, ?, 0)
			""", (scan_id, user_id, utc_now_naive_iso(), path, total_rules))
			conn.commit()
		finally:
			conn.close()
	
	def update_scan_status(self, scan_id: str, status: str, progress: int = 0) -> None:
		"""Update scan status and progress."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			cursor.execute("""
				UPDATE scans SET status = ?, progress = ?
				WHERE id = ?
			""", (status, progress, scan_id))
			conn.commit()
		finally:
			conn.close()
	
	def update_scan_progress(self, scan_id: str, checked_rules: int) -> None:
		"""Update scan progress."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			cursor.execute("SELECT total_rules FROM scans WHERE id = ?", (scan_id,))
			row = cursor.fetchone()
			if row:
				total = row[0]
				progress = int((checked_rules / total * 100)) if total > 0 else 0
				cursor.execute("""
					UPDATE scans SET checked_rules = ?, progress = ?
					WHERE id = ?
				""", (checked_rules, progress, scan_id))
				conn.commit()
		finally:
			conn.close()

	def add_findings_to_scan(self, scan_id: str, findings: List[Dict[str, Any]], files_scanned: int = 0) -> None:
		"""Add findings to an existing scan incrementally."""
		# Always update files_scanned counter even if no findings (to track processed files)
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			# Insert new findings
			for finding in findings:
				cursor.execute("""
					INSERT INTO findings (scan_id, file, line, rule_id, vulnerability_type, cwe_id, severity, code_snippet, description, recommendation, attack_vector, impact, exploitability_score)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				""", (
					scan_id,
					finding.get("file", ""),
					finding.get("line", 1),
					finding.get("rule_id", ""),
					finding.get("vulnerability_type", ""),
					finding.get("cwe_id"),
					finding.get("severity", "LOW"),
					finding.get("code_snippet", "")[:500],
					finding.get("description", ""),
					finding.get("recommendation", ""),
					finding.get("attack_vector", ""),
					finding.get("impact", ""),
					finding.get("exploitability_score")
				))
			
			# Update scan statistics
			cursor.execute("SELECT findings_count, files_scanned FROM scans WHERE id = ?", (scan_id,))
			row = cursor.fetchone()
			if row:
				old_findings_count = row[0] or 0
				old_files_scanned = row[1] or 0
				new_findings_count = old_findings_count + len(findings)
				# Always increment files_scanned if files_scanned parameter is provided
				new_files_scanned = old_files_scanned + files_scanned if files_scanned > 0 else old_files_scanned
				
				cursor.execute("""
					UPDATE scans 
					SET findings_count = ?, files_scanned = ?
					WHERE id = ?
				""", (new_findings_count, new_files_scanned, scan_id))
			
			conn.commit()
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def update_progress_and_total(self, scan_id: str, checked_rules: int, total_rules: int, status: Optional[str] = None) -> None:
		"""Atomically update checked_rules, total_rules, progress (and optional status)."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			progress = int((checked_rules / total_rules * 100)) if total_rules > 0 else 0
			if status:
				cursor.execute(
					"""
					UPDATE scans SET checked_rules = ?, total_rules = ?, progress = ?, status = ?
					WHERE id = ?
					""",
					(checked_rules, total_rules, progress, status, scan_id),
				)
			else:
				cursor.execute(
					"""
					UPDATE scans SET checked_rules = ?, total_rules = ?, progress = ?
					WHERE id = ?
					""",
					(checked_rules, total_rules, progress, scan_id),
				)
			conn.commit()
		finally:
			conn.close()

	def delete_scan(self, scan_id: str) -> bool:
		"""Delete a scan and its findings. Returns True if a row was deleted."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			# Delete related findings first
			cursor.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
			# Delete the scan row
			cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
			deleted = cursor.rowcount > 0
			conn.commit()
			return deleted
		finally:
			conn.close()
	
	def get_findings(self, scan_id: str) -> List[Dict[str, Any]]:
		"""Get all findings for a scan."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT id, file, line, rule_id, vulnerability_type, cwe_id, severity, code_snippet,
			       description, recommendation, attack_vector, impact,
			       is_false_positive, fp_reason, exploitability_score
			FROM findings
			WHERE scan_id = ?
		""", (scan_id,))
		rows = cursor.fetchall()
		conn.close()

		findings_list = [
			{
				"id": row[0],
				"file": row[1],
				"file_path": row[1],
				"line": row[2],
				"line_number": row[2],
				"rule_id": row[3],
				"rule_name": row[3],
				"vulnerability_type": row[4] if len(row) > 4 else "",
				"cwe_id": row[5] if len(row) > 5 else "",
				"severity": row[6] if len(row) > 6 else "LOW",
				"code_snippet": row[7] if len(row) > 7 else "",
				"description": row[8] if len(row) > 8 else "",
				"recommendation": row[9] if len(row) > 9 else "",
				"attack_vector": row[10] if len(row) > 10 else "",
				"impact": row[11] if len(row) > 11 else "",
				"is_false_positive": bool(row[12]) if len(row) > 12 else False,
				"fp_reason": row[13] if len(row) > 13 else None,
				"exploitability_score": row[14] if len(row) > 14 else None,
			}
			for row in rows
		]
		
		import logging
		logging.info(f"[get_findings] Returning {len(findings_list)} findings for scan {scan_id}")
		
		return findings_list
	
	def get_findings_by_severity(self, scan_id: str, severity: str) -> List[Dict[str, Any]]:
		"""Get findings filtered by severity."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT file, line, rule_id, vulnerability_type, cwe_id, severity, code_snippet
			FROM findings
			WHERE scan_id = ? AND severity = ?
		""", (scan_id, severity))
		rows = cursor.fetchall()
		conn.close()
		
		return [
			{
				"file": row[0],
				"line": row[1],
				"rule_id": row[2],
				"vulnerability_type": row[3] if len(row) > 3 else "",
				"cwe_id": row[4] if len(row) > 4 else "",
				"severity": row[5] if len(row) > 5 else "LOW",
				"code_snippet": row[6] if len(row) > 6 else ""
			}
			for row in rows
		]
	
	def get_scan_statistics(self, scan_id: str) -> Optional[Dict[str, Any]]:
		"""Get detailed statistics for a scan."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT start_time, end_time, duration_seconds, files_scanned, lines_scanned,
				   ai_enabled, ai_model, ai_requests_count, ai_response_time_avg,
				   cache_hits, cache_misses, findings_count
			FROM scans WHERE id = ?
		""", (scan_id,))
		row = cursor.fetchone()
		conn.close()
		
		if row:
			return {
				"start_time": row[0],
				"end_time": row[1],
				"duration_seconds": row[2],
				"files_scanned": row[3],
				"lines_scanned": row[4],
				"ai_enabled": row[5],
				"ai_model": row[6],
				"ai_requests_count": row[7],
				"ai_response_time_avg": row[8],
				"cache_hits": row[9],
				"cache_misses": row[10],
				"findings_count": row[11],
				"cache_hit_rate": row[9] / (row[9] + row[10]) if (row[9] + row[10]) > 0 else 0,
				"files_per_second": row[3] / row[2] if row[2] and row[2] > 0 else 0,
				"lines_per_second": row[4] / row[2] if row[2] and row[2] > 0 else 0
			}
		return None
	
	def get_scan_comparison(self, scan_id1: str, scan_id2: str) -> Optional[Dict[str, Any]]:
		"""Compare two scans."""
		stats1 = self.get_scan_statistics(scan_id1)
		stats2 = self.get_scan_statistics(scan_id2)
		
		if not stats1 or not stats2:
			return None
		
		return {
			"scan1": stats1,
			"scan2": stats2,
			"comparison": {
				"duration_diff": stats2["duration_seconds"] - stats1["duration_seconds"],
				"files_diff": stats2["files_scanned"] - stats1["files_scanned"],
				"lines_diff": stats2["lines_scanned"] - stats1["lines_scanned"],
				"findings_diff": stats2["findings_count"] - stats1["findings_count"],
				"ai_requests_diff": stats2["ai_requests_count"] - stats1["ai_requests_count"],
				"cache_hit_rate_diff": stats2["cache_hit_rate"] - stats1["cache_hit_rate"]
			}
		}
	
	def get_detailed_scan_comparison(self, scan_id1: str, scan_id2: str) -> Optional[Dict[str, Any]]:
		"""Get detailed comparison of two scans including findings diff."""
		scan1 = self.get_scan(scan_id1)
		scan2 = self.get_scan(scan_id2)
		
		if not scan1 or not scan2:
			return None
		
		# Ensure findings are loaded (may be None or missing)
		findings1 = scan1.get("findings")
		if findings1 is None:
			findings1 = self.get_findings(scan_id1)
			scan1["findings"] = findings1
		
		findings2 = scan2.get("findings")
		if findings2 is None:
			findings2 = self.get_findings(scan_id2)
			scan2["findings"] = findings2
		
		# Ensure findings are lists
		if not isinstance(findings1, list):
			findings1 = []
		if not isinstance(findings2, list):
			findings2 = []

		# Fallback: enrich missing code_snippet from stored report_data (no rescan needed)
		def _load_report_snippets(sid: str) -> Dict[str, str]:
			conn = sqlite3.connect(self.db_path)
			cursor = conn.cursor()
			try:
				cursor.execute("SELECT report_data FROM scans WHERE id = ?", (sid,))
				row = cursor.fetchone()
				if not row or not row[0]:
					return {}
				import json as _json
				try:
					report = _json.loads(row[0])
				except Exception:
					return {}
				mapping: Dict[str, str] = {}
				for f in (report.get("findings") or []):
					key = f"{f.get('file','')}:{f.get('line','')}:{f.get('rule_id','')}"
					cs = f.get("code_snippet") or ""
					if cs:
						mapping[key] = cs
				return mapping
			finally:
				conn.close()

		map1 = _load_report_snippets(scan_id1)
		map2 = _load_report_snippets(scan_id2)
		for f in findings1:
			if not f.get("code_snippet"):
				k = f"{f.get('file','')}:{f.get('line','')}:{f.get('rule_id','')}"
				if k in map1:
					f["code_snippet"] = map1[k][:500]
		for f in findings2:
			if not f.get("code_snippet"):
				k = f"{f.get('file','')}:{f.get('line','')}:{f.get('rule_id','')}"
				if k in map2:
					f["code_snippet"] = map2[k][:500]
		
		# Create sets for comparison
		def create_finding_key(finding):
			# Create a unique key for each finding based on file, line, and rule_id
			return f"{finding.get('file', '')}:{finding.get('line', '')}:{finding.get('rule_id', '')}"
		
		findings1_keys = {create_finding_key(f): f for f in findings1}
		findings2_keys = {create_finding_key(f): f for f in findings2}
		
		# Find differences
		common_keys = set(findings1_keys.keys()) & set(findings2_keys.keys())
		only_in_scan1 = set(findings1_keys.keys()) - set(findings2_keys.keys())
		only_in_scan2 = set(findings2_keys.keys()) - set(findings1_keys.keys())
		
		# Analyze severity changes
		severity_changes = []
		for key in common_keys:
			finding1 = findings1_keys[key]
			finding2 = findings2_keys[key]
			if finding1.get("severity") != finding2.get("severity"):
				severity_changes.append({
					"file": finding1.get("file"),
					"line": finding1.get("line"),
					"rule_id": finding1.get("rule_id"),
					"old_severity": finding1.get("severity"),
					"new_severity": finding2.get("severity")
				})
		
		# Count findings by severity
		def count_by_severity(findings):
			counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
			for finding in findings:
				severity = finding.get("severity", "LOW").upper()
				if severity in counts:
					counts[severity] += 1
			return counts
		
		severity_counts1 = count_by_severity(findings1)
		severity_counts2 = count_by_severity(findings2)
		
		# Find new and fixed vulnerabilities
		new_vulnerabilities = [findings2_keys[key] for key in only_in_scan2]
		fixed_vulnerabilities = [findings1_keys[key] for key in only_in_scan1]
		
		return {
			"scan1": {
				"id": scan_id1,
				"timestamp": scan1.get("timestamp"),
				"path": scan1.get("path"),
				"findings_count": len(findings1),
				"severity_counts": severity_counts1
			},
			"scan2": {
				"id": scan_id2,
				"timestamp": scan2.get("timestamp"),
				"path": scan2.get("path"),
				"findings_count": len(findings2),
				"severity_counts": severity_counts2
			},
			"comparison": {
				"total_findings_diff": len(findings2) - len(findings1),
				"new_vulnerabilities": new_vulnerabilities,
				"fixed_vulnerabilities": fixed_vulnerabilities,
				"severity_changes": severity_changes,
				"severity_diff": {
					"CRITICAL": severity_counts2["CRITICAL"] - severity_counts1["CRITICAL"],
					"HIGH": severity_counts2["HIGH"] - severity_counts1["HIGH"],
					"MEDIUM": severity_counts2["MEDIUM"] - severity_counts1["MEDIUM"],
					"LOW": severity_counts2["LOW"] - severity_counts1["LOW"]
				},
				"summary": {
					"new_count": len(new_vulnerabilities),
					"fixed_count": len(fixed_vulnerabilities),
					"changed_count": len(severity_changes),
					"improvement_score": len(fixed_vulnerabilities) - len(new_vulnerabilities)
				}
			}
		}
	
	# Custom Rules Management
	def create_custom_rule(self, user_id: str, name: str, description: str, language: str, 
	                       pattern: str, severity: str = "MEDIUM") -> str:
		"""Create a new custom rule."""
		rule_id = str(uuid.uuid4())
		now = utc_now_naive_iso()
		
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		try:
			cursor.execute("""
				INSERT INTO custom_rules (id, user_id, name, description, language, pattern, severity, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			""", (rule_id, user_id, name, description, language, pattern, severity, now, now))
			conn.commit()
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
		
		return rule_id
	
	def get_custom_rules(self, user_id: str) -> List[Dict[str, Any]]:
		"""Get all custom rules for a user."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT id, name, description, language, pattern, severity, enabled, created_at, updated_at
			FROM custom_rules WHERE user_id = ? ORDER BY created_at DESC
		""", (user_id,))
		rows = cursor.fetchall()
		conn.close()
		
		return [{
			"id": row[0],
			"name": row[1],
			"description": row[2],
			"language": row[3],
			"pattern": row[4],
			"severity": row[5],
			"enabled": bool(row[6]),
			"created_at": row[7],
			"updated_at": row[8]
		} for row in rows]
	
	def update_custom_rule(self, rule_id: str, user_id: str, **kwargs) -> bool:
		"""Update a custom rule."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		
		# Build update query dynamically
		updates = []
		values = []
		for key, value in kwargs.items():
			if key in ['name', 'description', 'language', 'pattern', 'severity', 'enabled']:
				updates.append(f"{key} = ?")
				values.append(value)
		
		if not updates:
			conn.close()
			return False
		
		values.append(utc_now_naive_iso())  # updated_at
		values.extend([rule_id, user_id])
		
		try:
			cursor.execute(f"""
				UPDATE custom_rules 
				SET {', '.join(updates)}, updated_at = ?
				WHERE id = ? AND user_id = ?
			""", values)
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	def delete_custom_rule(self, rule_id: str, user_id: str) -> bool:
		"""Delete a custom rule."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		try:
			cursor.execute("DELETE FROM custom_rules WHERE id = ? AND user_id = ?", (rule_id, user_id))
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	# Whitelist Management
	def add_to_whitelist(self, user_id: str, rule_id: str = None, file_pattern: str = None, 
	                     line_pattern: str = None, reason: str = "") -> str:
		"""Add an entry to the whitelist."""
		entry_id = str(uuid.uuid4())
		now = utc_now_naive_iso()
		
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		try:
			cursor.execute("""
				INSERT INTO whitelist (id, user_id, rule_id, file_pattern, line_pattern, reason, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)
			""", (entry_id, user_id, rule_id, file_pattern, line_pattern, reason, now))
			conn.commit()
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
		
		return entry_id
	
	def get_whitelist(self, user_id: str) -> List[Dict[str, Any]]:
		"""Get whitelist entries for a user."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT id, rule_id, file_pattern, line_pattern, reason, created_at
			FROM whitelist WHERE user_id = ? ORDER BY created_at DESC
		""", (user_id,))
		rows = cursor.fetchall()
		conn.close()
		
		return [{
			"id": row[0],
			"rule_id": row[1],
			"file_pattern": row[2],
			"line_pattern": row[3],
			"reason": row[4],
			"created_at": row[5]
		} for row in rows]
	
	def remove_from_whitelist(self, entry_id: str, user_id: str) -> bool:
		"""Remove an entry from the whitelist."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		try:
			cursor.execute("DELETE FROM whitelist WHERE id = ? AND user_id = ?", (entry_id, user_id))
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
	
	# Blacklist Management
	def add_to_blacklist(self, user_id: str, file_pattern: str = None, directory_pattern: str = None, 
	                     reason: str = "") -> str:
		"""Add an entry to the blacklist."""
		entry_id = str(uuid.uuid4())
		now = utc_now_naive_iso()
		
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		try:
			cursor.execute("""
				INSERT INTO blacklist (id, user_id, file_pattern, directory_pattern, reason, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)
			""", (entry_id, user_id, file_pattern, directory_pattern, reason, now))
			conn.commit()
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()
		
		return entry_id
	
	def get_blacklist(self, user_id: str) -> List[Dict[str, Any]]:
		"""Get blacklist entries for a user."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		cursor.execute("""
			SELECT id, file_pattern, directory_pattern, reason, created_at
			FROM blacklist WHERE user_id = ? ORDER BY created_at DESC
		""", (user_id,))
		rows = cursor.fetchall()
		conn.close()
		
		return [{
			"id": row[0],
			"file_pattern": row[1],
			"directory_pattern": row[2],
			"reason": row[3],
			"created_at": row[4]
		} for row in rows]
	
	def remove_from_blacklist(self, entry_id: str, user_id: str) -> bool:
		"""Remove an entry from the blacklist."""
		conn = sqlite3.connect(self.db_path)
		cursor = conn.cursor()
		try:
			cursor.execute("DELETE FROM blacklist WHERE id = ? AND user_id = ?", (entry_id, user_id))
			conn.commit()
			return cursor.rowcount > 0
		except Exception as e:
			conn.rollback()
			raise e
		finally:
			conn.close()

	# ---------------------------------------------------------------------------
	# Vulnerability Trends
	# ---------------------------------------------------------------------------

	def get_trends(self, user_id: str, days: int = 30) -> Dict[str, Any]:
		"""Return findings grouped by date and severity over the last N days."""
		from datetime import timedelta
		cutoff = (utc_now().replace(tzinfo=None) - timedelta(days=days)).isoformat()

		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		cursor = conn.cursor()
		try:
			cursor.execute("""
				SELECT DATE(s.timestamp) AS day,
				       f.severity,
				       COUNT(*) AS cnt
				FROM findings f
				JOIN scans s ON f.scan_id = s.id
				WHERE (s.user_id = ? OR s.user_id IS NULL)
				  AND s.timestamp >= ?
				  AND (f.is_false_positive IS NULL OR f.is_false_positive = 0)
				GROUP BY day, f.severity
				ORDER BY day ASC
			""", (user_id, cutoff))
			rows = cursor.fetchall()
		finally:
			conn.close()

		# Build date-indexed buckets
		from collections import defaultdict
		daily: Dict[str, Dict[str, int]] = defaultdict(lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
		for day, severity, cnt in rows:
			sev = (severity or "LOW").upper()
			if sev in daily[day]:
				daily[day][sev] += cnt

		dates = sorted(daily.keys())
		return {
			"dates": dates,
			"critical": [daily[d]["CRITICAL"] for d in dates],
			"high": [daily[d]["HIGH"] for d in dates],
			"medium": [daily[d]["MEDIUM"] for d in dates],
			"low": [daily[d]["LOW"] for d in dates],
		}

	# ---------------------------------------------------------------------------
	# Baseline scan
	# ---------------------------------------------------------------------------

	def set_baseline(self, scan_id: str, user_id: str) -> bool:
		"""Mark scan_id as baseline; clears previous baseline for this user."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			# Clear existing baselines for user
			cursor.execute(
				"UPDATE scans SET is_baseline = 0 WHERE user_id = ? AND is_baseline = 1",
				(user_id,)
			)
			cursor.execute(
				"UPDATE scans SET is_baseline = 1 WHERE id = ? AND user_id = ?",
				(scan_id, user_id)
			)
			updated = cursor.rowcount > 0
			conn.commit()
			return updated
		finally:
			conn.close()

	def get_baseline_scan(self, user_id: str) -> Optional[str]:
		"""Return the scan_id of the current baseline scan for user_id, or None."""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			cursor.execute(
				"SELECT id FROM scans WHERE user_id = ? AND is_baseline = 1 LIMIT 1",
				(user_id,)
			)
			row = cursor.fetchone()
			return row[0] if row else None
		finally:
			conn.close()

	# ---------------------------------------------------------------------------
	# False-positive management
	# ---------------------------------------------------------------------------

	def toggle_false_positive(self, scan_id: str, finding_index: int, reason: str = "") -> Optional[bool]:
		"""Toggle the false-positive flag on a finding by its position in the scan.

		Returns the new is_false_positive value (True/False), or None if not found.
		"""
		conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
		try:
			cursor = conn.cursor()
			# Get all finding IDs for this scan (ordered by id for stable indexing)
			cursor.execute(
				"SELECT id, is_false_positive FROM findings WHERE scan_id = ? ORDER BY id ASC",
				(scan_id,)
			)
			rows = cursor.fetchall()
			if finding_index < 0 or finding_index >= len(rows):
				return None
			finding_db_id, current_fp = rows[finding_index]
			new_fp = not bool(current_fp)
			cursor.execute(
				"UPDATE findings SET is_false_positive = ?, fp_reason = ? WHERE id = ?",
				(1 if new_fp else 0, reason if new_fp else None, finding_db_id)
			)
			conn.commit()
			return new_fp
		finally:
			conn.close()

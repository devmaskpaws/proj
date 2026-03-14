from fastapi import FastAPI, UploadFile, File, Header, Form, WebSocket, Request, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
# slowapi is managed via routes.deps (single Limiter instance)
from typing import Optional, List, Dict, Any
import logging
import io
import os
import re
import sys
import uuid
import tempfile
import shutil
import asyncio
import json
import hashlib
from pathlib import Path
import time
import threading
from collections import deque
try:
    import psutil  # type: ignore
except Exception:
    psutil = None

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from sast_yaml_rules.web.backend.db import UserDB, ScanDB
from sast_yaml_rules.web.backend.rbac import RBAC
from sast_yaml_rules.web.backend.config import resolve_allowed_origins, resolve_rules_dir
from sast_yaml_rules.web.backend.health import build_health_response, collect_route_summaries
from sast_yaml_rules.time_utils import utc_now_iso

# Initialize FastAPI app
app = FastAPI(title="SAST Scanner API", version="1.0.0")

# Rate limiting — using the single Limiter instance from routes.deps
# (will be registered on app.state once deps is imported below)
_limiter = None  # set below after deps import

# Resolve frontend dist path (support both repo and docker layout)
def _resolve_frontend_dist() -> Path:
	# Repo layout: <repo>/sast_yaml_rules/web/frontend/dist
	repo_dist = Path(__file__).parent.parent.parent / "frontend" / "dist"
	if repo_dist.exists():
		return repo_dist
	# Docker layout: /app/web/frontend/dist
	docker_dist = Path(__file__).parent.parent.parent.parent / "web" / "frontend" / "dist"
	if docker_dist.exists():
		return docker_dist
	return repo_dist  # default

# Mount static files for frontend
_FRONTEND_DIST = _resolve_frontend_dist()
if _FRONTEND_DIST.exists():
	assets_dir = _FRONTEND_DIST / "assets"
	if assets_dir.exists():
		try:
			app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")
		except:
			pass

# CORS middleware — origins configurable via SAST_ALLOWED_ORIGINS env var
# Example: SAST_ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com
_allowed_origins_env = os.environ.get("SAST_ALLOWED_ORIGINS", "").strip()
_CORS_ORIGINS: list = resolve_allowed_origins(_allowed_origins_env)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize databases
user_db = UserDB(db_path="data/users.db")
scan_db = ScanDB(db_path="data/scans.db")
rbac = RBAC()

# Wire shared db singletons into the routes.deps module so that
# route modules can access them via `deps.user_db` at call time.
from sast_yaml_rules.web.backend.routes import deps as _route_deps
_route_deps.user_db = user_db
_route_deps.scan_db = scan_db
_route_deps.rbac = rbac

# Use the single Limiter instance from routes.deps across the whole app
_limiter = _route_deps.limiter  # noqa: F811
if _route_deps.SLOWAPI_AVAILABLE and _limiter:
    from slowapi.errors import RateLimitExceeded
    from slowapi import _rate_limit_exceeded_handler
    app.state.limiter = _limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Register extracted routers (auth and rules/whitelist/blacklist)
from sast_yaml_rules.web.backend.routes.auth import router as _auth_router
from sast_yaml_rules.web.backend.routes.rules import router as _rules_router
app.include_router(_auth_router)
app.include_router(_rules_router)

# New feature routers
from sast_yaml_rules.web.backend.routes.cicd import router as _cicd_router
from sast_yaml_rules.web.backend.routes.scan_inputs import router as _scan_inputs_router
from sast_yaml_rules.web.backend.routes.notifications import router as _notifications_router
from sast_yaml_rules.web.backend.routes.ai import router as _ai_router
from sast_yaml_rules.web.backend.routes.policy import router as _policy_router
app.include_router(_cicd_router)
app.include_router(_scan_inputs_router)
app.include_router(_notifications_router)
app.include_router(_ai_router)
app.include_router(_policy_router)

# Ensure auxiliary tables exist (for older DBs)
def _ensure_aux_tables():
	import sqlite3
	conn = sqlite3.connect("data/scans.db")
	cur = conn.cursor()
	cur.execute(
		"""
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
		"""
	)
	cur.execute(
		"""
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
		"""
	)
	cur.execute(
		"""
		CREATE TABLE IF NOT EXISTS blacklist (
			id TEXT PRIMARY KEY,
			user_id TEXT,
			file_pattern TEXT,
			directory_pattern TEXT,
			reason TEXT,
			created_at TEXT NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id)
		)
		"""
	)
	conn.commit()
	conn.close()

_ensure_aux_tables()

# Initialize logger (simplified)
class Logger:
	def __init__(self) -> None:
		# Use uvicorn error logger so messages appear in docker logs immediately
		self._logger = logging.getLogger("uvicorn.error")
	def log_error(self, msg: str) -> None:
		try:
			self._logger.error(msg)
		except Exception:
			print(f"[ERROR] {msg}", file=sys.stderr, flush=True)
	def log_info(self, msg: str) -> None:
		try:
			self._logger.info(msg)
		except Exception:
			print(f"[INFO] {msg}", flush=True)
	def log_warning(self, msg: str) -> None:
		try:
			self._logger.warning(msg)
		except Exception:
			print(f"[WARN] {msg}", flush=True)

logger = Logger()

# ---------------------------------------------------------------------------
# Pydantic request/response models
# ---------------------------------------------------------------------------
from pydantic import BaseModel, Field

class VerifyTokenRequest(BaseModel):
    token: str

class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str

class CustomRuleRequest(BaseModel):
    name: str
    description: str = ""
    language: str = "python"
    pattern: str
    severity: str = Field(default="MEDIUM", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")

class WhitelistRequest(BaseModel):
    rule_id: Optional[str] = None
    file_pattern: Optional[str] = None
    line_pattern: Optional[str] = None
    reason: str = ""

class BlacklistRequest(BaseModel):
    file_pattern: Optional[str] = None
    directory_pattern: Optional[str] = None
    reason: str = ""

class TokenRefreshRequest(BaseModel):
    token: Optional[str] = None

# ---------------------------------------------------------------------------
# Default rules directory - resolve repo and container layouts consistently
_DEFAULT_RULES_DIR = resolve_rules_dir(os.environ.get("SAST_RULES_DIR"), base_file=__file__)

# Content-hash cache file
_CACHE_FILE = "data/result_cache.json"
# Lock preventing race conditions when multiple requests read/write the cache concurrently
_cache_file_lock = threading.Lock()

def _load_user_cache(user_id: Optional[str]) -> Dict[str, str]:
    """Load per-user content-hash cache mapping file_hash -> scan_id (thread-safe)."""
    with _cache_file_lock:
        base = _load_result_cache()
    # New schema: {"by_user": {user_id: {file_hash: scan_id}}}
    if isinstance(base, dict) and "by_user" in base:
        if not user_id:
            return {}
        return dict(base.get("by_user", {}).get(str(user_id), {}))
    # Legacy: {file_hash: scan_id} (global). Do not share across users.
    return {}

def _save_user_cache(user_id: Optional[str], mapping: Dict[str, str]) -> None:
    """Save per-user cache section atomically (thread-safe)."""
    if not user_id:
        return
    with _cache_file_lock:
        full: Dict[str, Any] = {}
        if os.path.exists(_CACHE_FILE):
            try:
                with open(_CACHE_FILE, "r") as f:
                    full = json.load(f)
            except Exception:
                full = {}
        if "by_user" not in full or not isinstance(full.get("by_user"), dict):
            full["by_user"] = {}
        full["by_user"][str(user_id)] = mapping or {}
        os.makedirs(os.path.dirname(_CACHE_FILE), exist_ok=True)
        # Atomic write: write to temp file then rename to avoid partial reads
        tmp_path = _CACHE_FILE + ".tmp"
        with open(tmp_path, "w") as f:
            json.dump(full, f)
        os.replace(tmp_path, _CACHE_FILE)

def _sha256_file(filepath: str) -> str:
	"""Calculate SHA256 hash of file."""
	sha256 = hashlib.sha256()
	with open(filepath, "rb") as f:
		for chunk in iter(lambda: f.read(4096), b""):
			sha256.update(chunk)
	return sha256.hexdigest()

def _load_result_cache() -> Dict[str, str]:
	"""Load content-hash to scan_id mapping."""
	if os.path.exists(_CACHE_FILE):
		try:
			with open(_CACHE_FILE, "r") as f:
				return json.load(f)
		except:
			pass
	return {}

def _save_result_cache(cache: Dict[str, str]):
	"""Save content-hash to scan_id mapping."""
	os.makedirs(os.path.dirname(_CACHE_FILE), exist_ok=True)
	with open(_CACHE_FILE, "w") as f:
		json.dump(cache, f)


# API endpoints

@app.get("/api/health")
async def health(debug: Optional[str] = None, token: Optional[str] = None):
	"""Health check endpoint with UI-friendly structure."""
	return build_health_response(
		app.routes,
		psutil_module=psutil,
		debug=str(debug).lower() in ("1", "true", "yes", "on"),
		version=app.version,
	)


@app.get("/api/debug/routes")
async def debug_routes():
	return {"routes": collect_route_summaries(app.routes)}


@app.post("/api/scan/dependencies")
async def scan_dependencies(files: List[UploadFile] = File(...), token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Scan dependency files for vulnerabilities."""
	# Support token via query param or Authorization header
	if (not token) and authorization:
		auth = authorization.strip()
		if auth.lower().startswith("bearer "):
			token = auth.split(" ", 1)[1]
	user_id = user_db.verify_session(token) if token else None
	
	if not user_id:
		return {"error": "Authentication required"}
	
	user = user_db.get_user(user_id)
	if not user or not RBAC.can_create_scan(user.get("role", "")):
		return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
	
	try:
		scan_id = str(uuid.uuid4())
		
		# Create scan entry with running status
		filenames = [f.filename for f in files if f.filename]
		path_str = ", ".join(filenames) if filenames else "dependency_scan"
		scan_db.create_scan_entry(scan_id, user_id, path_str, 3)  # 3 steps: scan deps, process, save
		# Immediately set to running status
		scan_db.update_scan_status(scan_id, "running", 0)
		
		# Create temp directory for files
		tmpdir = tempfile.mkdtemp(prefix="dependency_scan_")
		
		# Save uploaded files
		for file in files:
			if file.filename:
				dest = os.path.join(tmpdir, file.filename)
				content = await file.read()
				with open(dest, "wb") as out:
					out.write(content)
		
		# Start async scan
		asyncio.create_task(run_dependency_scan_async(scan_id, tmpdir, user_id, path_str, filenames))
		
		# Return immediately with scan_id
		return {
			"scan_id": scan_id,
			"status": "running",
			"message": "Scan started, use /api/scan/{scan_id}/progress to track progress"
		}
		
	except Exception as e:
		logger.log_error(f"Dependency scan failed: {str(e)}")
		import traceback
		traceback.print_exc()
		return JSONResponse({"error": f"Scan failed: {str(e)}"}, status_code=500)




# History and scans
@app.get("/api/history")
async def get_history(token: Optional[str] = None, limit: int = 100, authorization: Optional[str] = Header(None)):
	"""Get scan history."""
	try:
		user_token = _route_deps.token_from_request(token, authorization)
		user_id = user_db.verify_session(user_token) if user_token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required", "scans": []}, status_code=401)
		scans = scan_db.list_scans(limit=limit, user_id=user_id)
		return {"scans": scans}
	except Exception as e:
		return {"scans": [], "error": str(e)}


@app.get("/api/scans")
async def list_scans(token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""List all scans."""
	try:
		user_token = _route_deps.token_from_request(token, authorization)
		user_id = user_db.verify_session(user_token) if user_token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required", "scans": []}, status_code=401)
		scans = scan_db.list_scans(limit=1000, user_id=user_id)
		return {"scans": scans}
	except Exception as e:
		return {"scans": [], "error": str(e)}


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Get scan details."""
	try:
		user_token = _route_deps.token_from_request(token, authorization)
		user_id = user_db.verify_session(user_token) if user_token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		scan = scan_db.get_scan(scan_id)
		if scan:
			scan_user_id = scan.get("user_id")
			# Allow access if scan belongs to user OR is a real-time scan (user_id IS NULL)
			if scan_user_id == user_id or scan_user_id is None:
				findings = scan.get("findings", [])
				logger.log_info(f"[API] Returning scan {scan_id}: status={scan.get('status')}, findings_count={scan.get('findings_count', 0)}, actual_findings_in_response={len(findings)}")
				if len(findings) == 0 and scan.get('findings_count', 0) > 0:
					logger.log_error(f"[API] WARNING: Scan {scan_id} has findings_count={scan.get('findings_count', 0)} but findings array is empty!")
				return scan
			else:
				return JSONResponse({"error": "Forbidden"}, status_code=403)
		logger.log_info(f"[API] Scan {scan_id} not found")
		return {"error": "Scan not found"}
	except Exception as e:
		logger.log_error(f"[API] Error getting scan {scan_id}: {e}", exc_info=True)
		return {"error": str(e)}


@app.get("/api/scans/{scan_id1}/compare/{scan_id2}")
async def compare_scans_brief(scan_id1: str, scan_id2: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Brief comparison between two scans (summary stats diffs)."""
	user_token = _route_deps.token_from_request(token, authorization)
	user_id = user_db.verify_session(user_token) if user_token else None
	if not user_id:
		return JSONResponse({"error": "Authentication required"}, status_code=401)
	try:
		s1 = scan_db.get_scan(scan_id1)
		s2 = scan_db.get_scan(scan_id2)
		if not s1 or not s2:
			return JSONResponse({"error": "One or both scans not found"}, status_code=404)
		if s1.get("user_id") != user_id or s2.get("user_id") != user_id:
			return JSONResponse({"error": "Forbidden"}, status_code=403)
		cmp = scan_db.get_scan_comparison(scan_id1, scan_id2)
		if not cmp:
			return JSONResponse({"error": "One or both scans not found"}, status_code=404)
		return {"comparison": cmp}
	except Exception as e:
		return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/scans/{scan_id1}/compare-detailed/{scan_id2}")
async def compare_scans_detailed(scan_id1: str, scan_id2: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Detailed comparison including new/fixed findings and severity changes."""
	user_token = _route_deps.token_from_request(token, authorization)
	user_id = user_db.verify_session(user_token) if user_token else None
	if not user_id:
		return JSONResponse({"error": "Authentication required"}, status_code=401)
	try:
		s1 = scan_db.get_scan(scan_id1)
		s2 = scan_db.get_scan(scan_id2)
		if not s1 or not s2:
			return JSONResponse({"error": "Scans not found or incomplete"}, status_code=404)
		if s1.get("user_id") != user_id or s2.get("user_id") != user_id:
			return JSONResponse({"error": "Forbidden"}, status_code=403)
		detail = scan_db.get_detailed_scan_comparison(scan_id1, scan_id2)
		if not detail:
			return JSONResponse({"error": "Scans not found or incomplete"}, status_code=404)
		# Ensure code_snippet present; if missing, read source line as fallback
		def _make_snippet(file_path: str, line_no: int) -> str:
			try:
				with open(file_path, "r", encoding="utf-8", errors="ignore") as _f:
					lines = _f.readlines()
					idx = max(0, min(len(lines) - 1, (line_no or 1) - 1))
					return lines[idx].strip()[:500]
			except Exception:
				return ""
		def _enrich_snippets(items):
			out = []
			for f in items or []:
				snippet = f.get("code_snippet") or f.get("snippet") or ""
				if not snippet:
					file_path = f.get("file") or f.get("file_path") or ""
					line_no = f.get("line") or f.get("line_number") or 1
					snippet = _make_snippet(file_path, int(line_no) if isinstance(line_no, (int, float, str)) else 1)
				# trim very long snippets
				f["code_snippet"] = (snippet or "")[:500]
				f["snippet"] = f["code_snippet"]
				out.append(f)
			return out
		cmp = detail.get("comparison", {})
		cmp["new_vulnerabilities"] = _enrich_snippets(cmp.get("new_vulnerabilities"))
		cmp["fixed_vulnerabilities"] = _enrich_snippets(cmp.get("fixed_vulnerabilities"))
		detail["comparison"] = cmp
		return {"detailed_comparison": detail}
	except Exception as e:
		return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/scan/{scan_id}/status")
async def get_scan_status(scan_id: str, token: Optional[str] = None):
	"""Get scan status."""
	try:
		scan = scan_db.get_scan(scan_id)
		if scan:
			return {
				"status": scan.get("status", "unknown"),
				"progress": scan.get("progress", 0),
				"scan_id": scan_id
			}
		return {"status": "not_found", "progress": 0}
	except Exception as e:
		return {"status": "error", "progress": 0, "error": str(e)}


@app.get("/api/scans/{scan_id}/export/{format}")
async def export_scan_results(scan_id: str, format: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Export scan results as json/csv/pdf.

	- json: raw saved scan object
	- csv: flattened findings
	- pdf: minimal single-page PDF summary
	"""
	# Auth (support query token or Authorization header)
	user_token = _route_deps.token_from_request(token, authorization)
	user_id = user_db.verify_session(user_token) if user_token else None
	if not user_id:
		return JSONResponse({"error": "Authentication required"}, status_code=401)

	# Load scan
	scan = scan_db.get_scan(scan_id)
	if not scan:
		return JSONResponse({"error": "Scan not found"}, status_code=404)

	fmt = (format or "").lower()
	findings = scan.get("findings", []) or []

	# JSON export
	if fmt == "json":
		data = json.dumps(scan, ensure_ascii=False, indent=2).encode("utf-8")
		filename = f"scan_{scan_id}.json"
		headers = {"Content-Disposition": f"attachment; filename=\"{filename}\""}
		return StreamingResponse(io.BytesIO(data), media_type="application/json", headers=headers)

	# CSV export
	if fmt == "csv":
		import csv as _csv
		buf = io.StringIO()
		writer = _csv.writer(buf)
		writer.writerow(["file", "file_path", "line", "line_number", "rule_id", "rule_name", "severity", "code_snippet", "description", "recommendation", "attack_vector", "impact", "language", "match_type"]) 
		for f in findings:
			writer.writerow([
				f.get("file") or f.get("file_path", ""),
				f.get("file_path") or f.get("file", ""),
				f.get("line") or f.get("line_number", 1),
				f.get("line_number") or f.get("line", 1),
				f.get("rule_id") or f.get("rule_name", ""),
				f.get("rule_name") or f.get("rule_id", ""),
				f.get("severity", ""),
				(f.get("code_snippet") or "").replace("\n", " ").strip(),
				(f.get("description") or "").replace("\n", " ").strip(),
				(f.get("recommendation") or "").replace("\n", " ").strip(),
				(f.get("attack_vector") or "").replace("\n", " ").strip(),
				(f.get("impact") or "").replace("\n", " ").strip(),
				f.get("language", ""),
				f.get("match_type", ""),
			])
		data = buf.getvalue().encode("utf-8")
		filename = f"scan_{scan_id}.csv"
		headers = {"Content-Disposition": f"attachment; filename=\"{filename}\""}
		return StreamingResponse(io.BytesIO(data), media_type="text/csv", headers=headers)

	# PDF export (reportlab-based)
	if fmt == "pdf":
		try:
			from reportlab.lib.pagesizes import A4
			from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
			from reportlab.lib.units import cm
			from reportlab.lib import colors
			from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
			from reportlab.platypus import HRFlowable
		except ImportError:
			return JSONResponse({"error": "reportlab not installed"}, status_code=500)

		buf = io.BytesIO()
		doc = SimpleDocTemplate(
			buf, pagesize=A4,
			rightMargin=2*cm, leftMargin=2*cm, topMargin=2*cm, bottomMargin=2*cm,
		)
		styles = getSampleStyleSheet()
		_title_style = ParagraphStyle("SastTitle", parent=styles["Title"], fontSize=20, spaceAfter=12)
		_h2 = ParagraphStyle("SastH2", parent=styles["Heading2"], fontSize=14, spaceAfter=6)
		_body = ParagraphStyle("SastBody", parent=styles["BodyText"], fontSize=9, spaceAfter=4)
		_code = ParagraphStyle("SastCode", parent=styles["Code"], fontSize=8, spaceAfter=4,
							   backColor=colors.HexColor("#f4f4f4"), leftIndent=12)
		_sev_colors = {
			"CRITICAL": colors.HexColor("#7c0000"),
			"HIGH":     colors.HexColor("#c0392b"),
			"MEDIUM":   colors.HexColor("#e67e22"),
			"LOW":      colors.HexColor("#27ae60"),
		}

		story = []
		story.append(Paragraph("SAST Security Scan Report", _title_style))
		story.append(Paragraph(f"Scan ID: <b>{scan_id}</b>", _body))
		story.append(Paragraph(f"Status: {scan.get('status', 'completed').upper()}", _body))
		story.append(Paragraph(f"Timestamp: {scan.get('timestamp', 'N/A')}", _body))
		story.append(Paragraph(f"Total Findings: <b>{len(findings)}</b>", _body))
		story.append(Spacer(1, 0.4*cm))

		# Severity summary table
		sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		for f in findings:
			sev = (f.get("severity") or "LOW").upper()
			if sev in sev_counts:
				sev_counts[sev] += 1
		story.append(Paragraph("Severity Breakdown", _h2))
		table_data = [["Severity", "Count"]] + [[s, str(c)] for s, c in sev_counts.items()]
		tbl = Table(table_data, colWidths=[5*cm, 3*cm])
		tbl.setStyle(TableStyle([
			("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
			("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
			("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
			("FONTSIZE", (0, 0), (-1, -1), 9),
			("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9f9f9")]),
			("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
			("ALIGN", (1, 0), (1, -1), "CENTER"),
		]))
		story.append(tbl)
		story.append(Spacer(1, 0.6*cm))

		# Detailed findings
		story.append(Paragraph("Detailed Findings", _h2))
		story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#2c3e50")))
		story.append(Spacer(1, 0.3*cm))

		sorted_findings = sorted(findings, key=lambda x: {
			"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3
		}.get((x.get("severity") or "LOW").upper(), 4))

		for idx, f in enumerate(sorted_findings, 1):
			file_path = f.get("file") or f.get("file_path", "Unknown")
			file_name = os.path.basename(file_path)
			line = f.get("line") or f.get("line_number", 1)
			severity = (f.get("severity") or "LOW").upper()
			rule_id = f.get("rule_id") or f.get("rule_name", "Unknown Rule")
			sev_col = _sev_colors.get(severity, colors.grey)

			sev_style = ParagraphStyle(
				f"SevLabel{idx}", parent=styles["BodyText"],
				fontSize=10, textColor=sev_col, fontName="Helvetica-Bold",
			)
			story.append(Paragraph(
				f"{idx}. [{severity}] {rule_id} &mdash; {file_name} line {line}", sev_style
			))
			if f.get("description"):
				desc = (f["description"] or "").replace("<", "&lt;").replace(">", "&gt;")
				story.append(Paragraph(f"<b>Description:</b> {desc}", _body))
			if f.get("code_snippet"):
				snippet = (f["code_snippet"] or "")[:300].replace("<", "&lt;").replace(">", "&gt;")
				story.append(Paragraph(snippet, _code))
			if f.get("recommendation"):
				rec = (f["recommendation"] or "").replace("<", "&lt;").replace(">", "&gt;")
				story.append(Paragraph(f"<b>Recommendation:</b> {rec}", _body))
			story.append(Spacer(1, 0.3*cm))

		doc.build(story)
		buf.seek(0)
		filename = f"scan_{scan_id}.pdf"
		headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
		return StreamingResponse(buf, media_type="application/pdf", headers=headers)

	# SARIF 2.1.0 export
	if fmt == "sarif":
		sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
		results = []
		rules_index: dict = {}
		for f in findings:
			rule_id = f.get("rule_id") or f.get("rule_name") or "unknown"
			if rule_id not in rules_index:
				rules_index[rule_id] = {
					"id": rule_id,
					"name": rule_id,
					"shortDescription": {"text": f.get("vulnerability_type") or rule_id},
					"fullDescription": {"text": f.get("description") or ""},
					"help": {"text": f.get("recommendation") or ""},
					"properties": {"severity": f.get("severity", "LOW")},
				}
			line = f.get("line") or f.get("line_number") or 1
			file_path = f.get("file") or f.get("file_path") or ""
			sarif_result = {
				"ruleId": rule_id,
				"level": sev_map.get((f.get("severity") or "LOW").upper(), "note"),
				"message": {"text": f.get("description") or f.get("vulnerability_type") or rule_id},
				"locations": [
					{
						"physicalLocation": {
							"artifactLocation": {"uri": file_path, "uriBaseId": "%SRCROOT%"},
							"region": {"startLine": int(line)},
						}
					}
				],
			}
			if f.get("code_snippet"):
				sarif_result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
					"text": f["code_snippet"][:200]
				}
			results.append(sarif_result)

		sarif_doc = {
			"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
			"version": "2.1.0",
			"runs": [
				{
					"tool": {
						"driver": {
							"name": "SAST Scanner",
							"version": "1.0.0",
							"informationUri": "https://github.com/your-org/sast-scanner",
							"rules": list(rules_index.values()),
						}
					},
					"results": results,
					"artifacts": [
						{"location": {"uri": f.get("file") or f.get("file_path", ""), "uriBaseId": "%SRCROOT%"}}
						for f in findings
					],
				}
			],
		}
		data = json.dumps(sarif_doc, ensure_ascii=False, indent=2).encode("utf-8")
		filename = f"scan_{scan_id}.sarif"
		headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
		return StreamingResponse(io.BytesIO(data), media_type="application/json", headers=headers)

	# HTML export (self-contained, no external deps)
	if fmt == "html":
		sev_colors = {
			"CRITICAL": "#7c0000", "HIGH": "#c0392b", "MEDIUM": "#e67e22", "LOW": "#27ae60"
		}
		sev_bg = {
			"CRITICAL": "#fdecea", "HIGH": "#fdecea", "MEDIUM": "#fef9e7", "LOW": "#eafaf1"
		}
		sev_counts: dict = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		for f in findings:
			sev = (f.get("severity") or "LOW").upper()
			if sev in sev_counts:
				sev_counts[sev] += 1

		def _esc(s: str) -> str:
			return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

		findings_html = ""
		sorted_findings = sorted(findings, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get((x.get("severity") or "LOW").upper(), 4))
		for idx, f in enumerate(sorted_findings, 1):
			sev = (f.get("severity") or "LOW").upper()
			col = sev_colors.get(sev, "#666")
			bg = sev_bg.get(sev, "#f9f9f9")
			rule = _esc(f.get("rule_id") or f.get("rule_name") or "unknown")
			fp = _esc(f.get("file") or f.get("file_path") or "")
			line = f.get("line") or f.get("line_number") or "?"
			desc = _esc(f.get("description") or "")
			rec = _esc(f.get("recommendation") or "")
			snippet = _esc((f.get("code_snippet") or "")[:300])
			findings_html += f"""
			<div style="border:1px solid {col};border-radius:6px;margin-bottom:16px;background:{bg};padding:16px;">
				<div style="font-weight:bold;color:{col};font-size:15px;">[{sev}] {idx}. {rule}</div>
				<div style="color:#555;margin-top:4px;font-size:13px;">{fp} &nbsp;&bull;&nbsp; Line {line}</div>
				{f'<pre style="background:#1e1e1e;color:#d4d4d4;padding:10px;border-radius:4px;overflow-x:auto;font-size:12px;margin-top:8px;">{snippet}</pre>' if snippet else ""}
				{f'<p style="margin-top:8px;font-size:13px;"><strong>Description:</strong> {desc}</p>' if desc else ""}
				{f'<p style="margin-top:4px;font-size:13px;color:#2c3e50;"><strong>Recommendation:</strong> {rec}</p>' if rec else ""}
			</div>"""

		summary_rows = "".join(
			f'<tr><td style="padding:6px 12px;border:1px solid #ddd;font-weight:bold;color:{sev_colors.get(s,"#666")};">{s}</td>'
			f'<td style="padding:6px 12px;border:1px solid #ddd;text-align:center;">{c}</td></tr>'
			for s, c in sev_counts.items()
		)

		html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SAST Report — {_esc(scan_id[:8])}</title>
<style>
  body{{font-family:system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 20px;color:#333;}}
  h1{{color:#2c3e50;border-bottom:3px solid #2c3e50;padding-bottom:8px;}}
  h2{{color:#34495e;margin-top:32px;}}
  table{{border-collapse:collapse;margin-bottom:16px;}}
  td,th{{padding:8px 14px;border:1px solid #ddd;}}
  th{{background:#2c3e50;color:#fff;}}
</style>
</head>
<body>
<h1>SAST Security Scan Report</h1>
<p><strong>Scan ID:</strong> {_esc(scan_id)}</p>
<p><strong>Path:</strong> {_esc(scan.get("path",""))}</p>
<p><strong>Timestamp:</strong> {_esc(scan.get("timestamp",""))}</p>
<p><strong>Total Findings:</strong> {len(findings)}</p>

<h2>Severity Breakdown</h2>
<table><tr><th>Severity</th><th>Count</th></tr>{summary_rows}</table>

<h2>Detailed Findings ({len(findings)})</h2>
{findings_html if findings_html else '<p style="color:green;font-size:16px;">No vulnerabilities found!</p>'}
</body></html>"""

		data = html.encode("utf-8")
		filename = f"scan_{scan_id}.html"
		headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
		return StreamingResponse(io.BytesIO(data), media_type="text/html", headers=headers)

	return JSONResponse({"error": f"Unsupported format: {format}"}, status_code=400)


@app.get("/api/scan/{scan_id}/progress")
async def get_scan_progress(scan_id: str, token: Optional[str] = None):
	"""Lightweight polling progress endpoint (kept for backwards compatibility)."""
	try:
		scan = scan_db.get_scan(scan_id)
		if scan:
			return {
				"scan_id": scan_id,
				"status": scan.get("status", "unknown"),
				"progress": scan.get("progress", 0),
				"checked_rules": scan.get("checked_rules", 0),
				"total_rules": scan.get("total_rules", 0),
			}
		return {"scan_id": scan_id, "status": "not_found", "progress": 0, "checked_rules": 0, "total_rules": 0}
	except Exception as e:
		logger.log_error(f"[API] Error getting progress for {scan_id}: {e}")
		return {"scan_id": scan_id, "status": "error", "progress": 0, "checked_rules": 0, "total_rules": 0, "error": str(e)}


@app.websocket("/ws/scan/{scan_id}/progress")
async def ws_scan_progress(websocket: WebSocket, scan_id: str, token: Optional[str] = None):
	"""WebSocket endpoint for real-time scan progress.

	The client connects and receives JSON progress frames every 0.5 s until the
	scan reaches a terminal state (completed / failed / not_found).

	Frame format:
	    {scan_id, status, progress, checked_rules, total_rules}
	"""
	await websocket.accept()
	try:
		while True:
			try:
				scan = scan_db.get_scan(scan_id)
			except Exception:
				scan = None

			if scan:
				frame = {
					"scan_id": scan_id,
					"status": scan.get("status", "unknown"),
					"progress": scan.get("progress", 0),
					"checked_rules": scan.get("checked_rules", 0),
					"total_rules": scan.get("total_rules", 0),
				}
			else:
				frame = {"scan_id": scan_id, "status": "not_found", "progress": 0,
				         "checked_rules": 0, "total_rules": 0}

			await websocket.send_json(frame)

			# Stop streaming once the scan reaches a terminal state
			if frame["status"] in ("completed", "failed", "not_found"):
				break

			await asyncio.sleep(0.5)
	except Exception:
		pass  # Client disconnected
	finally:
		try:
			await websocket.close()
		except Exception:
			pass


# Statistics
@app.get("/api/statistics/overview")
async def get_statistics_overview(token: Optional[str] = None):
	"""Get statistics overview with severity counts."""
	try:
		user_id = user_db.verify_session(token) if token else None
		import sqlite3
		
		# Get scans with all data
		conn = sqlite3.connect("data/scans.db")
		cursor = conn.cursor()
		
		if user_id:
			# Include both user's scans and real-time scans (user_id IS NULL)
			cursor.execute("""
				SELECT id, findings_count, status, files_scanned
				FROM scans
				WHERE user_id = ? OR user_id IS NULL
			""", (user_id,))
		else:
			cursor.execute("""
				SELECT id, findings_count, status, files_scanned
				FROM scans
			""")
		
		scan_rows = cursor.fetchall()
		
		# Get scan IDs for completed scans
		completed_scan_ids = [row[0] for row in scan_rows if row[2] == "completed"]
		total_scans = len(scan_rows)
		completed_scans_count = len(completed_scan_ids)
		
		# Aggregate from findings table directly
		severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
		total_findings = 0
		total_files = set()
		total_files_scanned = 0
		
		if completed_scan_ids:
			placeholders = ",".join("?" * len(completed_scan_ids))
			
			# Get findings with severity
			cursor.execute(f"""
				SELECT severity, file
				FROM findings
				WHERE scan_id IN ({placeholders})
			""", completed_scan_ids)
			
			finding_rows = cursor.fetchall()
			total_findings = len(finding_rows)
			
			# Count by severity and collect files
			for row in finding_rows:
				sev = (row[0] or "LOW").upper()
				if sev in severity_counts:
					severity_counts[sev] += 1
				
				if row[1]:  # file path
					total_files.add(row[1])
			
			# Get files_scanned from scans table
			cursor.execute(f"""
				SELECT SUM(files_scanned) 
				FROM scans
				WHERE id IN ({placeholders}) AND files_scanned > 0
			""", completed_scan_ids)
			
			files_result = cursor.fetchone()
			if files_result and files_result[0]:
				total_files_scanned = int(files_result[0])
		
		# Fallback: if no findings from table, use findings_count from scans and try to get severity from report_data
		if total_findings == 0:
			total_findings = sum(row[1] or 0 for row in scan_rows if row[2] == "completed")
			
			# If we have findings_count but no findings in table, try to get from report_data
			if total_findings > 0:
				for scan_id, findings_count, status, files_scanned in scan_rows:
					if status == "completed" and findings_count > 0:
						try:
							scan_detail = scan_db.get_scan(scan_id)
							if scan_detail:
								report_data = scan_detail.get("report_data")
								if report_data and isinstance(report_data, str):
									report_data = json.loads(report_data)
								
								if isinstance(report_data, dict):
									report_findings = report_data.get("findings", [])
									if report_findings:
										for finding in report_findings:
											sev = (finding.get("severity") or "LOW").upper()
											if sev in severity_counts:
												severity_counts[sev] += 1
											if finding.get("file"):
												total_files.add(finding.get("file"))
						except Exception as e:
							logger.log_error(f"Error processing scan {scan_id}: {e}")
							continue
		
		# Fallback: if no files from findings, try from scans table
		if total_files_scanned == 0 and len(total_files) == 0:
			total_files_scanned = sum(row[3] or 0 for row in scan_rows if row[2] == "completed")
		
		conn.close()
		
		return {
			"overview": {
				"total_scans": total_scans,
				"completed_scans": completed_scans_count,
				"total_findings": total_findings,
				"severity_counts": severity_counts,
				"total_files_scanned": total_files_scanned if total_files_scanned > 0 else len(total_files),
				"files_scanned": total_files_scanned if total_files_scanned > 0 else len(total_files),
				"average_duration": 0,
				"total_lines_scanned": 0,
				"ai_usage_percentage": 0,
				"average_cache_hit_rate": 0
			}
		}
	except Exception as e:
		logger.log_error(f"Error getting statistics: {e}")
		import traceback
		traceback.print_exc()
		return {"overview": {}, "error": str(e)}


# Monitoring endpoints used by MonitoringDashboard.jsx
@app.get("/api/metrics/summary")
async def get_metrics_summary(token: Optional[str] = None, hours: int = 1):
	"""Return high-level metrics summary for the last N hours."""
	try:
		user_id = user_db.verify_session(token) if token else None
		# Aggregate from scans
		scans = scan_db.list_scans(limit=1000, user_id=user_id)
		total_scans = len(scans)
		completed = [s for s in scans if s.get("status") == "completed"]
		findings_total = sum(s.get("findings_count", 0) for s in completed)
		
		# Get system metrics
		cpu_pct = 0.0
		mem_pct = 0.0
		disk_pct = 0.0
		try:
			if psutil is not None:
				cpu_pct = float(psutil.cpu_percent(interval=0.05))
				mem_pct = float(psutil.virtual_memory().percent)
				disk_pct = float(psutil.disk_usage('/').percent)
		except Exception:
			pass
		
		metrics_summary = {
			"scans.total": {"latest": float(total_scans), "avg": float(total_scans), "max": float(total_scans), "unit": "count"},
			"scans.completed": {"latest": float(len(completed)), "avg": float(len(completed)), "max": float(len(completed)), "unit": "count"},
			"findings.total": {"latest": float(findings_total), "avg": float(findings_total), "max": float(findings_total), "unit": "count"},
			"system.cpu": {"latest": cpu_pct, "avg": cpu_pct, "max": cpu_pct, "unit": "%"},
			"system.memory": {"latest": mem_pct, "avg": mem_pct, "max": mem_pct, "unit": "%"},
			"system.disk": {"latest": disk_pct, "avg": disk_pct, "max": disk_pct, "unit": "%"},
		}
		return {"metrics_summary": metrics_summary}
	except Exception as e:
		logger.log_error(f"Error getting metrics summary: {e}")
		return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/metrics")
async def get_metric_series(metric_name: str, limit: int = 100, token: Optional[str] = None):
	"""Return simple metric time-series.

	For now, synthesize a basic time series based on scan counts to unblock UI.
	"""
	try:
		user_id = user_db.verify_session(token) if token else None
		scans = scan_db.list_scans(limit=limit, user_id=user_id)
		now = int(time.time())
		# synthesize a short series
		series = []
		if metric_name in ("system.cpu", "system.memory") and psutil is not None:
			try:
				for i in range(min(10, limit)):
					val = psutil.cpu_percent(interval=0.02) if metric_name == "system.cpu" else psutil.virtual_memory().percent
					series.append({
						"timestamp": (now - (10 - i) * 5) * 1000,
						"value": float(val),
						"unit": "%"
					})
			except Exception:
				pass
		else:
			for i in range(min(10, limit)):
				series.append({
					"timestamp": (now - (10 - i) * 60) * 1000,
					"value": 1.0,
					"unit": "count"
				})
		return {"metric_name": metric_name, "metrics": series}
	except Exception as e:
		return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/alerts")
async def get_alerts(token: Optional[str] = None):
	"""Return recent alerts (stub)."""
	try:
		_ = user_db.verify_session(token) if token else None
		return {"alerts": []}
	except Exception as e:
		return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/logs/stats")
async def get_log_stats(token: Optional[str] = None):
	"""Return log statistics (stubbed if no structured logs available)."""
	try:
		_ = user_db.verify_session(token) if token else None
		now = utc_now_iso(z_suffix=True)
		log_stats = {
			"app": {"size_mb": 0.0, "modified": now},
			"api": {"size_mb": 0.0, "modified": now},
			"security": {"size_mb": 0.0, "modified": now},
		}
		return {"log_stats": log_stats}
	except Exception as e:
		return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/logs/errors")
async def get_error_stats(token: Optional[str] = None):
	"""Return error statistics (stub)."""
	try:
		_ = user_db.verify_session(token) if token else None
		return {"error_stats": {"total_errors": 0, "top_errors": []}}
	except Exception as e:
		return JSONResponse({"error": str(e)}, status_code=500)


# RBAC
@app.get("/api/rbac/permissions")
async def get_permissions(token: Optional[str] = None):
	"""Get user permissions."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if user_id:
			user = user_db.get_user(user_id)
			if user:
				role = user.get("role", "developer")
				permissions = rbac.get_permissions(role)
				return {"user": user, "permissions": list(permissions)}
		return {"user": None, "permissions": []}
	except Exception as e:
		return {"user": None, "permissions": [], "error": str(e)}


# Users (admin only)
@app.get("/api/users")
async def list_users(token: Optional[str] = None):
	"""List all users (admin only)."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return {"error": "Authentication required"}
		user = user_db.get_user(user_id)
		if user and user.get("role") == "admin":
			users = user_db.get_all_users()
			return {"users": users}
		return {"error": "Insufficient permissions"}
	except Exception as e:
		return {"error": str(e)}


# Scans management
@app.delete("/api/scans/{scan_id}")
async def delete_scan_endpoint(scan_id: str, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Delete scan and its findings; update content-hash cache accordingly."""
	# auth (allow both token and Authorization)
	if (not token) and authorization and authorization.lower().startswith("bearer "):
		token = authorization.split(" ", 1)[1]
	user_id = user_db.verify_session(token) if token else None
	if not user_id:
		return JSONResponse({"error": "Authentication required"}, status_code=401)

	# Check ownership
	scan = scan_db.get_scan(scan_id)
	if not scan:
		return JSONResponse({"error": "Not found"}, status_code=404)
	scan_user_id = scan.get("user_id")
	# Allow deletion only if scan belongs to user (exclude real-time scans with NULL user_id)
	if scan_user_id is not None and scan_user_id != user_id:
		return JSONResponse({"error": "Forbidden"}, status_code=403)
	deleted = scan_db.delete_scan(scan_id)
	# clean cache entries pointing to this scan_id
	try:
		# Remove from owner's user cache only
		uc = _load_user_cache(user_id)
		to_delete = [k for k, v in uc.items() if v == scan_id]
		for k in to_delete:
			uc.pop(k, None)
		_save_user_cache(user_id, uc)
	except Exception:
		pass
	
	return {"success": bool(deleted)}


@app.post("/api/performance/cache/clear")
async def clear_cache_endpoint(token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Clear server-side result cache."""
	if (not token) and authorization and authorization.lower().startswith("bearer "):
		token = authorization.split(" ", 1)[1]
	user_id = user_db.verify_session(token) if token else None
	if not user_id:
		return JSONResponse({"error": "Authentication required"}, status_code=401)
	try:
		# Clear only the current user's cache partition
		_save_user_cache(user_id, {})
		return {"success": True}
	except Exception as e:
		return JSONResponse({"success": False, "error": str(e)}, status_code=500)

def _compute_total_rules(rules_dir: str) -> int:
	try:
		from pathlib import Path as _Path
		return len(list(_Path(rules_dir).glob("**/*.y*ml")))
	except Exception:
		return 0


# --- ReDoS protection for custom regex rules ---
_MAX_REGEX_LENGTH = 500
_MAX_QUANTIFIER_COUNT = 20


def _is_safe_regex(pattern: str) -> bool:
	"""Return False if pattern looks potentially dangerous (ReDoS risk).

	Checks:
	- Pattern length limit
	- Nested quantifiers (e.g. (a+)+ or (a|b+)*)
	- Excessive number of quantifiers
	"""
	if len(pattern) > _MAX_REGEX_LENGTH:
		return False

	# Count quantifiers: *, +, ?, {n,m}
	quantifier_count = len(re.findall(r"[*+?]|\{[0-9,]+\}", pattern))
	if quantifier_count > _MAX_QUANTIFIER_COUNT:
		return False

	# Detect nested quantifiers: (something+)+ or (something*)+ etc.
	nested_quantifier = re.search(r"\([^)]*[*+?][^)]*\)[*+?]", pattern)
	if nested_quantifier:
		return False

	return True


# --- Whitelist / Blacklist filtering helpers ---
import fnmatch as _fnmatch


def _apply_whitelist_blacklist(
	findings: List[Dict[str, Any]],
	whitelist: List[Dict[str, Any]],
	blacklist: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
	"""Filter findings using whitelist (suppress) and blacklist (exclude files)."""
	result: List[Dict[str, Any]] = []
	for finding in findings:
		file_path = finding.get("file", "") or ""
		rule_id = finding.get("rule_id", "") or ""
		code_snippet = finding.get("code_snippet", "") or ""

		# --- Blacklist: skip finding if file matches a blacklisted pattern ---
		blacklisted = False
		for bl in blacklist:
			fp = bl.get("file_pattern") or ""
			dp = bl.get("directory_pattern") or ""
			if fp and _fnmatch.fnmatch(file_path, fp):
				blacklisted = True
				break
			if dp:
				# Match directory prefix (normalise separators)
				norm_file = file_path.replace("\\", "/")
				norm_dp = dp.replace("\\", "/").rstrip("/")
				if norm_file.startswith(norm_dp + "/") or norm_file == norm_dp:
					blacklisted = True
					break
		if blacklisted:
			continue

		# --- Whitelist: suppress finding if it matches a suppression entry ---
		suppressed = False
		for wl in whitelist:
			wl_rule_id = wl.get("rule_id") or ""
			wl_file_pat = wl.get("file_pattern") or ""
			wl_line_pat = wl.get("line_pattern") or ""

			if wl_rule_id and rule_id and wl_rule_id == rule_id:
				suppressed = True
				break
			if wl_file_pat and _fnmatch.fnmatch(file_path, wl_file_pat):
				suppressed = True
				break
			if wl_line_pat and wl_line_pat in code_snippet:
				suppressed = True
				break
		if not suppressed:
			result.append(finding)

	return result


async def run_dependency_scan_async(scan_id: str, tmpdir: str, user_id: str, path_str: str, filenames: List[str]) -> None:
	"""Run dependency scan in background."""
	try:
		# Import dependency scanner and AI client
		from sast_yaml_rules.core.dependency_scanner import DependencyScanner
		from sast_yaml_rules.ai.ai_client import AIClient, AIConfig
		
		scanner = DependencyScanner()
		
		# Initialize AI client if available
		ai_client = None
		try:
			provider = os.environ.get("SAST_AI_PROVIDER", "none").strip().lower()
			api_key = os.environ.get("SAST_AI_API_KEY")
			model = os.environ.get("SAST_AI_MODEL")
			if provider in {"", "none"}:
				if api_key:
					provider = "google"
				elif os.environ.get("OLLAMA_BASE_URL"):
					provider = "ollama"
			if not model:
				if provider == "ollama":
					model = os.environ.get("OLLAMA_MODEL") or "qwen3.5:9b"
				elif provider == "google":
					model = "gemini-1.5-flash"
			if provider not in {"", "none"}:
				ai_client = AIClient(AIConfig(provider=provider, api_key=api_key, model=model))
				if not ai_client.available():
					ai_client = None
		except Exception as e:
			print(f"Could not initialize AI client: {e}")
		
		# Update progress - initialize with estimated steps
		# Steps: 1) Scan dependencies, 2) Scan config files, 3) Process results
		total_steps = 3
		scan_db.update_progress_and_total(scan_id, checked_rules=0, total_rules=total_steps, status="running")
		
		# Step 1: Scan dependencies
		scan_db.update_progress_and_total(scan_id, checked_rules=1, total_rules=total_steps, status="running")
		
		# Scan dependencies and config files
		vulnerabilities = scanner.scan_directory(tmpdir, ai_client=ai_client)
		
		# Step 2: Processing results
		scan_db.update_progress_and_total(scan_id, checked_rules=2, total_rules=total_steps, status="running")
		
		# Convert to findings format
		findings = []
		for vuln in vulnerabilities:
			# Check if this is a config file vulnerability
			is_config_file = hasattr(vuln, 'file_path') and vuln.file_path
			
			if is_config_file:
				# Config file vulnerability from AI analysis
				file_path = getattr(vuln, 'file_path', '')
				line_num = getattr(vuln, 'line', 1)
				code_snippet = getattr(vuln, 'code_snippet', vuln.description)
				recommendation = getattr(vuln, 'recommendation', vuln.description)
				attack_vector = getattr(vuln, 'attack_vector', '')
				impact = getattr(vuln, 'impact', '')
				compliance_issue = getattr(vuln, 'compliance_issue', None)
				
				finding = {
					"type": f"{vuln.package_manager}_config_vulnerability",
					"severity": vuln.severity,
					"title": f"Configuration vulnerability in {vuln.vulnerability_id}",
					"description": vuln.description,
					"file": file_path,  # Use "file" for DB compatibility
					"file_path": file_path,  # Also include for frontend
					"line": line_num,  # Use "line" for DB compatibility
					"line_number": line_num,  # Also include for frontend
					"code_snippet": code_snippet,
					"recommendation": recommendation,
					"attack_vector": attack_vector,
					"impact": impact,
					"rule_id": f"{vuln.package_manager.title()} Config AI Scanner",  # Use "rule_id" for DB
					"rule_name": f"{vuln.package_manager.title()} Config AI Scanner",  # Also include for frontend
					"utility": f"{vuln.package_manager}_config_ai_scanner",
					"cve_id": vuln.cve_id,
					"compliance_issue": compliance_issue,
					"match_type": "config_ai",
					"language": vuln.package_manager
				}
			else:
				# Regular dependency vulnerability
				finding = {
					"type": f"{vuln.package_manager}_dependency_vulnerability",
					"severity": vuln.severity,
					"title": f"Vulnerability in {vuln.package_name}",
					"description": vuln.description,
					"file": f"dependencies/{vuln.package_manager}",  # Use "file" for DB compatibility
					"file_path": f"dependencies/{vuln.package_manager}",  # Also include for frontend
					"line": 1,  # Use "line" for DB compatibility
					"line_number": 1,  # Also include for frontend
					"code_snippet": f"{vuln.package_name}@{vuln.version}",
					"recommendation": f"Update {vuln.package_name} to version {vuln.fixed_version}" if vuln.fixed_version else f"Review {vuln.package_name} for security updates",
					"rule_id": f"{vuln.package_manager.title()} Dependency Vulnerability",  # Use "rule_id" for DB
					"rule_name": f"{vuln.package_manager.title()} Dependency Vulnerability",  # Also include for frontend
					"utility": f"{vuln.package_manager}_dependency_scanner",
					"package_name": vuln.package_name,
					"package_version": vuln.version,
					"vulnerability_id": vuln.vulnerability_id,
					"cve_id": vuln.cve_id,
					"cvss_score": vuln.cvss_score,
					"affected_versions": vuln.affected_versions,
					"fixed_version": vuln.fixed_version,
					"references": vuln.references if hasattr(vuln, 'references') else [],
					"match_type": "dependency",
					"language": vuln.package_manager
				}
			findings.append(finding)
		
		# Build results
		severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		for f in findings:
			severity = f.get("severity", "LOW")
			if severity in severity_counts:
				severity_counts[severity] += 1
		
		scan_results = {
			"scan_id": scan_id,
			"scan_type": "dependencies",
			"status": "completed",
			"timestamp": utc_now_iso(),
			"path": path_str,
			"findings": findings,
			"findings_count": len(findings),
			"statistics": {
				"severity_counts": severity_counts,
				"files_scanned": len(filenames),
				"total_vulnerabilities": len(findings)
			}
		}
		
		# Step 3: Save results
		scan_db.update_progress_and_total(scan_id, checked_rules=3, total_rules=total_steps, status="running")
		
		# Log findings before saving
		logger.log_info(f"[ASYNC] Saving {len(findings)} findings for scan {scan_id}")
		for i, f in enumerate(findings[:3]):  # Log first 3 findings
			logger.log_info(f"[ASYNC] Finding {i+1}: file={f.get('file') or f.get('file_path')}, line={f.get('line') or f.get('line_number')}, severity={f.get('severity')}")
		
		# Save results
		scan_db.save_scan(scan_id, scan_results, user_id=user_id)
		scan_db.update_progress_and_total(scan_id, checked_rules=total_steps, total_rules=total_steps, status="completed")
		
		# Verify findings were saved
		saved_findings = scan_db.get_findings(scan_id)
		logger.log_info(f"[ASYNC] Saved {len(saved_findings)} findings to DB for scan {scan_id}")
		
		# Cleanup temp directory
		try:
			shutil.rmtree(tmpdir)
		except Exception:
			pass
			
	except Exception as e:
		logger.log_error(f"[ASYNC] Dependency scan error: {e}")
		import traceback
		traceback.print_exc()
		scan_db.update_scan_status(scan_id, "failed", 0)
		# Cleanup temp directory
		try:
			shutil.rmtree(tmpdir)
		except Exception:
			pass


async def _postprocess_ai_explanations(scan_id: str, report: Dict[str, Any], user_id: Optional[str]) -> None:
	"""Retry AI explanations after scan completion to handle rate limits."""
	enabled = os.environ.get("SAST_AI_POSTPROCESS_ENABLED", "false").strip().lower() not in {"0", "false", "no"}
	if not enabled:
		return
	ai_disabled = os.environ.get("SAST_DISABLE_AI", "").lower() == "true"
	if ai_disabled:
		return
	provider = os.environ.get("SAST_AI_PROVIDER", "").strip().lower()
	if provider in {"", "none"}:
		return
	api_key = os.environ.get("SAST_AI_API_KEY")
	model = os.environ.get("SAST_AI_MODEL")
	delay_seconds = float(os.environ.get("SAST_AI_POSTPROCESS_DELAY_SECONDS", "0") or 0)
	retries = int(os.environ.get("SAST_AI_POSTPROCESS_RETRIES", "1"))
	if retries < 1:
		return

	findings = report.get("findings", [])

	def _should_explain(finding: Dict[str, Any]) -> bool:
		if finding.get("description"):
			return False
		if finding.get("match_type") in {"ai", "config_ai", "dependency"}:
			return False
		if finding.get("rule_id") == "ai_detect":
			return False
		return True

	explainable = [f for f in findings if _should_explain(f)]
	if not explainable:
		return

	if delay_seconds > 0:
		logger.log_info(f"[ASYNC] AI postprocess delay: {delay_seconds:.1f}s for scan {scan_id}")
		await asyncio.sleep(delay_seconds)

	try:
		await asyncio.to_thread(
			_run_postprocess_ai_explanations_sync,
			scan_id,
			report,
			user_id,
			findings,
			explainable,
			provider,
			api_key,
			model,
			retries,
			delay_seconds,
		)
	except Exception as e:
		logger.log_error(f"[ASYNC] AI postprocess error for scan {scan_id}: {e}")


def _run_postprocess_ai_explanations_sync(
	scan_id: str,
	report: Dict[str, Any],
	user_id: Optional[str],
	findings: List[Dict[str, Any]],
	explainable: List[Dict[str, Any]],
	provider: str,
	api_key: Optional[str],
	model: Optional[str],
	retries: int,
	delay_seconds: float,
) -> None:
	"""Run AI postprocess in a worker thread so the event loop stays responsive."""
	import time
	from sast_yaml_rules.ai.ai_client import AIClient, AIConfig
	from sast_yaml_rules.ai.explain import explain_findings_batch

	ai_client = AIClient(AIConfig(provider=provider, api_key=api_key, model=model))
	if not ai_client.available():
		logger.log_warning(f"[ASYNC] AI postprocess skipped: client unavailable for scan {scan_id}")
		return

	batch_size = int(os.environ.get("SAST_AI_EXPLAIN_BATCH_SIZE", "10"))
	for attempt in range(retries):
		batch_results = explain_findings_batch(explainable, ai_client, batch_size=batch_size)
		if batch_results:
			updated = 0
			for idx, finding in enumerate(explainable, start=1):
				desc = batch_results.get(idx)
				if desc:
					finding["description"] = desc
					finding["ai_provider"] = ai_client.config.provider
					updated += 1
			report["findings"] = findings
			scan_db.save_scan(scan_id, report, user_id=user_id)
			logger.log_info(f"[ASYNC] AI postprocess updated {updated} findings for scan {scan_id}")
			return
		if attempt < retries - 1 and delay_seconds > 0:
			logger.log_warning(f"[ASYNC] AI postprocess retry {attempt + 1}/{retries} for scan {scan_id}")
			time.sleep(delay_seconds)


async def run_scan_async(scan_id: str, path: str, total_rules: int, user_id: Optional[str]) -> None:
	"""Run scan in background and persist progress/results."""
	try:
		from sast_yaml_rules.core.engine import ScanParams, scan as run_scan
		import re
		import io
		logger.log_info(f"[ASYNC] Starting scan: scan_id={scan_id}, path={path}")
		# Ensure AI is always enabled (auto-configure if not set)
		provider = os.environ.get("SAST_AI_PROVIDER", "").strip().lower()
		model = os.environ.get("SAST_AI_MODEL", "").strip()
		api_key = os.environ.get("SAST_AI_API_KEY")
		
		# Auto-configure AI if not explicitly set
		if provider in {"", "none"}:
			provider = "google" if api_key else "ollama"
			os.environ["SAST_AI_PROVIDER"] = provider
		if not model:
			if provider == "ollama":
				model = os.environ.get("OLLAMA_MODEL") or "qwen3.5:9b"
			elif provider == "google":
				model = "gemini-1.5-flash"
			if model:
				os.environ["SAST_AI_MODEL"] = model
		
		# AI is always enabled unless explicitly disabled
		ai_disabled = os.environ.get("SAST_DISABLE_AI", "").lower() == "true"
		ai_enabled = not ai_disabled
		
		if provider == "ollama":
			base_url = os.environ.get("OLLAMA_BASE_URL") or ""
		elif provider == "google":
			base_url = os.environ.get("SAST_AI_BASE_URL") or os.environ.get("GOOGLE_AI_STUDIO_BASE_URL") or ""
		else:
			base_url = ""
		logger.log_info(f"[ASYNC] AI config: provider={provider}, model={model}, enabled={ai_enabled}, base_url={base_url}")
		
		def progress_cb(checked: int, total: int):
			try:
				# Use engine-provided total to update DB so frontend shows accurate denominator
				scan_db.update_progress_and_total(scan_id, checked_rules=checked, total_rules=total, status="running")
				progress_pct = int((checked / max(1, total)) * 100)
				logger.log_info(f"[ASYNC] Progress: {checked}/{total} -> {progress_pct}%")
			except Exception as e:
				logger.log_error(f"[ASYNC] Progress update error: {e}")
				pass

		# Log rules directory for debugging
		logger.log_info(f"[ASYNC] Using rules directory: {_DEFAULT_RULES_DIR} (exists: {os.path.exists(_DEFAULT_RULES_DIR)})")
		
		params = ScanParams(
			path=path,
			rules_dir=_DEFAULT_RULES_DIR,
			languages=["python", "javascript"],
			jobs=int(os.environ.get("SAST_JOBS", "4")),
			ai_batch_size=5,
			dry_run=False,
			ai=ai_enabled,  # Use calculated ai_enabled instead of always True
			dependencies=True,
			progress_callback=progress_cb,
		)
		# Pre-set accurate total_rules before first rule tick so UI shows X/N сразу
		try:
			from sast_yaml_rules.core.engine import _load_rules_cached as _load_rules
			if _DEFAULT_RULES_DIR:
				# match engine's normalized rules path behavior
				norm_path = os.path.join(os.path.dirname(_DEFAULT_RULES_DIR), "normalized_rules.json")
				rules = _load_rules(_DEFAULT_RULES_DIR, params.languages, normalized_rules_path=norm_path) if callable(_load_rules) else []
				total_est = len(rules)
				scan_db.update_progress_and_total(scan_id, checked_rules=0, total_rules=total_est, status="running")
			else:
				raise RuntimeError("Rules directory not configured")
		except Exception as e:
			logger.log_error(f"[ASYNC] Failed to pre-set total rules: {e}")
			scan_db.update_scan_status(scan_id, "running", 1)
		logger.log_info(f"[ENGINE] Invoking scan with ai={params.ai}, dependencies={params.dependencies}")
		# Offload heavy scan to a worker thread so the event loop stays responsive
		import asyncio as _asyncio
		report = await _asyncio.to_thread(run_scan, params)

		# Apply custom rules from DB (regex search)
		try:
			custom_rules = scan_db.get_custom_rules(user_id) if user_id else []
			if custom_rules:
				findings = report.get("findings", [])
				# Iterate files under path
				for root, _dirs, files in os.walk(path):
					for fname in files:
						file_path = os.path.join(root, fname)
						try:
							with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
								content = f.read()
						except Exception:
							continue
						for rule in custom_rules:
							pattern = rule.get("pattern") or ""
							name = rule.get("name") or "Custom Rule"
							severity = (rule.get("severity") or "MEDIUM").upper()
							if not pattern or ("enabled" in rule and not rule.get("enabled")):
								continue
							# ReDoS protection: reject patterns that look dangerous
							if not _is_safe_regex(pattern):
								logger.log_error(f"[ASYNC] Skipping dangerous custom rule pattern: {pattern[:60]}")
								continue
							# Optional language hint: only apply to matching filenames if provided
							rule_lang = (rule.get("language") or "").strip().lower()
							if rule_lang:
								# crude mapping: check extension presence
								_ext = os.path.splitext(file_path)[1].lower()
								if rule_lang == "python" and _ext not in (".py", ".pyw"):
									pass
								elif rule_lang in ("javascript", "js") and _ext not in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
									pass
								# otherwise don't hard-filter; custom rules may target any text
							# Build regex flags from rule flags string like "ims"
							flags = re.MULTILINE
							flags_str = str(rule.get("flags") or "")
							if "i" in flags_str:
								flags |= re.IGNORECASE
							if "s" in flags_str:
								flags |= re.DOTALL
							matches_found = False
							try:
								for m in re.finditer(pattern, content, flags=flags):
									matches_found = True
									line_number = content.count("\n", 0, m.start()) + 1
									line_start = content.rfind("\n", 0, m.start()) + 1
									line_end = content.find("\n", m.end())
									if line_end == -1:
										line_end = len(content)
									snippet = content[line_start:line_end][:500]
									findings.append({
										"file": file_path,
										"line": line_number,
										"rule_id": name,
										"tool_name": "custom_rule",
										"language": None,
										"match_type": "custom",
										"severity": severity,
										"code_snippet": snippet,
										"description": rule.get("description") or "Custom rule match",
									})
								# Update progress lightly
								scan_db.update_scan_status(scan_id, "running", min(99, max(1, report.get("statistics", {}).get("files_scanned", 0))))
							except re.error:
								matches_found = False
							# Fallback: simple substring search if regex yielded nothing
							if not matches_found and pattern in content:
								idx = content.find(pattern)
								line_number = content.count("\n", 0, idx) + 1
								line_start = content.rfind("\n", 0, idx) + 1
								line_end = content.find("\n", idx + len(pattern))
								if line_end == -1:
									line_end = len(content)
								snippet = content[line_start:line_end][:500]
								findings.append({
									"file": file_path,
									"line": line_number,
									"rule_id": name,
									"tool_name": "custom_rule",
									"language": None,
									"match_type": "custom",
									"severity": severity,
									"code_snippet": snippet,
									"description": rule.get("description") or "Custom rule match",
								})
				report["findings"] = findings
				report["findings_count"] = len(findings)
		except Exception:
			pass

		# Apply whitelist (suppress) and blacklist (exclude files) filters
		try:
			whitelist_entries = scan_db.get_whitelist(user_id) if user_id else []
			blacklist_entries = scan_db.get_blacklist(user_id) if user_id else []
			if whitelist_entries or blacklist_entries:
				all_findings = report.get("findings", [])
				filtered = _apply_whitelist_blacklist(all_findings, whitelist_entries, blacklist_entries)
				suppressed_count = len(all_findings) - len(filtered)
				if suppressed_count:
					logger.log_info(f"[ASYNC] Whitelist/blacklist suppressed findings")
				report["findings"] = filtered
				report["findings_count"] = len(filtered)
		except Exception as _wl_err:
			logger.log_error(f"[ASYNC] Error applying whitelist/blacklist: {_wl_err}")

		findings_list = report.get("findings", [])
		logger.log_info(f"[ASYNC] Findings total: {len(findings_list)}")
		if findings_list:
			logger.log_info(f"[ASYNC] Sample finding: {findings_list[0]}")
		else:
			logger.log_error(f"[ASYNC] No findings in report! Report keys: {list(report.keys())}")
		scan_db.save_scan(scan_id, report, user_id=user_id)

		# Verify findings were saved
		verify_findings = scan_db.get_findings(scan_id)
		logger.log_info(f"[ASYNC] Verified findings in DB: {len(verify_findings)}")
		
		scan_db.update_scan_status(scan_id, "completed", 100)
		logger.log_info(f"[ASYNC] Completed scan: scan_id={scan_id}")
		# Optional AI postprocess for rate-limited runs
		import asyncio as _asyncio
		_asyncio.create_task(_postprocess_ai_explanations(scan_id, report, user_id))
	finally:
		# Only delete if it's a temporary directory (starts with tempfile prefix)
		# Don't delete real paths used by realtime scanner
		if path.startswith(tempfile.gettempdir()) and "sast_upload_" in path:
			shutil.rmtree(path, ignore_errors=True)


async def run_incremental_file_scan_async(scan_id: str, dir_path: str, files: List[str], total_rules: int, user_id: Optional[str]) -> None:
	"""Run incremental scan processing files one by one and updating results after each file."""
	try:
		from sast_yaml_rules.core.engine import ScanParams, scan as run_scan
		import re
		
		logger.log_info(f"[INCREMENTAL_SCAN] Starting incremental scan: scan_id={scan_id}, dir={dir_path}, files={len(files)}")
		for i, f in enumerate(files, 1):
			logger.log_info(f"[INCREMENTAL_SCAN]   File {i}/{len(files)}: {f}")
		
		# Setup AI config - always enable AI unless explicitly disabled
		provider = os.environ.get("SAST_AI_PROVIDER", "").strip().lower()
		model = os.environ.get("SAST_AI_MODEL", "").strip()
		api_key = os.environ.get("SAST_AI_API_KEY")
		
		# Auto-configure AI if not explicitly set
		if provider in {"", "none"}:
			provider = "google" if api_key else "ollama"
			os.environ["SAST_AI_PROVIDER"] = provider
		if not model:
			if provider == "ollama":
				model = os.environ.get("OLLAMA_MODEL") or "qwen3.5:9b"
			elif provider == "google":
				model = "gemini-1.5-flash"
			if model:
				os.environ["SAST_AI_MODEL"] = model
		
		# AI is always enabled unless explicitly disabled
		ai_disabled = os.environ.get("SAST_DISABLE_AI", "").lower() == "true"
		ai_enabled = not ai_disabled
		
		# Get total rules for progress tracking
		from sast_yaml_rules.core.engine import _load_rules_cached as _load_rules
		norm_path = os.path.join(os.path.dirname(_DEFAULT_RULES_DIR), "normalized_rules.json")
		try:
			rules = _load_rules(_DEFAULT_RULES_DIR, ["python", "javascript"], normalized_rules_path=norm_path) if callable(_load_rules) else []
			total_rules = len(rules) if rules else total_rules
		except Exception as e:
			logger.log_error(f"[INCREMENTAL_SCAN] Error loading rules: {e}")
			# Continue with default total_rules
		
		# Update progress with retry for database locks
		import sqlite3
		max_retries = 5
		retry_delay = 0.5
		for attempt in range(max_retries):
			try:
				scan_db.update_progress_and_total(scan_id, checked_rules=0, total_rules=total_rules, status="running")
				break
			except sqlite3.OperationalError as e:
				if "database is locked" in str(e).lower() and attempt < max_retries - 1:
					logger.log_info(f"[INCREMENTAL_SCAN] Database locked initializing scan, retrying ({attempt + 1}/{max_retries})...")
					import time
					time.sleep(retry_delay * (attempt + 1))
				else:
					logger.log_error(f"[INCREMENTAL_SCAN] Failed to initialize scan after {max_retries} retries: {e}")
					raise
		
		# Get custom rules
		custom_rules = scan_db.get_custom_rules(user_id) if user_id else []
		
		files_processed = 0
		total_findings = 0
		
		# Process each file individually
		for file_path in files:
			if not os.path.exists(file_path):
				logger.log_info(f"[INCREMENTAL_SCAN] File does not exist, skipping: {file_path}")
				continue
			
			try:
				logger.log_info(f"[INCREMENTAL_SCAN] Processing file {files_processed + 1}/{len(files)}: {file_path}")
				
				# Create temporary directory with just this file for scanning
				import tempfile as tmp
				temp_dir = tmp.mkdtemp(prefix="sast_realtime_")
				try:
					# Get relative path from monitored directory
					try:
						rel_path = os.path.relpath(file_path, dir_path)
					except ValueError:
						# If paths are on different drives (Windows), just use filename
						rel_path = os.path.basename(file_path)
					
					temp_file_path = os.path.join(temp_dir, rel_path)
					os.makedirs(os.path.dirname(temp_file_path), exist_ok=True)
					shutil.copy2(file_path, temp_file_path)
					
					# Create progress callback for this file
					def file_progress_cb(checked: int, total: int):
						try:
							scan_db.update_progress_and_total(scan_id, checked_rules=checked, total_rules=total, status="running")
						except Exception as e:
							logger.log_error(f"[INCREMENTAL_SCAN] Progress update error: {e}")
					
					# Scan the temporary directory (which contains only our file)
					# Use None for languages to scan all supported languages including generic files (.yaml, .sh, etc.)
					params = ScanParams(
						path=temp_dir,
						rules_dir=_DEFAULT_RULES_DIR,
						languages=None,  # None means scan all supported languages (python, javascript, java, go, generic, etc.)
						jobs=1,
						ai_batch_size=5,
						dry_run=False,
						ai=ai_enabled,
						dependencies=False,
						progress_callback=file_progress_cb,
					)
					
					import asyncio as _asyncio
					report = await _asyncio.to_thread(run_scan, params)
					
					# Get all findings (should be only from our file)
					file_findings = report.get("findings", [])
					# Update file paths in findings to original path
					for finding in file_findings:
						if finding.get("file"):
							# Replace temp path with original path
							finding["file"] = file_path
					
					# Cleanup temp directory
					shutil.rmtree(temp_dir, ignore_errors=True)
				except Exception as e:
					# Cleanup on error
					shutil.rmtree(temp_dir, ignore_errors=True)
					raise e
				
				# Apply custom rules for this file
				if custom_rules and os.path.isfile(file_path):
					try:
						with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
							content = f.read()
					except Exception:
						content = ""
					
					for rule in custom_rules:
						pattern = rule.get("pattern") or ""
						name = rule.get("name") or "Custom Rule"
						severity = (rule.get("severity") or "MEDIUM").upper()
						if not pattern or ("enabled" in rule and not rule.get("enabled")):
							continue
						
						flags = re.MULTILINE
						flags_str = str(rule.get("flags") or "")
						if "i" in flags_str:
							flags |= re.IGNORECASE
						if "s" in flags_str:
							flags |= re.DOTALL
						
						try:
							for m in re.finditer(pattern, content, flags=flags):
								line_number = content.count("\n", 0, m.start()) + 1
								line_start = content.rfind("\n", 0, m.start()) + 1
								line_end = content.find("\n", m.end())
								if line_end == -1:
									line_end = len(content)
								snippet = content[line_start:line_end][:500]
								file_findings.append({
									"file": file_path,
									"line": line_number,
									"rule_id": name,
									"tool_name": "custom_rule",
									"language": None,
									"match_type": "custom",
									"severity": severity,
									"code_snippet": snippet,
									"description": rule.get("description") or "Custom rule match",
								})
						except re.error:
							# Fallback to simple substring search
							if pattern in content:
								idx = content.find(pattern)
								line_number = content.count("\n", 0, idx) + 1
								line_start = content.rfind("\n", 0, idx) + 1
								line_end = content.find("\n", idx + len(pattern))
								if line_end == -1:
									line_end = len(content)
								snippet = content[line_start:line_end][:500]
								file_findings.append({
									"file": file_path,
									"line": line_number,
									"rule_id": name,
									"tool_name": "custom_rule",
									"language": None,
									"match_type": "custom",
									"severity": severity,
									"code_snippet": snippet,
									"description": rule.get("description") or "Custom rule match",
								})
				
				# Add findings to scan incrementally (always, even if no findings)
				# This ensures files_scanned counter is updated and file is tracked as processed
				logger.log_info(f"[INCREMENTAL_SCAN] Saving findings for {file_path}: {len(file_findings)} findings")
				if file_findings:
					# Log sample finding for debugging
					logger.log_info(f"[INCREMENTAL_SCAN] Sample finding: file={file_findings[0].get('file')}, rule_id={file_findings[0].get('rule_id')}, severity={file_findings[0].get('severity')}")
				
				# Retry logic for database operations (handle "database is locked" errors)
				import sqlite3
				max_retries = 5
				retry_delay = 0.5
				for attempt in range(max_retries):
					try:
						scan_db.add_findings_to_scan(scan_id, file_findings, files_scanned=1)
						break
					except sqlite3.OperationalError as e:
						if "database is locked" in str(e).lower() and attempt < max_retries - 1:
							logger.log_info(f"[INCREMENTAL_SCAN] Database locked, retrying ({attempt + 1}/{max_retries})...")
							import time
							time.sleep(retry_delay * (attempt + 1))
						else:
							raise
				
				if file_findings:
					total_findings += len(file_findings)
					logger.log_info(f"[INCREMENTAL_SCAN] Added {len(file_findings)} findings from {file_path}")
				else:
					logger.log_info(f"[INCREMENTAL_SCAN] Processed {file_path} - no findings (file will be marked as scanned but with 0 findings)")
				
				files_processed += 1
				
				# Update progress with retry
				progress = int((files_processed / len(files)) * 100) if files else 0
				for attempt in range(max_retries):
					try:
						scan_db.update_scan_status(scan_id, "running", progress)
						break
					except sqlite3.OperationalError as e:
						if "database is locked" in str(e).lower() and attempt < max_retries - 1:
							logger.log_info(f"[INCREMENTAL_SCAN] Database locked updating progress, retrying ({attempt + 1}/{max_retries})...")
							import time
							time.sleep(retry_delay * (attempt + 1))
						else:
							raise
				
			except Exception as e:
				logger.log_error(f"[INCREMENTAL_SCAN] Error processing file {file_path}: {e}")
				import traceback
				traceback.print_exc()
				continue
		
		logger.log_info(f"[INCREMENTAL_SCAN] Completed: processed {files_processed} files, found {total_findings} findings")
		
		# Mark scan as completed after all files are processed (with retry for database locks)
		import sqlite3
		max_retries = 5
		retry_delay = 0.5
		for attempt in range(max_retries):
			try:
				scan_db.update_scan_status(scan_id, "completed", 100)
				scan_db.update_progress_and_total(scan_id, checked_rules=total_rules, total_rules=total_rules, status="completed")
				break
			except sqlite3.OperationalError as e:
				if "database is locked" in str(e).lower() and attempt < max_retries - 1:
					logger.log_info(f"[INCREMENTAL_SCAN] Database locked completing scan, retrying ({attempt + 1}/{max_retries})...")
					import time
					time.sleep(retry_delay * (attempt + 1))
				else:
					logger.log_error(f"[INCREMENTAL_SCAN] Failed to complete scan after {max_retries} retries: {e}")
					raise
		
	except Exception as e:
		logger.log_error(f"[INCREMENTAL_SCAN] Error in incremental scan: {e}")
		import traceback
		traceback.print_exc()
		scan_db.update_scan_status(scan_id, "failed", 0)


@app.post("/api/scan")
async def api_scan(files: List[UploadFile] = File(...), language: str = Form("auto"), token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""API endpoint for file upload and scanning with progress."""
	if not files:
		return {"error": "No files provided"}
	# Resolve user
	if (not token) and authorization and authorization.lower().startswith("bearer "):
		token = authorization.split(" ", 1)[1]
	user_id = user_db.verify_session(token) if token else None
	
	# Save uploaded files to temp dir
	tmpdir = tempfile.mkdtemp(prefix="sast_upload_")
	uploaded_files: List[str] = []
	saved_paths: List[str] = []
	for f in files:
		dest = os.path.join(tmpdir, os.path.basename(f.filename or "uploaded"))
		with open(dest, "wb") as out:
			out.write(await f.read())
		uploaded_files.append(f.filename or "uploaded")
		saved_paths.append(dest)

	# Content hash cache for first file (per-user)
	if saved_paths:
		file_hash = _sha256_file(saved_paths[0])
		uc = _load_user_cache(user_id)
		cached_scan_id = uc.get(file_hash) if user_id else None
		if cached_scan_id:
			cached_scan = scan_db.get_scan(cached_scan_id)
			if cached_scan and cached_scan.get("status") == "completed" and cached_scan.get("user_id") == user_id:
				return {
					"scan_id": cached_scan_id,
					"status": "completed",
					"message": "Cache hit: reusing completed scan",
					"uploaded_files": uploaded_files,
					"cache_hit": True
				}
			else:
				# stale or foreign entry
				uc.pop(file_hash, None)
				_save_user_cache(user_id, uc)

	# Create new scan
	scan_id = str(uuid.uuid4())
	total_rules = _compute_total_rules(_DEFAULT_RULES_DIR)
	if user_id:
		scan_db.create_scan_entry(scan_id, user_id, uploaded_files[0] if uploaded_files else "uploaded", total_rules)
		scan_db.update_scan_status(scan_id, "queued", 0)

	# Kick background task
	if user_id:
		asyncio.create_task(run_scan_async(scan_id, tmpdir, total_rules, user_id))
	else:
		# anonymous scan: run but without DB tracking
		asyncio.create_task(run_scan_async(scan_id, tmpdir, total_rules, None))

	# Update per-user cache mapping on start to avoid duplicate enqueues; finalized on completion via save
	if saved_paths and user_id:
		uc = _load_user_cache(user_id)
		uc[_sha256_file(saved_paths[0])] = scan_id
		_save_user_cache(user_id, uc)

	return {
		"scan_id": scan_id,
		"status": "queued",
		"uploaded_files": uploaded_files,
	}


@app.post("/api/scan/config")
async def scan_config_files(files: List[UploadFile] = File(...), scan_type: str = Form("all"), token: Optional[str] = None):
	"""Placeholder config scan endpoint - needs full implementation."""
	return {"error": "Config scan endpoint not fully implemented yet"}


# Real-time Scanner endpoints
_realtime_scanner_instance = None
_realtime_scanner_lock = threading.Lock()

# Global scan queue and semaphore for parallel job control
_scan_queue = deque()
_scan_queue_lock = threading.Lock()
_scan_semaphore = None  # Will be initialized with max concurrent scans
_max_concurrent_scans = int(os.environ.get("SAST_JOBS", "4"))
_scan_processor_thread = None
_scan_queue_processor_running = False

def _initialize_scan_queue():
	"""Initialize scan queue processor."""
	global _scan_semaphore, _scan_processor_thread, _scan_queue_processor_running, _max_concurrent_scans
	
	if _scan_semaphore is None:
		_max_concurrent_scans = int(os.environ.get("SAST_JOBS", "4"))
		_scan_semaphore = threading.Semaphore(_max_concurrent_scans)
		logger.log_info(f"[SCAN_QUEUE] Initialized with max_concurrent_scans={_max_concurrent_scans}")
	
	if not _scan_queue_processor_running:
		_scan_queue_processor_running = True
		_scan_processor_thread = threading.Thread(target=_process_scan_queue, daemon=True)
		_scan_processor_thread.start()
		logger.log_info("[SCAN_QUEUE] Started scan queue processor thread")

def _process_scan_queue():
	"""Process scan queue: start scans when slots are available."""
	global _scan_queue_processor_running, _scan_queue, _scan_queue_lock, _scan_semaphore
	
	logger.log_info("[SCAN_QUEUE] Queue processor thread started")
	
	while _scan_queue_processor_running:
		try:
			# Get next scan task from queue
			scan_task = None
			with _scan_queue_lock:
				if _scan_queue:
					scan_task = _scan_queue.popleft()
			
			if scan_task:
				# Capture scan_task values in local variables to avoid closure issues
				task_scan_id = scan_task['scan_id']
				task_dir_path = scan_task['dir_path']
				task_files = scan_task['files']
				task_total_rules = scan_task['total_rules']
				task_user_id = scan_task['user_id']
				
				# Wait for available slot (acquire semaphore)
				logger.log_info(f"[SCAN_QUEUE] Waiting for slot to start scan {task_scan_id} ({len(task_files)} files)")
				_scan_semaphore.acquire()
				
				# Start scan in a separate thread
				def run_scan_task():
					try:
						logger.log_info(f"[SCAN_QUEUE] Starting scan {task_scan_id} ({len(task_files)} files)")
						asyncio.run(run_incremental_file_scan_async(
							task_scan_id,
							task_dir_path,
							task_files,
							task_total_rules,
							task_user_id
						))
						scan_db.update_scan_status(task_scan_id, "completed", 100)
						logger.log_info(f"[SCAN_QUEUE] Scan {task_scan_id} completed")
					except Exception as e:
						logger.log_error(f"[SCAN_QUEUE] Error in scan {task_scan_id}: {e}")
						import traceback
						traceback.print_exc()
						try:
							scan_db.update_scan_status(task_scan_id, "failed", 0)
						except:
							pass
					finally:
						# Release semaphore to allow next scan
						_scan_semaphore.release()
						logger.log_info(f"[SCAN_QUEUE] Released slot after scan {task_scan_id}")
				
				scan_thread = threading.Thread(target=run_scan_task, daemon=True)
				scan_thread.start()
			else:
				# No tasks, sleep briefly
				time.sleep(0.5)
				
		except Exception as e:
			logger.log_error(f"[SCAN_QUEUE] Error in queue processor: {e}")
			import traceback
			traceback.print_exc()
			time.sleep(1)
	
	logger.log_info("[SCAN_QUEUE] Queue processor thread stopped")

def _queue_scan_task(scan_id: str, dir_path: str, files: List[str], total_rules: int, user_id: Optional[str]):
	"""Add a scan task to the queue."""
	global _scan_queue, _scan_queue_lock
	
	scan_task = {
		"scan_id": scan_id,
		"dir_path": dir_path,
		"files": files,
		"total_rules": total_rules,
		"user_id": user_id
	}
	
	with _scan_queue_lock:
		_scan_queue.append(scan_task)
		queue_size = len(_scan_queue)
	
	logger.log_info(f"[SCAN_QUEUE] Queued scan {scan_id} ({len(files)} files). Queue size: {queue_size}")

def _get_realtime_scanner():
	"""Get or create realtime scanner instance."""
	global _realtime_scanner_instance
	if _realtime_scanner_instance is None:
		with _realtime_scanner_lock:
			if _realtime_scanner_instance is None:
				# Initialize scan queue processor
				_initialize_scan_queue()
				
				from sast_yaml_rules.core.realtime_scanner import RealTimeScanner
				def scan_callback(dir_path: str, files: List[str] = None) -> str:
					"""Callback to run scan when file changes. Scans files incrementally."""
					try:
						logger.log_info(f"[REALTIME_CALLBACK] scan_callback called with path: {dir_path}, files: {files}")
						if files:
							logger.log_info(f"[REALTIME_CALLBACK] Files to scan: {len(files)} files")
							for f in files:
								logger.log_info(f"[REALTIME_CALLBACK]   - {f}")
						
						# If no files specified, scan entire directory (backward compatibility)
						if not files:
							files = []
						
						# Get current user (use default/global user for realtime scans)
						user_id = None  # Realtime scans can be user-agnostic
						
						# Create scan ID immediately
						scan_id = str(uuid.uuid4())
						total_rules = _compute_total_rules(_DEFAULT_RULES_DIR)
						
						logger.log_info(f"[REALTIME_CALLBACK] Created scan_id: {scan_id}, total_rules: {total_rules}, files to scan: {len(files)}")
						
						# Create scan entry in DB immediately
						scan_db.create_scan_entry(scan_id, user_id, dir_path, total_rules)
						scan_db.update_scan_status(scan_id, "running", 0)
						
						logger.log_info(f"[REALTIME_CALLBACK] Scan entry created in DB, queueing for execution")
						
						# Queue scan task instead of starting immediately
						_queue_scan_task(scan_id, dir_path, files, total_rules, user_id)
						
						logger.log_info(f"[REALTIME] Queued incremental scan {scan_id} for {len(files)} files")
						return scan_id
					except Exception as e:
						logger.log_error(f"[REALTIME_CALLBACK] Error in scan callback: {e}")
						import traceback
						traceback.print_exc()
						return ""
				_realtime_scanner_instance = RealTimeScanner(scan_callback=scan_callback)
	return _realtime_scanner_instance

def _is_running_in_docker() -> bool:
	"""Check if we're running inside Docker container."""
	try:
		# Check for .dockerenv file
		if os.path.exists("/.dockerenv"):
			return True
		# Check cgroup
		if os.path.exists("/proc/self/cgroup"):
			with open("/proc/self/cgroup", "r") as f:
				if "docker" in f.read():
					return True
		return False
	except Exception:
		return False

def _resolve_host_path(host_path: str, auto_mount: bool = False) -> tuple[Optional[str], Optional[str]]:
	"""
	Resolve host path to container path.
	Returns (resolved_path, error_message).
	If auto_mount=True, tries to mount via Docker API.
	"""
	try:
		# Normalize path (handle ~, resolve relative paths)
		host_path = os.path.abspath(os.path.expanduser(host_path.strip()))
		logger.log_info(f"[PATH_RESOLVE] Attempting to resolve: {host_path}")
		
		# If not in Docker, use path directly (with existence check)
		if not _is_running_in_docker():
			try:
				if os.path.exists(host_path):
					logger.log_info(f"[PATH_RESOLVE] Using host path directly: {host_path}")
					return host_path, None
				else:
					error = f"Path does not exist on host: {host_path}"
					logger.log_error(f"[PATH_RESOLVE] {error}")
					return None, error
			except Exception as e:
				error = f"Error checking host path: {e}"
				logger.log_error(f"[PATH_RESOLVE] {error}")
				return None, error
		
		# If in Docker, check if path is already mounted
		# Try common mount points
		common_mounts = ["/app/projects", "/app/repos", "/projects", "/workspace", "/data"]
		
		# Check if path is under any mount point
		for mount_point in common_mounts:
			if host_path.startswith(mount_point):
				try:
					if os.path.exists(host_path):
						logger.log_info(f"[PATH_RESOLVE] Using mounted path: {host_path}")
						return host_path, None
				except Exception:
					pass
		
		# If auto_mount is enabled and Docker socket is available, try to mount
		if auto_mount and _check_docker_socket_access():
			# Generate container path
			import hashlib
			path_hash = hashlib.md5(host_path.encode()).hexdigest()[:8]
			container_path = f"/app/projects/auto_{path_hash}"
			
			success, msg = _mount_path_via_docker(host_path, container_path)
			if success:
				logger.log_info(f"[PATH_RESOLVE] Auto-mounted: {host_path} -> {container_path}")
				return container_path, None
			else:
				# Even if Docker API failed, we can try symlink if /app/projects is writable
				pass
		
		# Try to create symlink in /app/projects if writable
		projects_dir = "/app/projects"
		if os.path.exists(projects_dir) and os.access(projects_dir, os.W_OK):
			import hashlib
			path_hash = hashlib.md5(host_path.encode()).hexdigest()[:8]
			symlink_name = f"auto_{path_hash}"
			symlink_path = os.path.join(projects_dir, symlink_name)
			
			# Note: This won't work for host paths, but we'll provide helpful error
			error = f"Host path '{host_path}' is not accessible from Docker container. Please mount it in docker-compose.yml:\n  - {host_path}:{symlink_path}:ro"
			logger.log_error(f"[PATH_RESOLVE] {error}")
			return None, error
		
		# In Docker, host paths are not directly accessible
		error = f"Host path '{host_path}' is not accessible from Docker container. Mount it in docker-compose.yml first."
		logger.log_error(f"[PATH_RESOLVE] {error}")
		return None, error
	except Exception as e:
		error = f"Error resolving host path {host_path}: {e}"
		logger.log_error(f"[PATH_RESOLVE] {error}")
		import traceback
		traceback.print_exc()
		return None, error

def _check_docker_socket_access() -> bool:
	"""Check if Docker socket is accessible for dynamic volume mounting."""
	try:
		docker_socket_paths = ["/var/run/docker.sock", "/run/docker.sock"]
		for socket_path in docker_socket_paths:
			if os.path.exists(socket_path) and os.access(socket_path, os.R_OK | os.W_OK):
				return True
		return False
	except Exception:
		return False

def _mount_path_via_docker(host_path: str, container_path: str) -> tuple[bool, str]:
	"""
	Try to mount host path to container using Docker API.
	Returns (success, message).
	Note: Dynamic volume mounting requires container restart, which we can't do automatically.
	"""
	try:
		try:
			import docker
		except ImportError:
			return False, "Docker SDK not installed. Install with: pip install docker"
		
		client = docker.from_env()
		
		# Get current container info
		container_name = os.environ.get("HOSTNAME", "sast-backend")
		try:
			container = client.containers.get(container_name)
		except docker.errors.NotFound:
			return False, f"Container {container_name} not found"
		
		# Check if path exists on host
		if not os.path.exists(host_path):
			return False, f"Path does not exist: {host_path}"
		
		# Note: Dynamic volume mounting requires container restart
		# We can't do this automatically for safety reasons
		# Return helpful instructions instead
		return False, "Docker API access detected. For dynamic mounting, container restart is required."
		
	except Exception as e:
		logger.log_error(f"Error accessing Docker API: {e}")
		return False, f"Docker API error: {str(e)}"

@app.get("/api/realtime/environment")
async def get_realtime_environment(token: Optional[str] = None):
	"""Get information about runtime environment."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		deployment_mode = os.environ.get("DEPLOYMENT_MODE", "self-hosted").lower()
		is_docker = _is_running_in_docker()
		projects_dir = "/app/projects"
		projects_available = os.path.exists(projects_dir) and os.access(projects_dir, os.W_OK) if is_docker else False
		docker_socket_available = _check_docker_socket_access()
		
		# For SaaS mode, real-time scanner should be hidden
		is_saas_mode = deployment_mode == "saas"
		
		return {
			"environment": {
				"is_docker": is_docker,
				"deployment_mode": deployment_mode,
				"is_saas": is_saas_mode,
				"projects_dir": projects_dir if is_docker else None,
				"projects_writable": projects_available,
				"docker_socket_available": docker_socket_available,
				"message": "Running in Docker container. Use host paths - they will be automatically resolved." if is_docker else "Running on host. Paths will be used directly."
			}
		}
	except Exception as e:
		return {"environment": {"is_docker": False, "deployment_mode": "self-hosted", "is_saas": False, "error": str(e)}}

@app.get("/api/realtime/status")
async def get_realtime_status(token: Optional[str] = None):
	"""Get real-time scanner status."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		scanner = _get_realtime_scanner()
		with scanner._lock:
			return {
				"status": {
					"running": scanner._running,
					"watched_paths": list(scanner.watched_paths),
					"queued_files": len(scanner.scan_queue),
					"pending_changes": len(scanner.file_change_queue),
					"webhooks": len(scanner.get_webhooks())
				}
			}
	except Exception as e:
		logger.log_error(f"Error getting realtime status: {e}")
		return {"status": {"running": False, "watched_paths": [], "queued_files": 0, "pending_changes": 0, "webhooks": 0, "error": str(e)}}

@app.post("/api/realtime/start")
async def start_realtime_monitoring(request: Request, token: Optional[str] = None):
	"""Start real-time file monitoring. Accepts both host paths and container paths."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			logger.log_error("[REALTIME_START] Authentication required")
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		data = await request.json()
		logger.log_info(f"[REALTIME_START] Received request with data: {data}")
		input_paths = data if isinstance(data, list) else data.get("paths", [])
		logger.log_info(f"[REALTIME_START] Input paths: {input_paths}")
		
		if not input_paths:
			logger.log_error("[REALTIME_START] No paths provided")
			return {"success": False, "error": "No paths provided"}
		
		# Resolve paths (convert host paths to container paths if needed)
		resolved_paths = []
		path_mapping = {}  # Track original -> resolved for user feedback
		
		errors = []
		auto_mount_enabled = data.get("auto_mount", False) if isinstance(data, dict) else False
		
		for path in input_paths:
			if not path or not path.strip():
				continue
			path = path.strip()
			
			try:
				# If path already looks like a container path (starts with /app/), check it directly
				if path.startswith("/app/"):
					logger.log_info(f"[REALTIME_START] Path looks like container path: {path}")
					try:
						if os.path.exists(path):
							logger.log_info(f"[REALTIME_START] Container path exists: {path}")
							resolved_paths.append(path)
							path_mapping[path] = path
						else:
							error_msg = f"Container path does not exist: {path}. Make sure it's mounted in docker-compose.yml"
							logger.log_error(f"[REALTIME_START] {error_msg}")
							errors.append(error_msg)
					except Exception as e:
						error_msg = f"Error checking container path {path}: {str(e)}"
						logger.log_error(f"[REALTIME_START] {error_msg}")
						errors.append(error_msg)
				else:
					# Try to resolve as host path
					resolved, error_msg = _resolve_host_path(path, auto_mount=auto_mount_enabled)
					if resolved:
						resolved_paths.append(resolved)
						if path != resolved:
							path_mapping[path] = resolved
						else:
							path_mapping[path] = path
					else:
						# Resolution failed, try as container path anyway
						try:
							if os.path.exists(path):
								resolved_paths.append(path)
								path_mapping[path] = path
							else:
								errors.append(error_msg or f"Path not accessible: {path}")
						except Exception as e:
							errors.append(error_msg or f"Error checking path {path}: {str(e)}")
			except Exception as e:
				logger.log_error(f"Error processing path {path}: {e}")
				import traceback
				traceback.print_exc()
				errors.append(f"Error processing path {path}: {str(e)}")
		
		if not resolved_paths:
			error_msg = "No valid paths found."
			if errors:
				error_msg += f" Errors: {'; '.join(errors)}"
			if _is_running_in_docker():
				error_msg += " If using host paths in Docker, mount them in docker-compose.yml (e.g., - /path/to/your/project:/app/projects/your-project:ro)"
			return {"success": False, "error": error_msg, "errors": errors}
		
		if errors:
			logger.log_info(f"[REALTIME_START] Some paths had errors but continuing with valid ones: {errors}")
		
		logger.log_info(f"[REALTIME_START] Starting monitoring with resolved paths: {resolved_paths}")
		scanner = _get_realtime_scanner()
		try:
			success = scanner.start_monitoring(resolved_paths)
			logger.log_info(f"[REALTIME_START] Scanner.start_monitoring returned: {success}")
			
			if success:
				logger.log_info(f"[REALTIME_START] Monitoring started successfully")
				return {
					"success": True, 
					"message": "Monitoring started",
					"resolved_paths": path_mapping,
					"warnings": errors if errors else []
				}
			else:
				error_msg = "Failed to start monitoring. Scanner might already be running."
				logger.log_error(f"[REALTIME_START] {error_msg}")
				return {"success": False, "error": error_msg}
		except Exception as e:
			logger.log_error(f"[REALTIME_START] Error starting scanner: {e}")
			import traceback
			traceback.print_exc()
			return {"success": False, "error": f"Failed to start monitoring: {str(e)}"}
	except Exception as e:
		logger.log_error(f"Error starting realtime monitoring: {e}")
		import traceback
		traceback.print_exc()
		return {"success": False, "error": f"Server error: {str(e)}"}

@app.post("/api/realtime/stop")
async def stop_realtime_monitoring(request: Request, token: Optional[str] = None):
	"""Stop real-time file monitoring."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		scanner = _get_realtime_scanner()
		scanner.stop_monitoring()
		
		return {"success": True, "message": "Monitoring stopped"}
	except Exception as e:
		return {"success": False, "error": str(e)}

@app.get("/api/realtime/changes")
async def get_realtime_changes(token: Optional[str] = None, limit: int = 50):
	"""Get recent file change events."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		scanner = _get_realtime_scanner()
		changes = scanner.file_change_queue[-limit:] if scanner.file_change_queue else []
		
		# Convert events to dict format
		changes_data = []
		for event in changes:
			changes_data.append({
				"event_type": event.event_type,
				"file_path": event.file_path,
				"old_path": event.old_path,
				"timestamp": event.timestamp,
				"file_hash": event.file_hash,
				"file_size": event.file_size
			})
		
		return {"changes": changes_data}
	except Exception as e:
		return {"changes": [], "error": str(e)}

@app.get("/api/realtime/monitored-paths")
async def get_monitored_paths(token: Optional[str] = None):
	"""Get all currently monitored paths from real-time scanner."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		scanner = _get_realtime_scanner()
		with scanner._lock:
			watched_paths = list(scanner.watched_paths)
		
		return {"monitored_paths": watched_paths}
	except Exception as e:
		logger.log_error(f"Error getting monitored paths: {e}")
		return {"monitored_paths": [], "error": str(e)}

@app.get("/api/realtime/files-status/{path:path}")
async def get_realtime_files_status(path: str, token: Optional[str] = None):
	"""Get status of all files in a monitored path with their scan status."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		import sqlite3
		from pathlib import Path
		import os
		import urllib.parse
		
		# Normalize path (handle URL encoding)
		monitored_path = urllib.parse.unquote(path)
		monitored_path = os.path.abspath(monitored_path)
		
		# Get all real-time scans for this path
		conn = sqlite3.connect("data/scans.db")
		cursor = conn.cursor()
		
		cursor.execute("""
			SELECT id, status, findings_count, files_scanned, timestamp, checked_rules, total_rules, path
			FROM scans
			WHERE user_id IS NULL AND (path = ? OR path LIKE ?)
			ORDER BY timestamp DESC
		""", (monitored_path, f"{monitored_path}%"))
		
		scans = cursor.fetchall()
		
		# Get all files in the path
		supported_extensions = {
			'.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.php',
			'.rb', '.cs', '.cpp', '.c', '.h', '.hpp', '.xml', '.json',
			'.yaml', '.yml', '.sql', '.sh', '.bash', '.ps1', '.bat'
		}
		ignore_patterns = {'__pycache__', '.git', '.svn', 'node_modules', '.vscode', '.idea', 'venv', 'env', '.env', 'dist', 'build', 'target', '.DS_Store'}
		
		all_files = []
		if os.path.exists(monitored_path) and os.path.isdir(monitored_path):
			for root, dirs, files in os.walk(monitored_path):
				dirs[:] = [d for d in dirs if d not in ignore_patterns]
				for file in files:
					file_path = os.path.join(root, file)
					file_ext = Path(file_path).suffix.lower()
					if file_ext in supported_extensions:
						all_files.append(file_path)
			
			logger.log_info(f"[FILES_STATUS] Found {len(all_files)} supported files in {monitored_path}")
			if len(all_files) > 0:
				logger.log_info(f"[FILES_STATUS] Sample files: {all_files[:5]}")
		else:
			logger.log_warning(f"[FILES_STATUS] Path does not exist or is not a directory: {monitored_path} (exists: {os.path.exists(monitored_path)})")
		
		# Get findings for all scans
		scan_ids = [s[0] for s in scans]
		files_status = {}
		
		# Initialize all files
		for file_path in all_files:
			files_status[file_path] = {
				"file": file_path,
				"status": "not_scanned",
				"findings_count": 0,
				"severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
				"scan_ids": [],
				"last_scan_time": None
			}
		
		# Get all scan IDs (both completed and running)
		all_scan_ids = [s[0] for s in scans]
		
		# Get findings for all files from ALL scans (both completed and running)
		file_scan_map = {}
		file_severity_map = {}  # Map file -> severity_counts
		if all_scan_ids:
			placeholders = ",".join("?" * len(all_scan_ids))
			# Get findings count per file, and the scan_id for each file
			cursor.execute(f"""
				SELECT file, scan_id, COUNT(*) as findings_count
				FROM findings
				WHERE scan_id IN ({placeholders})
				GROUP BY file, scan_id
			""", all_scan_ids)
			
			# Map file -> list of (scan_id, findings_count)
			for file, scan_id, findings_count in cursor.fetchall():
				if file not in file_scan_map:
					file_scan_map[file] = []
				file_scan_map[file].append((scan_id, findings_count))
			
			# Get severity counts per file
			cursor.execute(f"""
				SELECT file, severity, COUNT(*) as count
				FROM findings
				WHERE scan_id IN ({placeholders})
				GROUP BY file, severity
			""", all_scan_ids)
			
			for file, severity, count in cursor.fetchall():
				if file not in file_severity_map:
					file_severity_map[file] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
				sev = (severity or "LOW").upper()
				if sev in file_severity_map[file]:
					file_severity_map[file][sev] += count
		
		# Build scan info map: scan_id -> (status, checked_rules, total_rules, path)
		scan_info_map = {}
		for scan_id, status, findings_count, files_scanned, timestamp, checked_rules, total_rules, path in scans:
			scan_info_map[scan_id] = {
				"status": status,
				"checked_rules": checked_rules or 0,
				"total_rules": total_rules or 0,
				"path": path
			}
		
		# First pass: Update findings count and severity counts for all files (but don't set status yet)
		# We need to check running scans first before marking anything as "scanned"
		for file_path in all_files:
			if file_path in file_scan_map:
				# Always update findings count and severity counts
				if files_status[file_path]["findings_count"] == 0:
					files_status[file_path]["findings_count"] = sum(
						fc for _, fc in file_scan_map[file_path]
					)
				# Get all scan IDs for this file
				existing_scan_ids = set(files_status[file_path]["scan_ids"])
				for sid, _ in file_scan_map[file_path]:
					if sid not in existing_scan_ids:
						files_status[file_path]["scan_ids"].append(sid)
				# Get severity counts for this file
				if file_path in file_severity_map:
					files_status[file_path]["severity_counts"] = file_severity_map[file_path].copy()
		
		# Second pass: For completed scans, check which files were actually processed
		# A file is scanned if it was explicitly processed (has findings OR was in files_scanned)
		# We need to check the actual files that were scanned, not just files in the directory
		completed_scan_ids = [scan_id for scan_id, info in scan_info_map.items() if info["status"] == "completed"]
		running_scan_ids = [scan_id for scan_id, info in scan_info_map.items() if info["status"] == "running"]
		
		# Get all files that were actually scanned (have findings) from completed scans
		# Files without findings but that were processed will be marked as scanned in the next pass
		for scan_id in completed_scan_ids:
			scan_info = scan_info_map[scan_id]
			scan_path = scan_info["path"]
			
			# Get files_scanned count for this scan
			cursor.execute("SELECT files_scanned FROM scans WHERE id = ?", (scan_id,))
			scan_row = cursor.fetchone()
			files_scanned_count = scan_row[0] if scan_row else 0
			
			# Get all files that have findings for this scan (these were definitely scanned)
			cursor.execute("""
				SELECT DISTINCT file
				FROM findings
				WHERE scan_id = ?
			""", (scan_id,))
			
			scanned_files = [row[0] for row in cursor.fetchall()]
			
			# Mark files with findings from completed scans as scanned
			# BUT: Only if file is not currently in a running scan (being rescanned)
			for file_path in scanned_files:
				if file_path in files_status:
					# Check if file is currently in a running scan
					is_in_running_scan = False
					for rsid in running_scan_ids:
						rs_info = scan_info_map[rsid]
						rs_path = rs_info["path"]
						if rs_path and isinstance(rs_path, str):
							if os.path.isdir(rs_path):
								if file_path.startswith(rs_path):
									is_in_running_scan = True
									break
							else:
								if file_path == rs_path:
									is_in_running_scan = True
									break
					
					# Only mark as scanned if not currently being rescanned
					if not is_in_running_scan:
						files_status[file_path]["status"] = "scanned"
					
					if scan_id not in files_status[file_path]["scan_ids"]:
						files_status[file_path]["scan_ids"].append(scan_id)
					
					# Get findings count if file has findings
					if file_path in file_scan_map:
						file_findings_count = sum(
							fc for sid, fc in file_scan_map[file_path] if sid == scan_id
						)
						if file_findings_count > 0:
							files_status[file_path]["findings_count"] = sum(
								fc for _, fc in file_scan_map[file_path]
							)
							# Get severity counts for this file
							if file_path in file_severity_map:
								files_status[file_path]["severity_counts"] = file_severity_map[file_path].copy()
					
					# Get timestamp from scan
					cursor.execute("SELECT timestamp FROM scans WHERE id = ?", (scan_id,))
					last_time = cursor.fetchone()
					if last_time and last_time[0]:
						files_status[file_path]["last_scan_time"] = last_time[0]
		
		# Third pass: Handle running scans for files that don't have findings yet
		# These files are either queued or currently being scanned
		# BUT: Skip files that are already marked as scanned (from completed scans)
		# Note: running_scan_ids was already defined in Second pass
		for scan_id in running_scan_ids:
			scan_info = scan_info_map[scan_id]
			checked_rules = scan_info["checked_rules"]
			total_rules = scan_info["total_rules"]
			scan_path = scan_info["path"]
			
			# Get files that belong to this scan but don't have findings yet
			files_in_this_scan = set()
			
			# Files in scan path (if scan_path is a directory)
			if scan_path and isinstance(scan_path, str):
				for file_path in all_files:
					# Check if file matches scan path
					file_matches = False
					if os.path.isdir(scan_path):
						file_matches = file_path.startswith(scan_path)
					else:
						file_matches = file_path == scan_path
					
					if file_matches:
						# Only include files that don't have findings yet AND are not already scanned
						if (file_path not in file_scan_map or not any(sid == scan_id for sid, _ in file_scan_map[file_path])):
							# Skip if already marked as scanned (from First pass)
							if files_status[file_path]["status"] != "scanned":
								files_in_this_scan.add(file_path)
			
			# Update status for files in this running scan that don't have findings
			for file_path in files_in_this_scan:
				if file_path not in files_status:
					continue
				
				# Skip if already marked as scanned (from completed scans)
				if files_status[file_path]["status"] == "scanned":
					continue
				
				# Set scan_id for progress tracking
				files_status[file_path]["scan_id"] = scan_id
				files_status[file_path]["checked_rules"] = checked_rules
				files_status[file_path]["total_rules"] = total_rules
				
				# Mark as queued if not already queued or scanning
				if files_status[file_path]["status"] == "not_scanned":
					files_status[file_path]["status"] = "queued"
		
		# Third pass: Check scan queue from real-time scanner
		# This should only set files that are actually in the queue but not yet started
		scanner = _get_realtime_scanner()
		with scanner._lock:
			queued_files = list(scanner.scan_queue)
			for file_path in queued_files:
				if file_path in files_status:
					# Only set queued if file is still not_scanned (not already queued or scanned)
					if files_status[file_path]["status"] == "not_scanned":
						files_status[file_path]["status"] = "queued"
		
		# Fifth pass: Update status for files in running scans
		# Mark files as "scanning" if they're in a scan that has made progress
		# IMPORTANT: Files in running scans should ALWAYS show as scanning/queued, even if they have findings from previous scans
		for scan_id in running_scan_ids:
			scan_info = scan_info_map[scan_id]
			checked_rules = scan_info["checked_rules"]
			total_rules = scan_info["total_rules"]
			scan_path = scan_info["path"]
			
			if scan_path and isinstance(scan_path, str) and total_rules > 0:
				# If scan is actively running (has progress), update file statuses
				for file_path in all_files:
					# Check if file matches scan path
					file_matches = False
					if os.path.isdir(scan_path):
						file_matches = file_path.startswith(scan_path)
					else:
						file_matches = file_path == scan_path
					
					if file_matches and file_path in files_status:
						# Always update progress info for files in this scan
						files_status[file_path]["scan_id"] = scan_id
						files_status[file_path]["checked_rules"] = checked_rules
						files_status[file_path]["total_rules"] = total_rules
						
						# Check if this file has findings in THIS scan (meaning it's already been processed)
						# We need to query the database directly to be sure, as file_scan_map might not be updated yet
						file_has_findings_in_this_scan = False
						try:
							cursor.execute("""
								SELECT COUNT(*) 
								FROM findings 
								WHERE scan_id = ? AND file = ?
							""", (scan_id, file_path))
							count_row = cursor.fetchone()
							if count_row and count_row[0] > 0:
								file_has_findings_in_this_scan = True
								# Log for debugging
								logger.log_info(f"[FILES_STATUS] File {file_path} has {count_row[0]} findings in running scan {scan_id[:12]}...")
						except Exception as e:
							logger.log_error(f"[FILES_STATUS] Error checking findings for {file_path}: {e}")
							# Fallback to file_scan_map if query fails
							if file_path in file_scan_map:
								for sid, _ in file_scan_map[file_path]:
									if sid == scan_id:
										file_has_findings_in_this_scan = True
										break
						
						# CRITICAL: If file has findings in THIS running scan, it's already been processed
						# Mark as "scanned" and skip all other logic
						if file_has_findings_in_this_scan:
							# File was already processed in this scan - mark as scanned
							files_status[file_path]["status"] = "scanned"
							logger.log_info(f"[FILES_STATUS] Marked {file_path} as 'scanned' (has findings in running scan)")
							continue  # Skip the rest of the logic for this file
						
						# If file doesn't have findings in THIS running scan, check if it's even part of this scan
						# or if it just happens to be in the directory. Files with findings from previous scans
						# that are NOT being rescanned should show as "scanned"
						
						# Check if this file is actually being processed in this scan
						# We can determine this by checking if the scan's path matches and if files_scanned indicates processing
						# But more importantly: if file has findings from completed scans and is NOT in scan queue,
						# it should remain "scanned" from the Second pass
						
						# Only update status if file doesn't have findings from completed scans
						# If it has findings from completed scans, keep the status from Second pass ("scanned")
						file_has_findings_from_completed = False
						if file_path in file_scan_map:
							for sid, _ in file_scan_map[file_path]:
								if sid in scan_info_map and scan_info_map[sid]["status"] == "completed":
									file_has_findings_from_completed = True
									break
						
						# If file has findings from ANY scan (completed or running), it should show as "scanned"
						# UNLESS it's actively being rescanned (in scan queue)
						
						file_has_findings_from_any_scan = file_path in file_scan_map and len(file_scan_map[file_path]) > 0
						
						# Check if file is in scan queue (being actively rescanned)
						scanner = _get_realtime_scanner()
						file_in_queue = False
						with scanner._lock:
							file_in_queue = file_path in scanner.scan_queue
						
						if file_has_findings_from_any_scan and not file_in_queue:
							# File has findings from any scan and is NOT being rescanned
							# It should show as "scanned" (already processed)
							files_status[file_path]["status"] = "scanned"
						elif file_in_queue or (checked_rules > 0 and checked_rules < total_rules):
							# File is being actively processed (in queue or scan has progress)
							files_status[file_path]["status"] = "scanning"
						elif checked_rules == 0:
							# Scan started but no progress yet - mark as queued
							files_status[file_path]["status"] = "queued"
						elif checked_rules >= total_rules:
							# Scan completed all rules but status still "running" (might be transitioning)
							# Check again if file has findings now
							try:
								cursor.execute("""
									SELECT COUNT(*) 
									FROM findings 
									WHERE scan_id = ? AND file = ?
								""", (scan_id, file_path))
								count_row = cursor.fetchone()
								if count_row and count_row[0] > 0:
									files_status[file_path]["status"] = "scanned"
								else:
									files_status[file_path]["status"] = "scanning"
							except:
								files_status[file_path]["status"] = "scanning"
		
		# Build file tree structure
		def build_file_tree(files_status_dict):
			tree = {}
			if not files_status_dict:
				print(f"[FILES_STATUS] No files in files_status_dict, returning empty tree")
				return tree
			
			print(f"[FILES_STATUS] Building tree from {len(files_status_dict)} files, monitored_path={monitored_path}")
			
			for file_path, status_info in files_status_dict.items():
				# Get relative path from monitored_path
				try:
					rel_path = os.path.relpath(file_path, monitored_path)
				except ValueError:
					# If paths are on different drives (Windows), use absolute path
					rel_path = file_path.replace(monitored_path, '').strip('/\\')
				
				if not rel_path or rel_path == '.':
					# File is at the root level
					file_name = os.path.basename(file_path)
					tree[file_name] = {
						"type": "file",
						"path": file_path,
						"status": status_info["status"],
						"findings_count": status_info["findings_count"],
						"severity_counts": status_info.get("severity_counts", {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}),
						"scan_ids": status_info["scan_ids"],
						"last_scan_time": status_info["last_scan_time"],
						"checked_rules": status_info.get("checked_rules", 0),
						"total_rules": status_info.get("total_rules", 0)
					}
				else:
					# File is in a subdirectory
					parts = rel_path.replace('\\', '/').split('/')
					parts = [p for p in parts if p]  # Remove empty parts
					current = tree
					for i, part in enumerate(parts):
						if i == len(parts) - 1:
							# This is the file
							current[part] = {
								"type": "file",
								"path": file_path,
								"status": status_info["status"],
								"findings_count": status_info["findings_count"],
								"severity_counts": status_info.get("severity_counts", {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}),
								"scan_ids": status_info["scan_ids"],
								"last_scan_time": status_info["last_scan_time"],
								"checked_rules": status_info.get("checked_rules", 0),
								"total_rules": status_info.get("total_rules", 0)
							}
						else:
							# This is a directory
							if part not in current:
								current[part] = {
									"type": "directory",
									"path": os.path.join(monitored_path, *parts[:i+1]),
									"children": {}
								}
							current = current[part]["children"]
			
			logger.log_info(f"[FILES_STATUS] Tree built with {len(tree)} top-level entries")
			return tree
		
		file_tree = build_file_tree(files_status)
		
		scanned_count = len([f for f in files_status.values() if f['status'] == 'scanned'])
		scanning_count = len([f for f in files_status.values() if f['status'] == 'scanning'])
		queued_count = len([f for f in files_status.values() if f['status'] == 'queued'])
		not_scanned_count = len([f for f in files_status.values() if f['status'] == 'not_scanned'])
		
		print(f"[FILES_STATUS] Returning response: total_files={len(all_files)}, files_status_count={len(files_status)}, tree_keys={list(file_tree.keys())[:10]}")
		print(f"[FILES_STATUS] Status breakdown: scanned={scanned_count}, scanning={scanning_count}, queued={queued_count}, not_scanned={not_scanned_count}")
		print(f"[FILES_STATUS] Sample tree keys: {list(file_tree.keys())[:5]}")
		
		conn.close()
		
		result = {
			"path": monitored_path,
			"files": list(files_status.values()),
			"file_tree": file_tree,
			"total_files": len(all_files),
			"scanned_files": len([f for f in files_status.values() if f["status"] == "scanned"]),
			"scanning_files": len([f for f in files_status.values() if f["status"] == "scanning"]),
			"queued_files": len([f for f in files_status.values() if f["status"] == "queued"]),
			"scans": [
				{
					"id": s[0],
					"status": s[1],
					"findings_count": s[2],
					"files_scanned": s[3],
					"timestamp": s[4],
					"checked_rules": s[5] if len(s) > 5 else 0,
					"total_rules": s[6] if len(s) > 6 else 0
				}
				for s in scans
			]
		}
		
		return result
	except Exception as e:
		logger.log_error(f"Error getting realtime files status: {e}")
		import traceback
		traceback.print_exc()
		return {"error": str(e), "files": [], "path": path}

@app.get("/api/webhooks")
async def list_webhooks(token: Optional[str] = None):
	"""List all webhooks."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		scanner = _get_realtime_scanner()
		webhooks = scanner.get_webhooks()
		return {"webhooks": webhooks}
	except Exception as e:
		return {"webhooks": [], "error": str(e)}


# Performance endpoints
@app.get("/api/performance/config")
async def get_performance_config(token: Optional[str] = None):
	"""Get performance configuration."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		# Return default config (could be stored per-user in future)
		return {
			"default_jobs": int(os.environ.get("SAST_JOBS", "4")),
			"default_ai_batch_size": int(os.environ.get("SAST_AI_BATCH_SIZE", "5"))
		}
	except Exception as e:
		return {"error": str(e)}

@app.put("/api/performance/config")
async def update_performance_config(request: Request, token: Optional[str] = None, authorization: Optional[str] = Header(None)):
	"""Update performance configuration."""
	try:
		user_token = _route_deps.token_from_request(token, authorization)
		user_id = user_db.verify_session(user_token) if user_token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		data = await request.json()
		jobs = data.get("jobs", 4)
		ai_batch_size = data.get("ai_batch_size", 5)
		
		# Store in environment (or DB in future)
		# For now, just return success - actual scan will use these values
		return {"success": True, "default_jobs": jobs, "default_ai_batch_size": ai_batch_size}
	except Exception as e:
		return {"success": False, "error": str(e)}

@app.get("/api/performance/cache/stats")
async def get_cache_stats(token: Optional[str] = None):
	"""Get cache statistics."""
	try:
		user_id = user_db.verify_session(token) if token else None
		if not user_id:
			return JSONResponse({"error": "Authentication required"}, status_code=401)
		
		# Get user's cache entries count
		uc = _load_user_cache(user_id)
		cache_entries = len(uc)
		
		# Calculate total cache size from actual files
		total_cache_size = 0
		
		# 1. Size of result_cache.json file
		if os.path.exists(_CACHE_FILE):
			try:
				total_cache_size += os.path.getsize(_CACHE_FILE)
			except Exception:
				pass
		
		# 2. Size of AI cache directory (if exists)
		ai_cache_dir = os.path.join(os.path.dirname(_CACHE_FILE), "ai_cache")
		if os.path.exists(ai_cache_dir):
			try:
				for filename in os.listdir(ai_cache_dir):
					filepath = os.path.join(ai_cache_dir, filename)
					if os.path.isfile(filepath):
						total_cache_size += os.path.getsize(filepath)
			except Exception:
				pass
		
		# 3. Size of scan report_data in database for this user (approximate)
		try:
			import sqlite3
			conn = sqlite3.connect("data/scans.db")
			cursor = conn.cursor()
			# Get all scans for this user
			cursor.execute("SELECT report_data FROM scans WHERE user_id = ?", (user_id,))
			scan_rows = cursor.fetchall()
			db_cache_size = 0
			for row in scan_rows:
				if row[0]:
					try:
						# Calculate size of report_data JSON
						if isinstance(row[0], str):
							db_cache_size += len(row[0].encode('utf-8'))
						else:
							db_cache_size += len(json.dumps(row[0]).encode('utf-8'))
					except Exception:
						pass
			conn.close()
			total_cache_size += db_cache_size
		except Exception:
			pass
		
		# Calculate hit rate from scans (if available)
		scans = scan_db.list_scans(limit=1000, user_id=user_id)
		total_requests = len(scans)
		cache_hits = sum(1 for s in scans if s.get("cache_hits", 0) > 0)
		hit_rate = (cache_hits / total_requests) if total_requests > 0 else 0.0
		
		return {
			"cache_stats": {
				"cache_entries": cache_entries,
				"cache_size": total_cache_size,
				"hit_rate": hit_rate
			}
		}
	except Exception as e:
		logger.log_error(f"Error getting cache stats: {e}")
		import traceback
		traceback.print_exc()
		return {"cache_stats": {"cache_entries": 0, "cache_size": 0, "hit_rate": 0.0}, "error": str(e)}


# Catch-all route for SPA frontend (must be last!)
@app.get("/{full_path:path}")
async def serve_frontend_catchall(full_path: str, request: Request):
	"""Serve frontend SPA - catch-all route."""
	# Don't serve frontend for API routes
	if full_path.startswith("api/"):
		raise HTTPException(status_code=404, detail="API endpoint not found")
	
	# Try to serve static files
	frontend_dist_path = _FRONTEND_DIST
	index_html = frontend_dist_path / "index.html"
	
	# Check if it's a static asset request
	if "/" in full_path and not full_path.startswith("api/"):
		# Try to serve the requested file
		requested_file = frontend_dist_path / full_path
		if requested_file.exists() and requested_file.is_file():
			return FileResponse(requested_file)
	
	# Serve index.html for all other routes (SPA routing)
	if index_html.exists():
		return FileResponse(index_html)
	
	# Fallback
	return JSONResponse({"error": "Frontend not found. Please build frontend first.", "looked_in": str(frontend_dist_path)}, status_code=404)

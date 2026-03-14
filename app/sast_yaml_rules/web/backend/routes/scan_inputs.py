"""Scan input routes — ZIP archive upload and Git repository scanning."""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
import uuid
from typing import Optional

from fastapi import APIRouter, Header, Request, UploadFile, File
from fastapi.responses import JSONResponse

from . import deps

router = APIRouter(prefix="/api/scan", tags=["scan-inputs"])
logger = logging.getLogger(__name__)

_MAX_ZIP_SIZE = 50 * 1024 * 1024  # 50 MB


def _auth_user(token: Optional[str], authorization: Optional[str]) -> Optional[str]:
    t = deps.token_from_request(token, authorization)
    if not t or deps.user_db is None:
        return None
    return deps.user_db.verify_session(t)


@router.post("/upload")
async def scan_zip_upload(
    request: Request,
    file: UploadFile = File(...),
    token: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    """Accept a ZIP archive, extract to a temp dir, and enqueue a scan.

    Returns { scan_id } immediately; poll /api/scan/{scan_id}/status for results.
    """
    user_id = _auth_user(token, authorization)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    if not file.filename or not file.filename.lower().endswith(".zip"):
        return JSONResponse({"error": "Only .zip files are accepted"}, status_code=400)

    # Read file content with size limit
    content = await file.read()
    if len(content) > _MAX_ZIP_SIZE:
        return JSONResponse(
            {"error": f"File too large (max {_MAX_ZIP_SIZE // 1024 // 1024} MB)"},
            status_code=413,
        )

    scan_id = str(uuid.uuid4())
    tmp_dir = tempfile.mkdtemp(prefix="sast_zip_")

    try:
        # Write zip to temp dir and extract
        zip_path = os.path.join(tmp_dir, "upload.zip")
        with open(zip_path, "wb") as fh:
            fh.write(content)

        import zipfile
        with zipfile.ZipFile(zip_path, "r") as zf:
            # Security: reject paths with directory traversal
            for member in zf.namelist():
                if ".." in member or member.startswith("/"):
                    return JSONResponse(
                        {"error": "ZIP contains unsafe paths"}, status_code=400
                    )
            zf.extractall(tmp_dir)

        os.remove(zip_path)

        # Create scan DB entry and kick off background scan
        if deps.scan_db is not None:
            deps.scan_db.create_scan_entry(scan_id, user_id, tmp_dir, total_rules=0)

        import asyncio
        asyncio.create_task(_run_background_scan(scan_id, tmp_dir, user_id))

        return JSONResponse({"scan_id": scan_id, "status": "queued"})
    except Exception as exc:
        logger.error("ZIP scan setup failed: %s", exc)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return JSONResponse({"error": str(exc)}, status_code=500)


@router.post("/repo")
async def scan_git_repo(request: Request):
    """Clone a public (or token-authenticated) Git repo and enqueue a scan.

    Body: { url, branch?, token? }
    Returns { scan_id }.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    auth_token_header = request.headers.get("authorization")
    user_id = _auth_user(body.get("auth_token"), auth_token_header)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    repo_url = body.get("url", "").strip()
    if not repo_url:
        return JSONResponse({"error": "url is required"}, status_code=400)

    branch = body.get("branch") or "HEAD"
    git_token = body.get("token")  # optional PAT for private repos

    # Inject token into URL for private repos (HTTPS only)
    if git_token and repo_url.startswith("https://"):
        # e.g. https://github.com/... -> https://<token>@github.com/...
        repo_url = repo_url.replace("https://", f"https://{git_token}@", 1)

    scan_id = str(uuid.uuid4())
    tmp_dir = tempfile.mkdtemp(prefix="sast_repo_")

    try:
        cmd = ["git", "clone", "--depth=1", "--single-branch"]
        if branch and branch != "HEAD":
            cmd += ["-b", branch]
        cmd += [repo_url, tmp_dir]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            err = result.stderr[:500] if result.stderr else "clone failed"
            return JSONResponse({"error": f"Git clone failed: {err}"}, status_code=422)

        if deps.scan_db is not None:
            clean_url = body.get("url", repo_url).split("@")[-1]  # strip token from stored path
            deps.scan_db.create_scan_entry(scan_id, user_id, f"git:{clean_url}", total_rules=0)

        import asyncio
        asyncio.create_task(_run_background_scan(scan_id, tmp_dir, user_id))

        return JSONResponse({"scan_id": scan_id, "status": "queued"})
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return JSONResponse({"error": "Git clone timed out (120s)"}, status_code=408)
    except Exception as exc:
        logger.error("Repo scan setup failed: %s", exc)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return JSONResponse({"error": str(exc)}, status_code=500)


@router.post("/git-history")
async def scan_git_history(request: Request):
    """Scan added lines in recent git history for secrets/vulnerabilities.

    Body: { path, commits? }  — path is a local repo path on the server.
    Returns { scan_id }.
    """
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    auth_token_header = request.headers.get("authorization")
    user_id = _auth_user(body.get("auth_token"), auth_token_header)
    if not user_id:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    repo_path = body.get("path", "").strip()
    if not repo_path or not os.path.isdir(repo_path):
        return JSONResponse({"error": "path must be a valid directory"}, status_code=400)

    commits = body.get("commits", 10)
    try:
        commits = int(commits)
    except (TypeError, ValueError):
        commits = 10

    scan_id = str(uuid.uuid4())

    try:
        result = subprocess.run(
            ["git", "-C", repo_path, "log", f"-{commits}", "-p", "--diff-filter=A", "--unified=0"],
            capture_output=True, text=True, timeout=60
        )
        if result.returncode != 0:
            return JSONResponse({"error": "git log failed; is path a git repo?"}, status_code=422)

        diff_text = result.stdout

        # Write diff lines to a temp file and scan it
        tmp_dir = tempfile.mkdtemp(prefix="sast_history_")
        diff_file = os.path.join(tmp_dir, "git_history.diff")
        with open(diff_file, "w", encoding="utf-8") as fh:
            fh.write(diff_text)

        if deps.scan_db is not None:
            deps.scan_db.create_scan_entry(
                scan_id, user_id, f"git-history:{repo_path}", total_rules=0
            )

        import asyncio
        asyncio.create_task(_run_background_scan(scan_id, tmp_dir, user_id))

        return JSONResponse({"scan_id": scan_id, "status": "queued"})
    except subprocess.TimeoutExpired:
        return JSONResponse({"error": "git log timed out"}, status_code=408)
    except Exception as exc:
        logger.error("Git history scan failed: %s", exc)
        return JSONResponse({"error": str(exc)}, status_code=500)


async def _run_background_scan(scan_id: str, scan_path: str, user_id: Optional[str]) -> None:
    """Background task: run the SAST engine on scan_path and save results."""
    import asyncio
    loop = asyncio.get_event_loop()

    def _do_scan():
        try:
            import sys
            from pathlib import Path
            sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))
            from sast_yaml_rules.core.engine import scan_files

            if deps.scan_db:
                deps.scan_db.update_scan_status(scan_id, "running", 0)

            tools_dir = str(
                Path(__file__).parent.parent.parent.parent / "tools"
            )
            report = scan_files(scan_path, tools_dir=tools_dir)

            if deps.scan_db:
                deps.scan_db.save_scan(scan_id, report, user_id=user_id)
                deps.scan_db.update_scan_status(scan_id, "completed", 100)
        except Exception as exc:
            logger.error("Background scan %s failed: %s", scan_id, exc)
            if deps.scan_db:
                deps.scan_db.update_scan_status(scan_id, "failed", 0)
        finally:
            shutil.rmtree(scan_path, ignore_errors=True)

    await loop.run_in_executor(None, _do_scan)

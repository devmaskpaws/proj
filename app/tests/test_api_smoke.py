from __future__ import annotations

import importlib
import sys
import uuid
from pathlib import Path

import pytest
try:
    from fastapi.testclient import TestClient
except Exception as exc:  # pragma: no cover - environment-dependent
    pytest.skip(f"fastapi test client unavailable: {exc}", allow_module_level=True)


APP_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def app_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    monkeypatch.syspath_prepend(str(APP_ROOT))

    sys.modules.pop("sast_yaml_rules.web.backend.main", None)
    main = importlib.import_module("sast_yaml_rules.web.backend.main")
    main = importlib.reload(main)

    try:
        client_ctx = TestClient(main.app)
    except TypeError as exc:  # pragma: no cover - dependency mismatch
        pytest.skip(f"test client stack is incompatible in this environment: {exc}")

    with client_ctx as client:
        yield client, main


def _register_user(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/auth/register",
        json={
            "username": "smoke-user",
            "email": "smoke@example.com",
            "password": "secret123",
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    return payload


def test_health_endpoint_returns_debug_routes(app_client):
    client, _main = app_client

    response = client.get("/api/health", params={"debug": "true"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "healthy"
    assert payload["version"] == "1.0.0"
    assert any(route["path"] == "/api/health" for route in payload["routes"])


def test_history_requires_authentication(app_client):
    client, _main = app_client

    response = client.get("/api/history")

    assert response.status_code == 401
    assert response.json()["error"] == "Authentication required"


def test_register_verify_and_history_flow(app_client):
    client, main = app_client
    registration = _register_user(client)

    verify_response = client.post("/api/auth/verify", json={"token": registration["token"]})
    assert verify_response.status_code == 200
    assert verify_response.json()["valid"] is True

    empty_history = client.get("/api/history", params={"token": registration["token"]})
    assert empty_history.status_code == 200
    assert empty_history.json()["scans"] == []

    scan_id = str(uuid.uuid4())
    main.scan_db.create_scan_entry(scan_id, registration["user_id"], "/tmp/project", 12)

    history = client.get("/api/history", params={"token": registration["token"]})
    assert history.status_code == 200
    assert any(scan["id"] == scan_id for scan in history.json()["scans"])


def test_login_and_list_scans_flow(app_client):
    client, main = app_client
    registration = _register_user(client)

    login_response = client.post(
        "/api/auth/login",
        json={"username": "smoke-user", "password": "secret123"},
    )
    assert login_response.status_code == 200
    login_payload = login_response.json()
    assert login_payload["success"] is True
    assert login_payload["user"]["username"] == "smoke-user"

    scan_id = str(uuid.uuid4())
    main.scan_db.create_scan_entry(scan_id, registration["user_id"], "/tmp/repo", 5)

    scans_response = client.get("/api/scans", params={"token": login_payload["token"]})
    assert scans_response.status_code == 200
    scans_payload = scans_response.json()["scans"]
    assert any(scan["id"] == scan_id for scan in scans_payload)

    scan_response = client.get(f"/api/scans/{scan_id}", params={"token": login_payload["token"]})
    assert scan_response.status_code == 200
    assert scan_response.json()["id"] == scan_id


def test_list_scans_requires_authentication(app_client):
    client, _main = app_client

    response = client.get("/api/scans")

    assert response.status_code == 401
    assert response.json()["error"] == "Authentication required"


def test_dependency_scan_endpoint_rejects_unauthenticated_requests(app_client):
    client, _main = app_client

    response = client.post(
        "/api/scan/dependencies",
        files={"files": ("requirements.txt", b"flask==2.0.0", "text/plain")},
    )

    assert response.status_code == 200
    assert response.json()["error"] == "Authentication required"

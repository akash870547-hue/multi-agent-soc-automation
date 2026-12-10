"""Regression tests for account sessions and hosted authentication."""
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import importlib

import pytest
from fastapi.testclient import TestClient

api = importlib.import_module("soc_automation.api")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setattr(api, "API_KEY", None)
    monkeypatch.setattr(api, "ROLE_KEYS", {})
    monkeypatch.setattr(api, "ALLOW_LOCAL_AUTH", False)
    monkeypatch.setattr(api, "REQUIRE_REGISTRATION_APPROVAL", False)
    monkeypatch.setattr(api, "REDIS_URL", "")
    monkeypatch.setattr(api, "_request_log", defaultdict(deque))
    monkeypatch.delenv("SOC_BOOTSTRAP_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("SOC_BOOTSTRAP_ADMIN_PASSWORD_HASH", raising=False)
    api.init_db()
    return TestClient(api.app)


def login_analyst(client):
    account = {"username": "test_analyst", "password": "Test-password-123"}
    assert client.post("/api/auth/register", json=account).status_code == 200
    result = client.post("/api/auth/login", json=account)
    assert result.status_code == 200
    return result.json()


def test_hosted_auth_fails_closed_and_session_can_authenticate(client):
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me", headers={"X-API-Key": "invalid"}).status_code == 401
    result = login_analyst(client)
    headers = {"X-API-Key": result["session_token"]}
    assert datetime.fromisoformat(result["expires"]) > datetime.now(timezone.utc)
    response = client.get("/api/me", headers=headers)
    assert response.status_code == 200
    assert response.json()["role"] == "analyst"
    assert client.get("/api/auth/users", headers=headers).status_code == 403


def test_logout_revokes_session(client):
    result = login_analyst(client)
    headers = {"X-API-Key": result["session_token"]}
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/me", headers=headers).status_code == 401


def test_expired_session_is_rejected(client):
    result = login_analyst(client)
    old = datetime.now(timezone.utc) - timedelta(seconds=api.SESSION_TTL_SECONDS + 1)
    with api.db() as connection:
        connection.execute("UPDATE api_keys SET created_at=? WHERE key_hash=?",
                           (old.isoformat(), api.hash_api_key(result["session_token"])))
    assert client.get("/api/me", headers={"X-API-Key": result["session_token"]}).status_code == 401


def test_login_rate_limit(client):
    for _ in range(api.AUTH_LOGIN_LIMIT):
        assert client.post("/api/auth/login", json={"username": "missing", "password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "missing", "password": "wrong"}).status_code == 429


def test_reset_rate_limit(client):
    payload = {"username": "missing", "reset_token": "invalid", "new_password": "Test-password-123"}
    for _ in range(api.AUTH_RESET_LIMIT):
        assert client.post("/api/auth/reset-password", json=payload).status_code == 400
    assert client.post("/api/auth/reset-password", json=payload).status_code == 429


def test_machine_key_compatibility(client, monkeypatch):
    monkeypatch.setattr(api, "API_KEY", "integration-test-key")
    headers = {"X-API-Key": "integration-test-key"}
    assert client.get("/api/me", headers=headers).json()["role"] == "admin"
    assert client.post("/api/auth/logout", headers=headers).status_code == 401

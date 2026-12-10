"""Phase 2 integration guards: cookie sessions, MFA, RBAC and account scopes."""
import importlib

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

api = importlib.import_module("soc_automation.api")
ORIGIN = "https://testserver"
PASSWORD = "Test-password-123"
ADMIN = {"X-API-Key": "test-admin-key"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DB_PATH", str(tmp_path / "phase2.db"))
    monkeypatch.setattr(api, "API_KEY", "test-admin-key")
    monkeypatch.setattr(api, "ROLE_KEYS", {})
    monkeypatch.setattr(api, "ALLOW_LOCAL_AUTH", False)
    monkeypatch.setattr(api, "REQUIRE_REGISTRATION_APPROVAL", True)
    monkeypatch.setattr(api, "REDIS_URL", "")
    monkeypatch.setenv("SOC_BROWSER_ORIGIN", ORIGIN)
    monkeypatch.setenv("SOC_MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("SOC_BOOTSTRAP_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("SOC_BOOTSTRAP_ADMIN_PASSWORD_HASH", raising=False)
    api.init_db()
    return TestClient(api.app, base_url=ORIGIN)


def register(client, name):
    result = client.post("/api/auth/register", json={"username": name, "password": PASSWORD})
    assert result.status_code == 200, result.text
    assert result.json()["pending_approval"]
    return result.json()["user_id"]


def approve(client, user_id):
    assert client.post(f"/api/auth/users/{user_id}/approve", headers=ADMIN).status_code == 200


def login(client, name, otp=None):
    return client.post("/api/auth/login", json={"username": name, "password": PASSWORD, "otp": otp})


def account(client, name):
    approve(client, register(client, name))
    response = login(client, name)
    assert response.status_code == 200, response.text
    return {"X-API-Key": response.json()["session_token"]}


def test_pending_account_and_responder_provisioning(client):
    user_id = register(client, "pending")
    assert login(client, "pending").status_code == 403
    assert client.post(f"/api/auth/users/{user_id}/approve").status_code == 401
    approve(client, user_id)
    assert login(client, "pending").status_code == 200
    response = client.post("/api/auth/users/generate", headers=ADMIN, json={"role": "responder"})
    assert response.status_code == 200
    assert response.json()["role"] == "responder"


def test_cookie_login_csrf_and_logout(client):
    approve(client, register(client, "browser"))
    assert client.get("/console", follow_redirects=False).status_code == 303
    body = {"username": "browser", "password": PASSWORD}
    assert client.post("/api/auth/browser-login", json=body).status_code == 403
    response = client.post("/api/auth/browser-login", json=body, headers={"Origin": ORIGIN})
    assert response.status_code == 200, response.text
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    assert "session_token" not in response.json()
    assert client.get("/api/me").json()["actor"] == "browser"
    assert client.get("/console").status_code == 200
    assert client.post("/api/auth/browser-logout", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/auth/browser-logout", headers={"Origin": ORIGIN}).status_code == 200
    assert client.get("/api/me").status_code == 401


def test_mfa_enrollment_revokes_sessions_and_rejects_replay(client, monkeypatch):
    import time
    clock = [time.time()]
    monkeypatch.setattr(api.time, "time", lambda: clock[0])
    headers = account(client, "mfa_user")
    setup = client.post("/api/auth/mfa/setup", headers=headers, json={"password": PASSWORD})
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    totp = pyotp.TOTP(secret)
    code = totp.at(clock[0])
    confirmation = client.post("/api/auth/mfa/confirm", headers=headers, json={"password": PASSWORD, "otp": code})
    assert confirmation.status_code == 200, confirmation.text
    assert client.get("/api/me", headers=headers).status_code == 401
    assert login(client, "mfa_user").status_code == 401
    assert login(client, "mfa_user", code).status_code == 401
    clock[0] += 30
    code = totp.at(clock[0])
    assert login(client, "mfa_user", code).status_code == 200
    assert login(client, "mfa_user", code).status_code == 401
    with api.db() as connection:
        stored = connection.execute("SELECT mfa_secret FROM users WHERE username='mfa_user'").fetchone()[0]
    assert stored != secret


def test_sessions_are_self_scoped(client):
    a = account(client, "alice")
    b = account(client, "bob")
    session_id = client.get("/api/auth/sessions", headers=b).json()[0]["session_id"]
    assert client.delete(f"/api/auth/sessions/{session_id}", headers=a).status_code == 404
    assert client.delete(f"/api/auth/sessions/{session_id}", headers=b).status_code == 200
    assert client.get("/api/me", headers=b).status_code == 401


def test_incidents_metrics_and_monitor_ownership(client):
    a = account(client, "alice")
    b = account(client, "bob")
    event = {"event_id": "evt-scope-1", "source": "test", "event_type": "test", "message": "ransomware detected"}
    response = client.post("/api/events", headers={**a, "X-Actor": "bob"}, json=event)
    assert response.status_code == 200, response.text
    incident_id = response.json()["incident"]["incident_id"]
    assert client.get("/api/incidents", headers=b).json() == []
    assert client.get(f"/api/incidents/{incident_id}", headers=b).status_code == 404
    assert client.post(f"/api/incidents/{incident_id}/acknowledge", headers=b).status_code == 404
    assert client.get("/api/metrics", headers=b).json()["active_alerts"] == 0
    assert client.get("/api/metrics", headers=a).json()["critical"] == 1
    assert client.get(f"/api/incidents/{incident_id}", headers=ADMIN).status_code == 200
    assert client.post("/api/events", headers=b, json=event).status_code == 409
    with api.db() as connection:
        alice_id = connection.execute("SELECT user_id FROM users WHERE username='alice'").fetchone()[0]
        connection.execute("INSERT INTO monitor_targets(target_id,url,name,status,owner_actor) VALUES (?,?,?,?,?)",
                           ("mon-test", "https://example.com", "Test", "unknown", "user:"+alice_id))
    assert len(client.get("/api/monitor/targets", headers=a).json()) == 1
    assert client.get("/api/monitor/targets", headers=b).json() == []
    assert client.delete("/api/monitor/targets/mon-test", headers=b).status_code == 404


def test_shared_sqlite_rate_limit_persists_between_calls(client):
    for _ in range(api.AUTH_LOGIN_LIMIT):
        assert login(client, "missing").status_code == 401
    assert login(client, "missing").status_code == 429

from datetime import datetime, timezone, timedelta
import base64
import ipaddress
import json
import os
import hashlib
import hmac
import secrets
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import ssl
from urllib.parse import urlparse
from collections import defaultdict, deque

from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
import pyotp
from cryptography.fernet import Fernet, InvalidToken
import redis
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl

from .correlation import correlate_event
from .models import SecurityEvent
from .pipeline import process_event
from .threat_intel import enrich_indicator

app = FastAPI(title="Multi-Agent SOC Automation API", version="0.13.2")

_cors_origins = [
    origin.strip()
    for origin in os.getenv("SOC_CORS_ORIGINS", "https://akash870547-hue.github.io").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "X-Actor", "X-Visitor-ID", "X-Visitor-Name"],
)

DB_PATH = os.getenv("SOC_DB_PATH", "soc_automation.db")
API_KEY = os.getenv("SOC_API_KEY")
ROLE_KEYS = {
    "analyst": os.getenv("SOC_ANALYST_KEY"),
    "responder": os.getenv("SOC_RESPONDER_KEY"),
    "admin": os.getenv("SOC_ADMIN_KEY"),
}
RATE_LIMIT = int(os.getenv("SOC_RATE_LIMIT", "60"))
RATE_WINDOW = int(os.getenv("SOC_RATE_WINDOW_SECONDS", "60"))
MONITOR_INTERVAL = int(os.getenv("SOC_MONITOR_INTERVAL_SECONDS", "300"))
PUBLIC_TEST_RATE_LIMIT = int(os.getenv("SOC_PUBLIC_TEST_RATE_LIMIT", "10"))
PUBLIC_TEST_RATE_WINDOW = int(os.getenv("SOC_PUBLIC_TEST_RATE_WINDOW_SECONDS", "60"))
PUBLIC_TELEMETRY_RATE_LIMIT = int(os.getenv("SOC_PUBLIC_TELEMETRY_RATE_LIMIT", "120"))
PUBLIC_TELEMETRY_RATE_WINDOW = int(os.getenv("SOC_PUBLIC_TELEMETRY_RATE_WINDOW_SECONDS", "60"))
PUBLIC_MITRE_RATE_LIMIT = int(os.getenv("SOC_PUBLIC_MITRE_RATE_LIMIT", "6"))
PUBLIC_MITRE_RATE_WINDOW = int(os.getenv("SOC_PUBLIC_MITRE_RATE_WINDOW_SECONDS", "60"))
MITRE_ENTERPRISE_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-19.2.json"
MITRE_ENTERPRISE_URL = "https://attack.mitre.org/techniques/"
MITRE_CACHE_TTL = int(os.getenv("SOC_MITRE_CACHE_TTL_SECONDS", "86400"))
_mitre_cache = {"expires": 0.0, "payload": None}
_request_log: dict[str, deque[float]] = defaultdict(deque)


class MonitorTarget(BaseModel):
    url: HttpUrl
    name: str | None = None


class ApiKeyCreate(BaseModel):
    role: str
    name: str


class UserGenerate(BaseModel):
    role: str
    username: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str
    otp: str | None = None


class MFARequest(BaseModel):
    password: str
    otp: str | None = None


class UserRegister(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class PasswordResetRequest(BaseModel):
    username: str
    reset_token: str
    new_password: str


class PublicTelemetry(BaseModel):
    visitor_id: str
    visitor_name: str
    action: str
    page: str | None = None
    detail: dict | None = None


def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()

PASSWORD_ITERATIONS = 310000
SESSION_TTL_SECONDS = max(60, int(os.getenv("SOC_SESSION_TTL_SECONDS", "28800")))
ALLOW_LOCAL_AUTH = os.getenv("SOC_ALLOW_LOCAL_AUTH", "false" if os.getenv("RENDER", "").lower() == "true" else "true").lower() in {"1", "true", "yes"}
AUTH_LOGIN_LIMIT = 10
AUTH_RESET_LIMIT = 5
AUTH_RATE_WINDOW = 300
ALLOWED_USER_ROLES = {"admin", "analyst", "responder"}
REQUIRE_REGISTRATION_APPROVAL = os.getenv("SOC_REQUIRE_REGISTRATION_APPROVAL", "true").lower() in {"1", "true", "yes"}
COOKIE_NAME = "__Host-soc_session"
DASHBOARD_DIR = Path(__file__).resolve().parents[1] / "dashboard"
REDIS_URL = os.getenv("SOC_AUTH_REDIS_URL", "")
RESERVED_USER_ROLES = {"super_admin"}


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 256:
        raise HTTPException(status_code=400, detail="Password must be between 12 and 256 characters")
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS, dklen=32)
    return "pbkdf2_sha256$" + str(PASSWORD_ITERATIONS) + "$" +         base64.urlsafe_b64encode(salt).decode().rstrip("=") + "$" +         base64.urlsafe_b64encode(derived).decode().rstrip("=")


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_b64 + "=" * (-len(salt_b64) % 4))
        expected = base64.urlsafe_b64decode(digest_b64 + "=" * (-len(digest_b64) % 4))
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations), dklen=len(expected))
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


def ensure_bootstrap_admin(connection: sqlite3.Connection) -> None:
    username = os.getenv("SOC_BOOTSTRAP_ADMIN_USERNAME", "").strip()
    password_hash = os.getenv("SOC_BOOTSTRAP_ADMIN_PASSWORD_HASH", "").strip()
    if not username or not password_hash:
        return
    row = connection.execute("SELECT user_id FROM users WHERE username=?", (username,)).fetchone()
    if row:
        # Bootstrap only creates an account; never reset an existing account on restart.
        return
    connection.execute(
        "INSERT INTO users(user_id,username,role,password_hash,created_at) VALUES (?,?,?,?,?)",
        ("usr_" + secrets.token_hex(8), username, "admin", password_hash, iso_now()),
    )


def init_db():
    with db() as connection:
        connection.execute("""CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at TEXT NOT NULL)""")
        connection.execute("""CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at TEXT NOT NULL)""")
        for table in ("events", "incidents"):
            if "owner_actor" not in {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN owner_actor TEXT")
            connection.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_owner ON {table}(owner_actor)")
        connection.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
            resource_id TEXT, actor TEXT NOT NULL, created_at TEXT NOT NULL)""")
        connection.execute("""CREATE TABLE IF NOT EXISTS api_keys (
            key_id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
            key_hash TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)""")
        connection.execute("""CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL, password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL, revoked_at TEXT)""")
        user_columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
        for column, definition in {"approved": "INTEGER NOT NULL DEFAULT 1", "mfa_secret": "TEXT", "mfa_pending": "TEXT", "mfa_last_step": "INTEGER NOT NULL DEFAULT -1"}.items():
            if column not in user_columns:
                connection.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
        connection.execute("CREATE TABLE IF NOT EXISTS auth_attempts (bucket TEXT NOT NULL, attempted_at REAL NOT NULL)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_auth_attempts ON auth_attempts(bucket, attempted_at)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_auth_attempts_time ON auth_attempts(attempted_at)")
        connection.execute("""CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT)""")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id, created_at DESC)")
        connection.execute("""CREATE TABLE IF NOT EXISTS monitor_targets (
            target_id TEXT PRIMARY KEY, url TEXT NOT NULL UNIQUE, name TEXT,
            status TEXT NOT NULL, status_code INTEGER, response_ms REAL,
            last_checked TEXT, last_error TEXT,
            security_headers TEXT, tls_info TEXT, redirect_chain TEXT,
            content_hash TEXT, content_checked INTEGER DEFAULT 1,
            findings TEXT)""")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(monitor_targets)").fetchall()}
        migrations = {
            "security_headers": "TEXT",
            "tls_info": "TEXT",
            "redirect_chain": "TEXT",
            "content_hash": "TEXT",
            "content_checked": "INTEGER DEFAULT 1",
            "findings": "TEXT",
            "owner_actor": "TEXT",
            "dns_info": "TEXT",
            "response_metadata": "TEXT",
            "page_metadata": "TEXT",
        }
        for column, definition in migrations.items():
            if column not in columns:
                connection.execute(f"ALTER TABLE monitor_targets ADD COLUMN {column} {definition}")
        connection.execute("""CREATE TABLE IF NOT EXISTS monitor_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id TEXT NOT NULL,
            checked_at TEXT NOT NULL,
            status TEXT NOT NULL,
            status_code INTEGER,
            response_ms REAL,
            findings TEXT NOT NULL)""")
        connection.execute("""CREATE TABLE IF NOT EXISTS public_visitors (
            visitor_id TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            referrer TEXT,
            visitor_name TEXT,
            current_page TEXT,
            last_action TEXT,
            total_events INTEGER NOT NULL DEFAULT 0,
            total_tests INTEGER NOT NULL DEFAULT 0)""")
        connection.execute("""CREATE TABLE IF NOT EXISTS public_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            visitor_id TEXT NOT NULL,
            action TEXT NOT NULL,
            page TEXT,
            detail TEXT,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT NOT NULL)""")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_public_activity_created ON public_activity(created_at DESC)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_public_activity_visitor ON public_activity(visitor_id, created_at DESC)")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(public_visitors)").fetchall()}
        if "visitor_name" not in columns:
            connection.execute("ALTER TABLE public_visitors ADD COLUMN visitor_name TEXT")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_public_visitors_last_seen ON public_visitors(last_seen DESC)")
        ensure_bootstrap_admin(connection)


init_db()


def save_event(event: SecurityEvent, owner: str | None = None):
    try:
        with db() as connection:
            connection.execute(
                "INSERT INTO events(event_id,payload,created_at,owner_actor) VALUES (?,?,?,?)",
                (event.event_id, json.dumps(event.model_dump(mode="json")), iso_now(), owner),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Event identifier already exists")


def save_incident(incident: dict, owner: str | None = None, update: bool = False):
    with db() as connection:
        if update:
            connection.execute("UPDATE incidents SET payload=?,updated_at=? WHERE incident_id=?",
                               (json.dumps(incident), iso_now(), incident["incident_id"]))
        else:
            try:
                connection.execute("INSERT INTO incidents(incident_id,payload,updated_at,owner_actor) VALUES (?,?,?,?)",
                                   (incident["incident_id"], json.dumps(incident), iso_now(), owner))
            except sqlite3.IntegrityError:
                raise HTTPException(status_code=409, detail="Incident identifier already exists")


def audit(action: str, resource_id: str | None, actor: str):
    with db() as connection:
        connection.execute(
            "INSERT INTO audit_logs(action, resource_id, actor, created_at) VALUES (?, ?, ?, ?)",
            (action, resource_id, actor, iso_now()),
        )


def owner_scope(token: str | None, actor: str, role: str) -> str:
    # Stable, disjoint namespaces prevent account/API-key name collisions.
    if token and token.startswith("soc_session_"):
        with db() as connection:
            row = connection.execute("SELECT user_id FROM users WHERE username=?", (actor,)).fetchone()
        if row:
            return "user:" + row["user_id"]
    if token:
        with db() as connection:
            row = connection.execute("SELECT key_id FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",
                                     (hash_api_key(token),)).fetchone()
        if row:
            return "key:" + row["key_id"]
        return "integration:" + role
    return "local"


def scoped_payloads(table: str, sort: str, owner: str | None = None) -> list[dict]:
    with db() as connection:
        if owner is None:
            rows = connection.execute(f"SELECT payload FROM {table} ORDER BY {sort} ASC").fetchall()
        else:
            rows = connection.execute(f"SELECT payload FROM {table} WHERE owner_actor=? ORDER BY {sort} ASC",
                                      (owner,)).fetchall()
    return [json.loads(row["payload"]) for row in rows]


def load_incidents(owner: str | None = None) -> list[dict]:
    return scoped_payloads("incidents", "updated_at", owner)


def load_events(owner: str | None = None) -> list[dict]:
    return scoped_payloads("events", "created_at", owner)


def find_event(event_id: str) -> dict | None:
    with db() as connection:
        row = connection.execute("SELECT payload FROM events WHERE event_id=?", (event_id,)).fetchone()
    return json.loads(row["payload"]) if row else None


def get_incident_or_404(incident_id: str, owner: str | None = None) -> dict:
    with db() as connection:
        if owner is None:
            row = connection.execute("SELECT payload FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        else:
            row = connection.execute("SELECT payload FROM incidents WHERE incident_id=? AND owner_actor=?",
                                     (incident_id, owner)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    return json.loads(row["payload"])


def rate_limit(client_key: str, limit: int | None = None, window: int | None = None):
    now = time.time()
    effective_limit = limit if limit is not None else RATE_LIMIT
    effective_window = window if window is not None else RATE_WINDOW
    bucket = _request_log[client_key]
    while bucket and now - bucket[0] > effective_window:
        bucket.popleft()
    if len(bucket) >= effective_limit:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    bucket.append(now)


def auth_rate_limit(bucket: str, limit: int, window: int):
    """Shared Redis limiter when configured; transactional SQLite otherwise."""
    now = time.time()
    if REDIS_URL:
        try:
            client = redis.Redis.from_url(REDIS_URL, socket_timeout=2, socket_connect_timeout=2)
            key = "soc:auth:" + hashlib.sha256(bucket.encode()).hexdigest()
            allowed = client.eval(
                """redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',ARGV[1])
                if redis.call('ZCARD',KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
                redis.call('ZADD',KEYS[1],ARGV[3],ARGV[4])
                redis.call('EXPIRE',KEYS[1],ARGV[5])
                return 1""", 1, key, now-window, limit, now, secrets.token_hex(16), window
            )
        except redis.RedisError:
            raise HTTPException(status_code=503, detail="Authentication temporarily unavailable")
        if not allowed:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        return
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM auth_attempts WHERE attempted_at < ?", (now-600,))
        count = connection.execute("SELECT COUNT(*) FROM auth_attempts WHERE bucket=? AND attempted_at>?",
                                   (bucket, now-window)).fetchone()[0]
        if count >= limit:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        connection.execute("INSERT INTO auth_attempts VALUES (?,?)", (bucket, now))


def mfa_cipher():
    try:
        return Fernet(os.environ["SOC_MFA_ENCRYPTION_KEY"].encode())
    except (KeyError, ValueError):
        raise HTTPException(status_code=503, detail="MFA encryption is not configured")


def consume_totp(connection, user, otp):
    if not otp or len(otp) != 6 or not otp.isascii() or not otp.isdigit():
        raise HTTPException(status_code=401, detail="Valid authenticator code required")
    try:
        secret = mfa_cipher().decrypt(user["mfa_secret"].encode()).decode()
    except InvalidToken:
        raise HTTPException(status_code=503, detail="MFA temporarily unavailable")
    totp = pyotp.TOTP(secret)
    step = int(time.time()) // 30
    if step <= user["mfa_last_step"] or not hmac.compare_digest(totp.at(step*30), otp):
        raise HTTPException(status_code=401, detail="Invalid or previously used authenticator code")
    connection.execute("UPDATE users SET mfa_last_step=? WHERE user_id=?", (step, user["user_id"]))


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def session_expiry(created_at: str) -> datetime:
    created = datetime.fromisoformat(created_at)
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return created + timedelta(seconds=SESSION_TTL_SECONDS)


def authenticate(x_api_key: str | None) -> tuple[str, str]:
    if not x_api_key and ALLOW_LOCAL_AUTH and not (API_KEY or any(ROLE_KEYS.values())):
        return "local", "admin"
    if x_api_key:
        if API_KEY and hmac.compare_digest(x_api_key.encode(), API_KEY.encode()):
            return "api-client", "admin"
        for role, key in ROLE_KEYS.items():
            if key and hmac.compare_digest(x_api_key.encode(), key.encode()):
                return role, role
        digest = hash_api_key(x_api_key)
        with db() as connection:
            row = connection.execute(
                "SELECT key_id, role, name, created_at FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",
                (digest,),
            ).fetchone()
            if row:
                if row["key_id"].startswith("sess_"):
                    if not row["name"].startswith("session:"):
                        raise HTTPException(status_code=401, detail="Invalid session")
                    actor = row["name"].removeprefix("session:")
                    user = connection.execute(
                        "SELECT role, revoked_at, approved FROM users WHERE username=?", (actor,)
                    ).fetchone()
                    try:
                        expired = session_expiry(row["created_at"]) <= datetime.now(timezone.utc)
                    except (ValueError, TypeError, OverflowError):
                        expired = True
                    if user and user["approved"] and not user["revoked_at"] and not expired:
                        return actor, user["role"]
                else:
                    return row["name"] or row["key_id"], row["role"]
    raise HTTPException(status_code=401, detail="Invalid or missing API key")


def require_role(x_api_key: str | None, allowed_roles: set[str]) -> tuple[str, str]:
    actor, role = authenticate(x_api_key)
    if role not in allowed_roles:
        raise HTTPException(status_code=403, detail="Insufficient role permissions")
    return actor, role


PUBLIC_ACTIONS = {
    "page_view",
    "heartbeat",
    "visibility_change",
    "attack_selected",
    "attack_test",
    "web_test_started",
    "web_test_completed",
    "web_test_failed",
    "mitre_library_opened",
    "mitre_search",
    "mitre_technique_opened",
    "demo_started",
    "demo_step",
    "demo_completed",
    "demo_report_generated",
}

def _public_client_host(request: Request) -> str:
    return request.client.host if request.client else "unknown"

def _clean_public_detail(detail: dict | None) -> dict:
    if not detail:
        return {}
    cleaned = {}
    for key, value in list(detail.items())[:20]:
        key = str(key)[:80]
        if isinstance(value, (str, int, float, bool)) or value is None:
            cleaned[key] = value
        elif isinstance(value, (list, tuple)):
            cleaned[key] = [str(item)[:200] for item in value[:20]]
        else:
            cleaned[key] = str(value)[:500]
    return cleaned

def _public_name(value: str | None) -> str:
    name = " ".join(str(value or "").strip().split())
    if len(name) < 2 or len(name) > 80:
        raise HTTPException(status_code=400, detail="A valid participant name is required")
    return name

def record_public_activity(
    visitor_id: str,
    visitor_name: str,
    action: str,
    request: Request,
    page: str | None = None,
    detail: dict | None = None,
) -> None:
    visitor_id = str(visitor_id or "").strip()
    action = str(action or "").strip().lower()
    name = _public_name(visitor_name)
    if not visitor_id or len(visitor_id) > 80 or action not in PUBLIC_ACTIONS:
        raise HTTPException(status_code=400, detail="Invalid public telemetry payload")
    client_host = _public_client_host(request)
    now = iso_now()
    page_value = str(page or "/")[:240]
    detail_value = _clean_public_detail(detail)
    detail_json = json.dumps(detail_value, separators=(",", ":"), ensure_ascii=True)[:5000]
    user_agent = request.headers.get("user-agent", "")[:300]
    referrer = request.headers.get("referer", "")[:500]
    is_test = action in {"attack_test", "web_test_started", "web_test_completed", "web_test_failed", "demo_report_generated"}
    with db() as connection:
        connection.execute(
            """INSERT INTO public_visitors
               (visitor_id,first_seen,last_seen,ip_address,user_agent,referrer,visitor_name,current_page,last_action,total_events,total_tests)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(visitor_id) DO UPDATE SET
                 last_seen=excluded.last_seen,
                 ip_address=excluded.ip_address,
                 user_agent=excluded.user_agent,
                 referrer=excluded.referrer,
                 visitor_name=excluded.visitor_name,
                 current_page=excluded.current_page,
                 last_action=excluded.last_action,
                 total_events=public_visitors.total_events + 1,
                 total_tests=public_visitors.total_tests + excluded.total_tests""",
            (visitor_id, now, now, client_host, user_agent, referrer, name, page_value, action, 1, 1 if is_test else 0),
        )
        connection.execute(
            """INSERT INTO public_activity
               (visitor_id,action,page,detail,ip_address,user_agent,created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (visitor_id, action, page_value, detail_json, client_host, user_agent, now),
        )

def load_mitre_techniques() -> dict:
    now = time.time()
    cached = _mitre_cache.get("payload")
    if cached and _mitre_cache.get("expires", 0) > now:
        return cached
    request = urllib.request.Request(
        MITRE_ENTERPRISE_STIX_URL,
        headers={"User-Agent": "Multi-Agent-SOC-MITRE-Catalog/1.0"},
    )
    with urllib.request.urlopen(request, timeout=45) as response:
        # The official ATT&CK Enterprise STIX bundle is larger than 8 MB.
        # Read the complete response so the JSON bundle can be parsed safely.
        raw = response.read()
    bundle = json.loads(raw.decode("utf-8"))
    techniques = []
    for item in bundle.get("objects", []):
        if item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        external_id = None
        for ref in item.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                external_id = ref.get("external_id")
                break
        if not external_id:
            continue
        attack_path = external_id.replace(".", "/")
        techniques.append({
            "id": external_id,
            "name": item.get("name", ""),
            "description": str(item.get("description", "")).strip(),
            "type": "sub-technique" if "." in external_id else "technique",
            "parent_id": external_id.split(".", 1)[0] if "." in external_id else None,
            "tactics": [str(p.get("phase_name", "")).replace("-", " ").title() for p in item.get("kill_chain_phases", []) if p.get("phase_name")],
            "platforms": item.get("x_mitre_platforms", []) or [],
            "url": f"https://attack.mitre.org/techniques/{attack_path}/",
        })
    techniques.sort(key=lambda row: row["id"])
    payload = {
        "version": "19.2",
        "released": "2026-08-05",
        "source": MITRE_ENTERPRISE_URL,
        "source_data": MITRE_ENTERPRISE_STIX_URL,
        "count": len(techniques),
        "techniques": techniques,
    }
    _mitre_cache["payload"] = payload
    _mitre_cache["expires"] = now + MITRE_CACHE_TTL
    return payload

def safe_public_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise HTTPException(status_code=400, detail="Only HTTPS monitoring targets are allowed")
    hostname = parsed.hostname
    if not hostname:
        raise HTTPException(status_code=400, detail="Invalid monitoring target")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)}
    except socket.gaierror as exc:
        raise HTTPException(status_code=400, detail=f"DNS resolution failed: {exc}")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise HTTPException(status_code=400, detail="Private or local network targets are not allowed")


REQUIRED_SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


class RedirectTracker(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append({"from": req.full_url, "to": newurl, "status_code": code})
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    def http_error_301(self, req, fp, code, msg, headers):
        return self.redirect_request(req, fp, code, msg, headers, headers.get("Location"))

    def http_error_302(self, req, fp, code, msg, headers):
        return self.redirect_request(req, fp, code, msg, headers, headers.get("Location"))

    def http_error_303(self, req, fp, code, msg, headers):
        return self.redirect_request(req, fp, code, msg, headers, headers.get("Location"))

    def http_error_307(self, req, fp, code, msg, headers):
        return self.redirect_request(req, fp, code, msg, headers, headers.get("Location"))

    def http_error_308(self, req, fp, code, msg, headers):
        return self.redirect_request(req, fp, code, msg, headers, headers.get("Location"))


def get_tls_info(hostname: str) -> dict:
    context = ssl.create_default_context()
    started = time.perf_counter()
    with socket.create_connection((hostname, 443), timeout=10) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
            cert = tls_socket.getpeercert()
            cipher = tls_socket.cipher()
            version = tls_socket.version()
            peer = tls_socket.getpeername()

    def _name(parts):
        result = {}
        for group in parts or ():
            for key, value in group:
                result[str(key)] = value
        return result

    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    expiry = None
    issued = None
    days = None
    try:
        if not_after:
            expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            expiry = expiry_dt.isoformat()
            days = max(0, (expiry_dt - datetime.now(timezone.utc)).days)
        if not_before:
            issued_dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            issued = issued_dt.isoformat()
    except ValueError:
        pass

    return {
        "valid": True,
        "hostname": hostname,
        "peer_address": peer[0] if peer else None,
        "expires_at": expiry,
        "issued_at": issued,
        "days_to_expiry": days,
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
        "subject": _name(cert.get("subject")),
        "issuer": _name(cert.get("issuer")),
        "serial_number": cert.get("serialNumber"),
        "subject_alt_names": [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"],
        "check_ms": round((time.perf_counter() - started) * 1000, 2),
    }

def resolve_dns(hostname: str) -> dict:
    started = time.perf_counter()
    records = {"A": [], "AAAA": [], "CNAME": []}
    try:
        for family, label in ((socket.AF_INET, "A"), (socket.AF_INET6, "AAAA")):
            try:
                entries = socket.getaddrinfo(hostname, None, family, socket.SOCK_STREAM)
                for entry in entries:
                    address = entry[4][0]
                    if address not in records[label]:
                        records[label].append(address)
            except socket.gaierror:
                pass
        try:
            cname = socket.getfqdn(hostname)
            if cname and cname.lower() != hostname.lower():
                records["CNAME"] = [cname]
        except Exception:
            pass
        records["resolved"] = bool(records["A"] or records["AAAA"] or records["CNAME"])
    except Exception as exc:
        records["resolved"] = False
        records["error"] = str(exc)
    records["check_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return records


def extract_page_metadata(raw_body: bytes, response_url: str) -> dict:
    metadata = {"title": None, "description": None, "canonical": None, "language": None, "generator": None}
    try:
        html = raw_body[:1024 * 1024].decode("utf-8", errors="replace")
        import re
        title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        description = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)["\']', html, re.I)
        canonical = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', html, re.I)
        language = re.search(r"<html[^>]+lang=[\"']([^\"']+)[\"']", html, re.I)
        generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']*)["\']', html, re.I)
        if title: metadata["title"] = " ".join(title.group(1).split())[:300]
        if description: metadata["description"] = " ".join(description.group(1).split())[:500]
        if canonical: metadata["canonical"] = canonical.group(1).strip()[:500]
        if language: metadata["language"] = language.group(1).strip()[:40]
        if generator: metadata["generator"] = generator.group(1).strip()[:200]
    except Exception:
        pass
    return metadata


def sanitize_response_headers(headers: dict) -> dict:
    blocked = {"set-cookie", "authorization", "proxy-authorization", "www-authenticate"}
    return {key: ("[redacted]" if key in blocked else value) for key, value in headers.items()}


def monitor_posture(findings: list[str], status: str, tls_info: dict) -> dict:
    score = 100
    score -= min(45, len(findings) * 8)
    if status == "degraded":
        score -= 15
    elif status == "down":
        score -= 45
    if not tls_info.get("valid"):
        score -= 25
    elif tls_info.get("days_to_expiry") is not None and tls_info["days_to_expiry"] <= 30:
        score -= 15
    score = max(0, min(100, score))
    risk = "low" if score >= 85 else "moderate" if score >= 65 else "high" if score >= 40 else "critical"
    return {"score": score, "risk": risk, "finding_count": len(findings)}


def check_target(target_id: str, url: str, name: str | None = None, actor: str = "monitor"):
    safe_public_url(url)
    started = time.perf_counter()
    status = "up"
    status_code = None
    error = None
    final_url = url
    redirect_tracker = RedirectTracker()
    headers_snapshot = {}
    content_hash = None
    content_length = 0
    content_type = None
    dns_info = {}
    response_metadata = {}
    page_metadata = {}
    tls_info = {"valid": False, "error": "not checked"}
    previous = None
    previous_snapshot = {}

    with db() as connection:
        row = connection.execute("SELECT * FROM monitor_targets WHERE target_id = ?", (target_id,)).fetchone()
        if row:
            previous = row["status"]
            for key in ("security_headers", "tls_info", "redirect_chain", "content_hash", "findings", "dns_info", "response_metadata", "page_metadata"):
                try:
                    previous_snapshot[key] = json.loads(row[key]) if row[key] else None
                except (TypeError, json.JSONDecodeError):
                    previous_snapshot[key] = row[key]

    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Multi-Agent-SOC-Monitor/0.6"})
        opener = urllib.request.build_opener(redirect_tracker)
        with opener.open(request, timeout=10) as response:
            status_code = response.status
            final_url = response.geturl()
            raw_body = response.read(1024 * 1024)
            content_length = len(raw_body)
            content_hash = hashlib.sha256(raw_body).hexdigest()
            headers_snapshot = sanitize_response_headers({str(k).lower(): str(v) for k, v in response.headers.items()})
            content_type = headers_snapshot.get("content-type")
            page_metadata = extract_page_metadata(raw_body, final_url)
            response_metadata = {
                "server": headers_snapshot.get("server"),
                "powered_by": headers_snapshot.get("x-powered-by"),
                "content_type": content_type,
                "content_length_bytes": content_length,
                "etag": headers_snapshot.get("etag"),
                "last_modified": headers_snapshot.get("last-modified"),
                "cache_control": headers_snapshot.get("cache-control"),
                "date": headers_snapshot.get("date"),
            }
            if status_code >= 500:
                status = "down"
            elif status_code >= 400:
                status = "degraded"
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        final_url = exc.geturl() or url
        headers_snapshot = sanitize_response_headers({str(k).lower(): str(v) for k, v in exc.headers.items()})
        content_type = headers_snapshot.get("content-type")
        page_metadata = {}
        response_metadata = {
            "server": headers_snapshot.get("server"),
            "powered_by": headers_snapshot.get("x-powered-by"),
            "content_type": content_type,
            "content_length_bytes": 0,
            "etag": headers_snapshot.get("etag"),
            "last_modified": headers_snapshot.get("last-modified"),
            "cache_control": headers_snapshot.get("cache-control"),
            "date": headers_snapshot.get("date"),
        }
        error = str(exc)
        status = "degraded" if exc.code < 500 else "down"
    except Exception as exc:
        status = "down"
        error = str(exc)
        page_metadata = {}

    hostname = urlparse(url).hostname
    dns_info = resolve_dns(hostname) if hostname else {"resolved": False, "error": "missing hostname"}
    try:
        tls_info = get_tls_info(hostname) if hostname else {"valid": False, "error": "missing hostname"}
    except Exception as exc:
        tls_info = {"valid": False, "error": str(exc)}

    response_ms = round((time.perf_counter() - started) * 1000, 2)
    headers_snapshot = sanitize_response_headers(headers_snapshot)
    redirect_chain = redirect_tracker.chain
    missing_headers = [label for header, label in REQUIRED_SECURITY_HEADERS.items() if header not in headers_snapshot]
    weak_security_headers = []
    if headers_snapshot.get("x-frame-options", "").upper() == "ALLOWALL":
        weak_security_headers.append("X-Frame-Options allows framing")
    if "strict-transport-security" in headers_snapshot and "max-age=" not in headers_snapshot["strict-transport-security"].lower():
        weak_security_headers.append("HSTS has no max-age directive")
    redirect_findings = []
    if any((item.get("to") or "").lower().startswith("http://") for item in redirect_chain):
        redirect_findings.append("Redirect chain contains an HTTP URL")
    if final_url.lower().startswith("http://"):
        redirect_findings.append("Final destination is HTTP")
    tls_findings = []
    if not tls_info.get("valid"):
        tls_findings.append("TLS certificate validation failed")
    elif tls_info.get("days_to_expiry") is not None:
        if tls_info["days_to_expiry"] <= 30:
            tls_findings.append(f"TLS certificate expires in {tls_info['days_to_expiry']} day(s)")
    findings = []
    findings.extend(f"Missing security header: {item}" for item in missing_headers)
    findings.extend(weak_security_headers)
    findings.extend(redirect_findings)
    findings.extend(tls_findings)
    if error:
        findings.append(f"Availability error: {error}")

    previous_headers = previous_snapshot.get("security_headers") or {}
    previous_tls = previous_snapshot.get("tls_info") or {}
    previous_hash = previous_snapshot.get("content_hash")
    alerts = []

    if previous and previous != status and status in {"down", "degraded"}:
        alerts.append(("availability", f"Website monitor: {name or url} changed from {previous} to {status}. HTTP={status_code}."))
    if previous_headers:
        newly_missing = [label for header, label in REQUIRED_SECURITY_HEADERS.items()
                         if header in previous_headers and header not in headers_snapshot]
        for label in newly_missing:
            alerts.append(("security_header", f"Website monitor: security header {label} was removed from {name or url}."))
    if previous_tls.get("days_to_expiry") is not None and tls_info.get("days_to_expiry") is not None:
        before = previous_tls["days_to_expiry"]
        after = tls_info["days_to_expiry"]
        if before > 30 >= after:
            alerts.append(("tls", f"Website monitor: TLS certificate for {name or url} expires in {after} day(s)."))
    if previous_hash and content_hash and previous_hash != content_hash:
        alerts.append(("content", f"Website monitor: monitored content changed for {name or url}. SHA-256={content_hash}."))
    previous_findings = previous_snapshot.get("findings") or []
    if redirect_findings and redirect_findings != previous_findings:
        alerts.append(("redirect", f"Website monitor: redirect security finding changed for {name or url}."))

    with db() as connection:
        connection.execute(
            """UPDATE monitor_targets SET status=?, status_code=?, response_ms=?,
               last_checked=?, last_error=?, security_headers=?, tls_info=?,
               redirect_chain=?, content_hash=?, findings=?, dns_info=?, response_metadata=?, page_metadata=? WHERE target_id=?""",
            (status, status_code, response_ms, iso_now(), error,
             json.dumps(headers_snapshot), json.dumps(tls_info),
             json.dumps(redirect_chain), content_hash, json.dumps(findings),
             json.dumps(dns_info), json.dumps(response_metadata), json.dumps(page_metadata), target_id),
        )
        connection.execute(
            """INSERT INTO monitor_checks
               (target_id,checked_at,status,status_code,response_ms,findings)
               VALUES (?,?,?,?,?,?)""",
            (target_id, iso_now(), status, status_code, response_ms, json.dumps(findings)),
        )

    with db() as connection:
        owner_row = connection.execute("SELECT owner_actor FROM monitor_targets WHERE target_id=?", (target_id,)).fetchone()
    owner = owner_row["owner_actor"] if owner_row else None
    for alert_type, message in alerts[:5]:
        event = SecurityEvent(
            event_id=f"WEB-{alert_type.upper()}-{int(time.time()*1000)}",
            source="website-monitor",
            event_type="web_security_monitor",
            source_ip="0.0.0.0",
            destination_ip="0.0.0.0",
            message=message,
        )
        save_event(event, owner)
        result = process_event(event)
        if result:
            result["event_timestamp"] = event.timestamp.isoformat()
            result["findings"].append(f"Website monitoring detected {alert_type} anomaly for {url}.")
            result["findings"].extend(findings[:6])
            save_incident(result, owner)
        audit(f"website_{alert_type}_change", target_id, actor)

    return {
        "target_id": target_id,
        "host": hostname,
        "url": url,
        "name": name,
        "status": status,
        "status_code": status_code,
        "response_ms": response_ms,
        "last_checked": iso_now(),
        "last_error": error,
        "final_url": final_url,
        "security_headers": headers_snapshot,
        "missing_security_headers": missing_headers,
        "tls": tls_info,
        "redirect_chain": redirect_chain,
        "content_hash": content_hash,
        "content_length_bytes": content_length,
        "response_metadata": response_metadata,
        "page_metadata": page_metadata,
        "dns": dns_info,
        "findings": findings,
        "posture": monitor_posture(findings, status, tls_info),
        "alerts_generated": [item[0] for item in alerts[:5]],
    }


_monitor_stop = threading.Event()


def monitor_background_loop():
    interval = max(60, MONITOR_INTERVAL)
    while not _monitor_stop.is_set():
        try:
            with db() as connection:
                rows = connection.execute("SELECT target_id,url,name FROM monitor_targets").fetchall()
            for row in rows:
                try:
                    check_target(row["target_id"], row["url"], row["name"], actor="monitor")
                except Exception:
                    pass
        except Exception:
            pass
        _monitor_stop.wait(interval)


if os.getenv("SOC_ENABLE_MONITOR_LOOP", "true").lower() in {"1", "true", "yes"}:
    threading.Thread(target=monitor_background_loop, name="soc-monitor", daemon=True).start()


@app.get("/health")
def health():
    return {"status": "ok", "service": "multi-agent-soc", "storage": "sqlite", "version": "0.13.2"}


@app.get("/ready")
def ready():
    try:
        with db() as connection:
            connection.execute("SELECT 1").fetchone()
        return {"status": "ready", "storage": "sqlite"}
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail=f"Storage unavailable: {exc}")


@app.post("/api/auth/register")
def register_user(payload: UserRegister, http_request: Request):
    auth_rate_limit(f"register:{_public_client_host(http_request)}", 5, 600)
    username = payload.username.strip().lower()
    role = payload.role.lower().strip()
    if role != "analyst":
        raise HTTPException(status_code=403, detail="Public registration is limited to Analyst accounts")
    if not username or len(username) > 40 or not username.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(status_code=400, detail="Username may contain only letters, numbers, underscores, or hyphens")
    if len(payload.password) < 12:
        raise HTTPException(status_code=400, detail="Password must be at least 12 characters")
    password_hash = hash_password(payload.password)
    user_id = "usr_" + secrets.token_hex(8)
    try:
        with db() as connection:
            connection.execute(
                "INSERT INTO users(user_id,username,role,password_hash,created_at,approved) VALUES (?,?,?,?,?,?)",
                (user_id, username, role, password_hash, iso_now(), int(not REQUIRE_REGISTRATION_APPROVAL)),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    audit("self_register", user_id, "public")
    return {"registered": True, "user_id": user_id, "username": username, "role": role, "pending_approval": REQUIRE_REGISTRATION_APPROVAL}

@app.post("/api/auth/login")
def login(request: LoginRequest, http_request: Request):
    auth_rate_limit(f"login:{_public_client_host(http_request)}", AUTH_LOGIN_LIMIT, AUTH_RATE_WINDOW)
    username = request.username.strip()
    if not username or len(username) > 40 or not request.password or len(request.password) > 256:
        raise HTTPException(status_code=400, detail="Username and password are required")
    with db() as connection:
        row = connection.execute(
            "SELECT user_id, username, role, password_hash, approved, mfa_secret FROM users WHERE username=? AND revoked_at IS NULL",
            (username,),
        ).fetchone()
    if not row or not verify_password(request.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if not row["approved"]:
        raise HTTPException(status_code=403, detail="Account approval pending")
    raw_session = "soc_session_" + secrets.token_urlsafe(36)
    key_id = "sess_" + secrets.token_hex(8)
    created_at = iso_now()
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute("SELECT * FROM users WHERE user_id=?", (row["user_id"],)).fetchone()
        if not current or current["password_hash"] != row["password_hash"] or current["revoked_at"] or not current["approved"]:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if current["mfa_secret"]:
            consume_totp(connection, current, request.otp)
        inserted = connection.execute(
            """INSERT INTO api_keys(key_id,name,role,key_hash,created_at)
               SELECT ?, 'session:' || username, role, ?, ? FROM users
               WHERE user_id=? AND password_hash=? AND revoked_at IS NULL AND approved=1 AND role=?""",
            (key_id, hash_api_key(raw_session), created_at, row["user_id"], row["password_hash"], row["role"]),
        )
        if inserted.rowcount != 1:
            raise HTTPException(status_code=401, detail="Invalid username or password")
    audit("login", key_id, row["username"])
    return {"session_token": raw_session, "username": row["username"], "role": row["role"],
            "expires": session_expiry(created_at).isoformat()}


@app.post("/api/auth/logout")
def logout(x_api_key: str | None = Header(default=None)):
    if not x_api_key or not x_api_key.startswith("soc_session_"):
        raise HTTPException(status_code=401, detail="Session token required")
    with db() as connection:
        row = connection.execute(
            "SELECT key_id, name FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",
            (hash_api_key(x_api_key),),
        ).fetchone()
        if not row or not row["key_id"].startswith("sess_"):
            raise HTTPException(status_code=401, detail="Invalid session")
        connection.execute("UPDATE api_keys SET revoked_at=? WHERE key_id=?", (iso_now(), row["key_id"]))
    audit("logout", row["key_id"], row["name"].removeprefix("session:"))
    return {"logged_out": True}


def browser_origin(request: Request) -> str:
    return os.getenv("SOC_BROWSER_ORIGIN", str(request.base_url).rstrip("/"))


def check_browser_origin(request: Request):
    if request.headers.get("origin") != browser_origin(request):
        raise HTTPException(status_code=403, detail="Invalid request origin")


@app.middleware("http")
async def browser_session(request: Request, call_next):
    # Explicit integration credentials take precedence; cookies are same-origin only.
    if request.url.path.startswith("/api/") and not request.headers.get("x-api-key"):
        token = request.cookies.get(COOKIE_NAME)
        if token:
            if request.method not in {"GET", "HEAD", "OPTIONS"} and request.headers.get("origin") != browser_origin(request):
                return JSONResponse({"detail": "Invalid request origin"}, status_code=403)
            request.scope["headers"] = list(request.scope["headers"]) + [(b"x-api-key", token.encode("ascii", errors="ignore"))]
    response = await call_next(request)
    if request.url.path.startswith("/api/") or request.url.path in {"/auth", "/console"}:
        response.headers["Cache-Control"] = "no-store"
    if request.url.path in {"/auth", "/console"}:
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/auth", include_in_schema=False)
def browser_auth_page():
    return FileResponse(DASHBOARD_DIR / "auth.html", headers={"Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"})


@app.get("/console.css", include_in_schema=False)
def console_styles():
    path = DASHBOARD_DIR / "console.css"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Console styles are generated by the Docker build")
    return FileResponse(path, media_type="text/css")


@app.get("/console", include_in_schema=False)
def browser_console(request: Request):
    try:
        authenticate(request.cookies.get(COOKIE_NAME) or "missing")
    except HTTPException:
        return RedirectResponse("/auth", status_code=303)
    return FileResponse(DASHBOARD_DIR / "admin.html", headers={"Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"})


@app.post("/api/auth/browser-login")
def browser_login(payload: LoginRequest, request: Request, response: Response):
    check_browser_origin(request)
    result = login(payload, request)
    response.set_cookie(COOKIE_NAME, result.pop("session_token"), max_age=SESSION_TTL_SECONDS,
                        secure=True, httponly=True, samesite="strict", path="/")
    return result


@app.post("/api/auth/browser-logout")
def browser_logout(request: Request, response: Response):
    check_browser_origin(request)
    token = request.cookies.get(COOKIE_NAME)
    if token:
        try:
            logout(token)
        except HTTPException as exc:
            if exc.status_code != 401:
                raise
    response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")
    return {"logged_out": True}


def session_account(token):
    if not token or not token.startswith("soc_session_"):
        raise HTTPException(status_code=401, detail="Account session required")
    actor, _ = authenticate(token)
    with db() as connection:
        row = connection.execute("SELECT key_id FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",
                                 (hash_api_key(token),)).fetchone()
        user = connection.execute("SELECT * FROM users WHERE username=?", (actor,)).fetchone()
    if not row or not row["key_id"].startswith("sess_") or not user:
        raise HTTPException(status_code=401, detail="Account session required")
    return user, row["key_id"]


@app.get("/api/auth/sessions")
def list_sessions(x_api_key: str | None = Header(default=None)):
    user, current = session_account(x_api_key)
    with db() as connection:
        rows = connection.execute("SELECT key_id,created_at FROM api_keys WHERE name=? AND revoked_at IS NULL AND key_id LIKE 'sess_%'",
                                  ("session:" + user["username"],)).fetchall()
    return [{"session_id": row["key_id"], "created_at": row["created_at"],
             "expires_at": session_expiry(row["created_at"]).isoformat(), "current": row["key_id"] == current}
            for row in rows if session_expiry(row["created_at"]) > datetime.now(timezone.utc)]


@app.delete("/api/auth/sessions/{session_id}")
def revoke_session(session_id: str, x_api_key: str | None = Header(default=None)):
    user, _ = session_account(x_api_key)
    with db() as connection:
        result = connection.execute("UPDATE api_keys SET revoked_at=? WHERE key_id=? AND name=? AND key_id LIKE 'sess_%' AND revoked_at IS NULL",
                                    (iso_now(), session_id, "session:" + user["username"]))
        if result.rowcount != 1:
            raise HTTPException(status_code=404, detail="Session not found")
    audit("revoke_session", session_id, user["username"])
    return {"revoked": True}


@app.get("/api/auth/mfa")
def mfa_status(x_api_key: str | None = Header(default=None)):
    user, _ = session_account(x_api_key)
    return {"enabled": bool(user["mfa_secret"])}


@app.post("/api/auth/mfa/setup")
def mfa_setup(payload: MFARequest, x_api_key: str | None = Header(default=None)):
    user, _ = session_account(x_api_key)
    auth_rate_limit("mfa:" + user["user_id"], 5, 300)
    if len(payload.password) > 256 or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if user["mfa_secret"]:
        raise HTTPException(status_code=409, detail="MFA is already enabled")
    secret = pyotp.random_base32()
    encrypted = mfa_cipher().encrypt(secret.encode()).decode()
    with db() as connection:
        result = connection.execute("UPDATE users SET mfa_pending=? WHERE user_id=? AND mfa_secret IS NULL AND password_hash=? AND revoked_at IS NULL AND approved=1",
                                    (encrypted, user["user_id"], user["password_hash"]))
        if result.rowcount != 1:
            raise HTTPException(status_code=409, detail="Account changed; sign in again")
    return {"secret": secret, "uri": pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name="0x8Acure")}


@app.post("/api/auth/mfa/confirm")
def mfa_confirm(payload: MFARequest, x_api_key: str | None = Header(default=None)):
    user, _ = session_account(x_api_key)
    auth_rate_limit("mfa:" + user["user_id"], 5, 300)
    if len(payload.password) > 256 or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute("SELECT * FROM users WHERE user_id=?", (user["user_id"],)).fetchone()
        if not current or current["password_hash"] != user["password_hash"] or current["revoked_at"] or not current["approved"] or current["mfa_secret"] or not current["mfa_pending"]:
            raise HTTPException(status_code=409, detail="No valid enrollment pending")
        connection.execute("UPDATE users SET mfa_secret=mfa_pending, mfa_pending=NULL, mfa_last_step=-1 WHERE user_id=?", (user["user_id"],))
        updated = connection.execute("SELECT * FROM users WHERE user_id=?", (user["user_id"],)).fetchone()
        consume_totp(connection, updated, payload.otp)
        connection.execute("UPDATE api_keys SET revoked_at=? WHERE name=? AND key_id LIKE 'sess_%'", (iso_now(), "session:" + user["username"]))
    audit("enable_mfa", user["user_id"], user["username"])
    return {"enabled": True, "reauthenticate": True}


@app.post("/api/auth/users/{user_id}/approve")
def approve_user(user_id: str, x_api_key: str | None = Header(default=None)):
    actor, _ = require_role(x_api_key, {"admin"})
    with db() as connection:
        result = connection.execute("UPDATE users SET approved=1 WHERE user_id=? AND approved=0 AND revoked_at IS NULL", (user_id,))
        if result.rowcount != 1:
            raise HTTPException(status_code=404, detail="Pending account not found")
    audit("approve_user", user_id, actor)
    return {"approved": True}


@app.get("/api/auth/users")
def list_users(x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin"})
    with db() as connection:
        rows = connection.execute(
            "SELECT user_id,username,role,created_at,revoked_at,approved, mfa_secret IS NOT NULL AS mfa_enabled FROM users ORDER BY username"
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/auth/users/{user_id}/reset-token")
def create_password_reset(
    user_id: str,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
):
    actor, _ = require_role(x_api_key, {"admin"})
    raw_token = secrets.token_urlsafe(24)
    token_hash = hash_api_key(raw_token)
    created = datetime.now(timezone.utc)
    expires = created + timedelta(minutes=15)
    with db() as connection:
        row = connection.execute("SELECT user_id,username,revoked_at FROM users WHERE user_id=?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found")
        if row["revoked_at"]:
            raise HTTPException(status_code=400, detail="Cannot reset a revoked user")
        connection.execute("UPDATE password_resets SET used_at=? WHERE user_id=? AND used_at IS NULL", (iso_now(), user_id))
        connection.execute(
            "INSERT INTO password_resets(user_id,token_hash,created_at,expires_at) VALUES (?,?,?,?)",
            (user_id, token_hash, created, expires),
        )
    audit("create_password_reset", user_id, actor)
    return {
        "user_id": user_id,
        "username": row["username"],
        "reset_token": raw_token,
        "expires_at": expires.isoformat(),
        "warning": "This reset token is displayed once and expires in 15 minutes.",
    }


@app.post("/api/auth/users/generate")
def generate_user(
    request: UserGenerate,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
):
    actor, _ = require_role(x_api_key, {"admin"})
    role = request.role.lower().strip()
    if role in RESERVED_USER_ROLES or role not in ALLOWED_USER_ROLES:
        raise HTTPException(
            status_code=400,
            detail="Only admin, responder and analyst credentials can be generated.",
        )
    username = (request.username or "").strip().lower()
    if username:
        if not username.replace("_", "").replace("-", "").isalnum():
            raise HTTPException(status_code=400, detail="Username may contain only letters, numbers, underscores, or hyphens")
        username = username[:40]
    else:
        prefix = role
        username = f"{prefix}_{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(18) + "A1!"
    password_hash = hash_password(password)
    user_id = "usr_" + secrets.token_hex(8)
    try:
        with db() as connection:
            connection.execute(
                "INSERT INTO users(user_id,username,role,password_hash,created_at) VALUES (?,?,?,?,?)",
                (user_id, username, role, password_hash, iso_now()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    audit("create_user", user_id, actor)
    return {
        "user_id": user_id,
        "username": username,
        "role": role,
        "password": password,
        "warning": "Copy the password now. It is not displayed again.",
    }


@app.post("/api/auth/users/{user_id}/revoke")
def revoke_user(
    user_id: str,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
):
    actor, _ = require_role(x_api_key, {"admin"})
    with db() as connection:
        row = connection.execute("SELECT username FROM users WHERE user_id=?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found")
        if row["username"] == actor:
            raise HTTPException(status_code=400, detail="You cannot revoke the account currently being used")
        username = row["username"]
        connection.execute("UPDATE users SET revoked_at=? WHERE user_id=?", (iso_now(), user_id))
        connection.execute("UPDATE api_keys SET revoked_at=? WHERE name=?", (iso_now(), "session:" + username))
    audit("revoke_user", user_id, actor)
    return {"user_id": user_id, "revoked": True}


@app.post("/api/auth/reset-password")
def reset_password(payload: PasswordResetRequest, http_request: Request):
    auth_rate_limit(f"reset:{_public_client_host(http_request)}", AUTH_RESET_LIMIT, AUTH_RATE_WINDOW)
    username = payload.username.strip().lower()
    if not username or len(payload.new_password) < 12:
        raise HTTPException(status_code=400, detail="Username and a password of at least 12 characters are required")
    token_hash = hash_api_key(payload.reset_token.strip())
    now = datetime.now(timezone.utc)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """SELECT r.id,r.user_id,r.expires_at,u.username,u.revoked_at
               FROM password_resets r JOIN users u ON u.user_id=r.user_id
               WHERE u.username=? AND r.token_hash=? AND r.used_at IS NULL
               ORDER BY r.id DESC LIMIT 1""",
            (username, token_hash),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="Invalid or expired reset token")
        try:
            expires = datetime.fromisoformat(row["expires_at"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid reset token")
        if row["revoked_at"] or expires < now:
            raise HTTPException(status_code=400, detail="Invalid or expired reset token")
        password_hash = hash_password(payload.new_password)
        connection.execute("UPDATE users SET password_hash=?, mfa_pending=NULL WHERE user_id=?", (password_hash, row["user_id"]))
        connection.execute("UPDATE password_resets SET used_at=? WHERE id=?", (iso_now(), row["id"]))
        connection.execute("UPDATE api_keys SET revoked_at=? WHERE name=?", (iso_now(), "session:" + username))
    audit("reset_password", row["user_id"], "public")
    return {"reset": True, "username": username}

@app.get("/api/me")
def me(x_api_key: str | None = Header(default=None)):
    actor, role = authenticate(x_api_key)
    return {"actor": actor, "role": role, "permissions": {
        "ingest": role in {"admin", "responder", "analyst"},
        "acknowledge": role in {"admin", "responder", "analyst"},
        "approve": role in {"admin", "responder"},
        "resolve": role in {"admin", "responder"},
        "audit_logs": role == "admin",
        "website_monitor": role in {"admin", "responder", "analyst"},
        "monitor_check": role in {"admin", "responder", "analyst"},
    }}


@app.get("/api/admin/api-keys")
def list_api_keys(x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin"})
    with db() as connection:
        rows = connection.execute("SELECT key_id,name,role,created_at,revoked_at FROM api_keys WHERE key_id NOT LIKE 'sess_%' ORDER BY created_at DESC").fetchall()
    return [dict(row) for row in rows]


@app.post("/api/admin/api-keys")
def create_api_key(request: ApiKeyCreate, x_api_key: str | None = Header(default=None), x_actor: str | None = Header(default=None)):
    actor, _ = require_role(x_api_key, {"admin"})
    role = request.role.lower().strip()
    if role not in {"analyst", "responder", "admin"}:
        raise HTTPException(status_code=400, detail="Role must be analyst, responder, or admin")
    name = request.name.strip()[:80]
    if not name or name.startswith("session:"):
        raise HTTPException(status_code=400, detail="A non-reserved key name is required")
    raw_key = "soc_" + secrets.token_urlsafe(32)
    key_id = "key_" + secrets.token_hex(8)
    with db() as connection:
        connection.execute("INSERT INTO api_keys(key_id,name,role,key_hash,created_at) VALUES (?,?,?,?,?)",
                           (key_id, name, role, hash_api_key(raw_key), iso_now()))
    audit("create_api_key", key_id, actor)
    return {"key_id": key_id, "name": name, "role": role, "api_key": raw_key,
            "warning": "Store this key securely. It will not be shown again."}


@app.post("/api/admin/api-keys/{key_id}/revoke")
def revoke_api_key(key_id: str, x_api_key: str | None = Header(default=None), x_actor: str | None = Header(default=None)):
    actor, _ = require_role(x_api_key, {"admin"})
    with db() as connection:
        row = connection.execute("SELECT key_id FROM api_keys WHERE key_id=?", (key_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="API key not found")
        connection.execute("UPDATE api_keys SET revoked_at=? WHERE key_id=?", (iso_now(), key_id))
    audit("revoke_api_key", key_id, actor)
    return {"key_id": key_id, "revoked": True}


@app.get("/api/agents")
def agents(x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin", "responder", "analyst"})
    return {"agents": [
        {"name": "Triage Agent", "status": "ready"},
        {"name": "Threat Intelligence Agent", "status": "ready"},
        {"name": "Investigation Agent", "status": "ready"},
        {"name": "Response Agent", "status": "approval_required"},
        {"name": "Reporting Agent", "status": "ready"},
    ]}


def _monitor_scope(actor: str, role: str) -> tuple[str, bool]:
    return actor, role == "admin"


def _monitor_rows(actor: str, role: str):
    with db() as connection:
        if role == "admin":
            rows = connection.execute("SELECT * FROM monitor_targets ORDER BY last_checked DESC, name ASC").fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM monitor_targets WHERE owner_actor=? ORDER BY last_checked DESC, name ASC",
                (actor,),
            ).fetchall()
    output = []
    for row in rows:
        item = dict(row)
        for key in ("security_headers", "tls_info", "redirect_chain", "findings", "dns_info", "response_metadata", "page_metadata"):
            try:
                item[key] = json.loads(item[key]) if item[key] else {}
            except (TypeError, json.JSONDecodeError):
                item[key] = item[key] or {}
        output.append(item)
    return output


def _monitor_target_for_actor(target_id: str, actor: str, role: str):
    with db() as connection:
        if role == "admin":
            row = connection.execute("SELECT * FROM monitor_targets WHERE target_id=?", (target_id,)).fetchone()
        else:
            row = connection.execute(
                "SELECT * FROM monitor_targets WHERE target_id=? AND owner_actor=?",
                (target_id, actor),
            ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Monitoring target not found")
    return row


@app.get("/api/monitor/summary")
def monitor_summary(x_api_key: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    rows = _monitor_rows(owner_scope(x_api_key, actor, role), role)
    return {
        "total": len(rows),
        "up": sum(1 for row in rows if row.get("status") == "up"),
        "degraded": sum(1 for row in rows if row.get("status") == "degraded"),
        "down": sum(1 for row in rows if row.get("status") == "down"),
        "attention": sum(1 for row in rows if row.get("findings")),
        "certificates_expiring_30d": sum(1 for row in rows if (row.get("tls_info") or {}).get("days_to_expiry") is not None and (row.get("tls_info") or {}).get("days_to_expiry") <= 30),
        "updated_at": iso_now(),
    }


@app.get("/api/monitor/targets")
def list_monitor_targets(x_api_key: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    return _monitor_rows(owner_scope(x_api_key, actor, role), role)


@app.post("/api/monitor/targets")
def create_monitor_target(
    target: MonitorTarget,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    safe_public_url(str(target.url))
    target_id = "mon_" + secrets.token_hex(8)
    name = (target.name or "").strip()[:100] or str(target.url)
    with db() as connection:
        try:
            connection.execute(
                """INSERT INTO monitor_targets
                   (target_id,url,name,status,owner_actor)
                   VALUES (?,?,?,?,?)""",
                (target_id, str(target.url), name, "unknown", owner_scope(x_api_key, actor, role)),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="This website is already being monitored")
    audit("website_monitor_created", target_id, actor)
    result = check_target(target_id, str(target.url), name=name, actor=actor)
    result["owner_actor"] = owner_scope(x_api_key, actor, role)
    return result


@app.post("/api/monitor/targets/{target_id}/check")
def run_monitor_target(
    target_id: str,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    row = _monitor_target_for_actor(target_id, owner_scope(x_api_key, actor, role), role)
    result = check_target(target_id, row["url"], row["name"], actor=actor)
    result["owner_actor"] = row["owner_actor"]
    return result


@app.get("/api/monitor/targets/{target_id}/history")
def monitor_history(
    target_id: str,
    limit: int = 50,
    x_api_key: str | None = Header(default=None),
):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    _monitor_target_for_actor(target_id, owner_scope(x_api_key, actor, role), role)
    limit = max(1, min(limit, 200))
    with db() as connection:
        rows = connection.execute(
            """SELECT checked_at,status,status_code,response_ms,findings
               FROM monitor_checks WHERE target_id=?
               ORDER BY id DESC LIMIT ?""",
            (target_id, limit),
        ).fetchall()
    output=[]
    for row in rows:
        item=dict(row)
        try:
            item["findings"]=json.loads(item["findings"]) if item["findings"] else []
        except (TypeError, json.JSONDecodeError):
            item["findings"]=[]
        output.append(item)
    return output


@app.delete("/api/monitor/targets/{target_id}")
def remove_monitor_target(
    target_id: str,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    row = _monitor_target_for_actor(target_id, owner_scope(x_api_key, actor, role), role)
    with db() as connection:
        connection.execute("DELETE FROM monitor_checks WHERE target_id=?", (target_id,))
        connection.execute("DELETE FROM monitor_targets WHERE target_id=?", (target_id,))
    audit("website_monitor_removed", target_id, actor)
    return {"target_id": target_id, "removed": True}


@app.get("/api/metrics")
def metrics(x_api_key: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    incidents = load_incidents(None if role == "admin" else owner_scope(x_api_key, actor, role))
    def mean_delta(first, last):
        values = []
        for item in incidents:
            try:
                delta = (datetime.fromisoformat(item[last]) - datetime.fromisoformat(item[first])).total_seconds()
                if delta >= 0:
                    values.append(delta)
            except (KeyError, TypeError, ValueError):
                continue
        return round(sum(values) / len(values), 2) if values else None
    return {"active_alerts": sum(i.get("status") != "resolved" for i in incidents),
            "critical": sum(str(i.get("alert", {}).get("severity", "")).lower() == "critical" and i.get("status") != "resolved" for i in incidents),
            "investigating": sum(i.get("status") == "investigating" for i in incidents),
            "resolved": sum(i.get("status") == "resolved" for i in incidents),
            "mttd_seconds": mean_delta("event_timestamp", "detected_at"),
            "mttr_seconds": mean_delta("detected_at", "resolved_at")}


@app.get("/api/incidents")
def list_incidents(x_api_key: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    return load_incidents(None if role == "admin" else owner_scope(x_api_key, actor, role))


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str, x_api_key: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    return get_incident_or_404(incident_id, None if role == "admin" else owner_scope(x_api_key, actor, role))


@app.post("/api/incidents/{incident_id}/approve")
def approve_incident(incident_id: str, x_api_key: str | None = Header(default=None), x_actor: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder"})
    incident = get_incident_or_404(incident_id, None if role == "admin" else owner_scope(x_api_key, actor, role))
    incident["governance"]["approved"] = True
    incident["governance"]["approved_at"] = iso_now()
    incident["approved_actions"] = incident["recommendations"]
    save_incident(incident, update=True)
    audit("approve_incident", incident_id, actor)
    return incident


@app.post("/api/incidents/{incident_id}/acknowledge")
def acknowledge_incident(incident_id: str, x_api_key: str | None = Header(default=None), x_actor: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    incident = get_incident_or_404(incident_id, None if role == "admin" else owner_scope(x_api_key, actor, role))
    if not incident.get("acknowledged_at"):
        incident["acknowledged_at"] = iso_now()
    if incident["status"] == "open":
        incident["status"] = "investigating"
    save_incident(incident, update=True)
    audit("acknowledge_incident", incident_id, actor)
    return incident


@app.post("/api/incidents/{incident_id}/resolve")
def resolve_incident(incident_id: str, x_api_key: str | None = Header(default=None), x_actor: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder"})
    incident = get_incident_or_404(incident_id, None if role == "admin" else owner_scope(x_api_key, actor, role))
    if not incident.get("acknowledged_at"):
        incident["acknowledged_at"] = iso_now()
    incident["resolved_at"] = iso_now()
    incident["status"] = "resolved"
    save_incident(incident, update=True)
    audit("resolve_incident", incident_id, actor)
    return incident


@app.post("/api/events")
def ingest_event(event: SecurityEvent, x_api_key: str | None = Header(default=None), x_actor: str | None = Header(default=None)):
    actor, role = require_role(x_api_key, {"admin", "responder", "analyst"})
    owner = owner_scope(x_api_key, actor, role)
    rate_limit(owner)
    prior_events = load_events(owner)
    save_event(event, owner)
    result = process_event(event)
    if result:
        result["event_timestamp"] = event.timestamp.isoformat()
        result["correlation"] = correlate_event(event, prior_events)
        if result["correlation"]["matched"]:
            result["findings"].append(f"Correlated with {len(result['correlation']['related_events'])} recent event(s) using shared security pivots.")
        save_incident(result, owner)
    audit("ingest_event", event.event_id, actor)
    return {"detected": result is not None, "incident": result}


@app.get("/api/threat-intel/{indicator}")
def threat_intel(indicator: str, x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin", "responder", "analyst"})
    return enrich_indicator(indicator)


@app.get("/api/audit-logs")
def audit_logs(limit: int = 50, x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin"})
    limit = max(1, min(limit, 200))
    with db() as connection:
        rows = connection.execute("SELECT action, resource_id, actor, created_at FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def inspect_public_url(url: str) -> dict:
    """One-time, non-persistent website security inspection for the public test UI."""
    safe_public_url(url)
    started = time.perf_counter()
    status = "up"
    status_code = None
    error = None
    final_url = url
    redirect_tracker = RedirectTracker()
    headers_snapshot = {}
    content_hash = None

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "Multi-Agent-SOC-Public-Test/1.0"},
        )
        opener = urllib.request.build_opener(redirect_tracker)
        with opener.open(request, timeout=10) as response:
            status_code = response.status
            final_url = response.geturl()
            raw_body = response.read(1024 * 1024)
            content_hash = hashlib.sha256(raw_body).hexdigest()
            headers_snapshot = {str(k).lower(): str(v) for k, v in response.headers.items()}
            if status_code >= 500:
                status = "down"
            elif status_code >= 400:
                status = "degraded"
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        final_url = exc.geturl() or url
        headers_snapshot = {str(k).lower(): str(v) for k, v in exc.headers.items()}
        error = str(exc)
        status = "degraded" if exc.code < 500 else "down"
    except Exception as exc:
        status = "down"
        error = str(exc)

    hostname = urlparse(url).hostname
    try:
        tls_info = get_tls_info(hostname) if hostname else {"valid": False, "error": "missing hostname"}
    except Exception as exc:
        tls_info = {"valid": False, "error": str(exc)}

    missing_headers = [
        label for header, label in REQUIRED_SECURITY_HEADERS.items()
        if header not in headers_snapshot
    ]
    findings = [f"Missing security header: {item}" for item in missing_headers]
    if headers_snapshot.get("x-frame-options", "").upper() == "ALLOWALL":
        findings.append("X-Frame-Options allows framing")
    if "strict-transport-security" in headers_snapshot and "max-age=" not in headers_snapshot["strict-transport-security"].lower():
        findings.append("HSTS has no max-age directive")
    if any((item.get("to") or "").lower().startswith("http://") for item in redirect_tracker.chain):
        findings.append("Redirect chain contains an HTTP URL")
    if final_url.lower().startswith("http://"):
        findings.append("Final destination is HTTP")
    if not tls_info.get("valid"):
        findings.append("TLS certificate validation failed")
    elif tls_info.get("days_to_expiry") is not None and tls_info["days_to_expiry"] <= 30:
        findings.append(f"TLS certificate expires in {tls_info['days_to_expiry']} day(s)")
    if error:
        findings.append(f"Availability error: {error}")

    return {
        "url": url,
        "status": status,
        "status_code": status_code,
        "response_ms": round((time.perf_counter() - started) * 1000, 2),
        "checked_at": iso_now(),
        "final_url": final_url,
        "tls": tls_info,
        "security_headers": headers_snapshot,
        "missing_security_headers": missing_headers,
        "redirect_chain": redirect_tracker.chain,
        "content_hash": content_hash,
        "findings": findings[:20],
    }


@app.post("/api/public/security-test")
def public_security_test(target: MonitorTarget, request: Request):
    # Public test is intentionally one-time and non-persistent.
    client_host = _public_client_host(request)
    rate_limit(f"public-test:{client_host}", PUBLIC_TEST_RATE_LIMIT, PUBLIC_TEST_RATE_WINDOW)
    result = inspect_public_url(str(target.url))
    visitor_id = request.headers.get("x-visitor-id")
    if visitor_id:
        action = "web_test_completed" if result.get("status") in {"up", "degraded"} else "web_test_failed"
        record_public_activity(
            visitor_id,
            request.headers.get("x-visitor-name", ""),
            action,
            request,
            page="/public.html",
            detail={
                "target": str(target.url),
                "status": result.get("status"),
                "status_code": result.get("status_code"),
                "response_ms": result.get("response_ms"),
                "finding_count": len(result.get("findings") or []),
            },
        )
    return result


@app.post("/api/public/telemetry")
def public_telemetry(payload: PublicTelemetry, request: Request):
    client_host = _public_client_host(request)
    rate_limit(f"public-telemetry:{client_host}", PUBLIC_TELEMETRY_RATE_LIMIT, PUBLIC_TELEMETRY_RATE_WINDOW)
    record_public_activity(payload.visitor_id, payload.visitor_name, payload.action, request, payload.page, payload.detail)
    return {"ok": True, "visitor_id": payload.visitor_id, "server_time": iso_now()}


@app.get("/api/public/mitre/techniques")
def public_mitre_techniques(request: Request):
    client_host = _public_client_host(request)
    rate_limit(f"public-mitre:{client_host}", PUBLIC_MITRE_RATE_LIMIT, PUBLIC_MITRE_RATE_WINDOW)
    try:
        return load_mitre_techniques()
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise HTTPException(status_code=503, detail=f"MITRE ATT&CK catalog temporarily unavailable: {exc}")


@app.get("/api/admin/public/summary")
def admin_public_summary(x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin"})
    with db() as connection:
        visitor_rows = connection.execute(
            "SELECT * FROM public_visitors ORDER BY last_seen DESC LIMIT 500"
        ).fetchall()
        today_start = datetime.now(timezone.utc).date().isoformat() + "T00:00:00+00:00"
        activity_today = connection.execute(
            "SELECT COUNT(*) AS count FROM public_activity WHERE created_at >= ?",
            (today_start,),
        ).fetchone()["count"]
        tests_today = connection.execute(
            """SELECT COUNT(*) AS count FROM public_activity
               WHERE created_at >= ?
               AND action IN ('attack_test','web_test_completed','web_test_failed')""",
            (today_start,),
        ).fetchone()["count"]
        page_views_today = connection.execute(
            "SELECT COUNT(*) AS count FROM public_activity WHERE created_at >= ? AND action='page_view'",
            (today_start,),
        ).fetchone()["count"]
    now = datetime.now(timezone.utc)
    active = 0
    for row in visitor_rows:
        try:
            last_seen = datetime.fromisoformat(row["last_seen"])
            if now - last_seen <= timedelta(seconds=75):
                active += 1
        except (TypeError, ValueError):
            pass
    return {
        "active_now": active,
        "visitors_total": len(visitor_rows),
        "events_today": activity_today,
        "tests_today": tests_today,
        "page_views_today": page_views_today,
    }


@app.get("/api/admin/public/visitors")
def admin_public_visitors(limit: int = 100, x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin"})
    limit = max(1, min(limit, 200))
    with db() as connection:
        rows = connection.execute(
            "SELECT * FROM public_visitors ORDER BY last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()
    now = datetime.now(timezone.utc)
    output = []
    for row in rows:
        item = dict(row)
        try:
            last_seen = datetime.fromisoformat(item["last_seen"])
            item["active"] = (now - last_seen) <= timedelta(seconds=75)
        except (TypeError, ValueError):
            item["active"] = False
        output.append(item)
    return output


@app.get("/api/admin/public/activity")
def admin_public_activity(limit: int = 200, x_api_key: str | None = Header(default=None)):
    require_role(x_api_key, {"admin"})
    limit = max(1, min(limit, 500))
    with db() as connection:
        rows = connection.execute(
            """SELECT a.id,a.visitor_id,v.visitor_name,a.action,a.page,a.detail,a.ip_address,a.user_agent,a.created_at
               FROM public_activity a
               LEFT JOIN public_visitors v ON v.visitor_id=a.visitor_id
               ORDER BY a.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    output = []
    for row in rows:
        item = dict(row)
        try:
            item["detail"] = json.loads(item["detail"]) if item["detail"] else {}
        except (TypeError, json.JSONDecodeError):
            item["detail"] = {}
        output.append(item)
    return output